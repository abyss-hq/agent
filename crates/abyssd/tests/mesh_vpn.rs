#![cfg(not(target_os = "macos"))]
// Which VPN carries the Mesh. macOS has tests of its own in mesh_uplink.rs.
#[allow(dead_code)]
#[path = "../src/computer/uplink.rs"]
mod uplink;

use std::{
    iter::empty,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU32,
};
use uplink::{Tunnel, select};

fn tunnel(index: u32) -> Tunnel {
    Tunnel {
        name: format!("vpn{index}"),
        index: NonZeroU32::new(index).unwrap(),
        #[cfg(windows)]
        address: Ipv4Addr::new(10, 0, 0, 2),
    }
}

/// The first byte of an address decides.
fn first(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0],
        IpAddr::V6(_) => 0,
    }
}

#[test]
fn a_vpn_counts_if_it_carries_the_internet_or_a_relay() {
    let relay: IpAddr = "8.8.8.8".parse().unwrap();
    assert_eq!(select(|_| None, [relay].into_iter()).unwrap(), None);
    assert_eq!(select(|_| Some(tunnel(7)), empty()).unwrap(), Some(tunnel(7)));
    // Either half of the internet, or nothing but the relay.
    for half in [32, 160, 8] {
        let found = select(|ip| (first(ip) == half).then(|| tunnel(7)), [relay].into_iter());
        assert_eq!(found.unwrap(), Some(tunnel(7)));
    }
    // A relay in a private network says nothing about the internet.
    let private = ["10.0.0.1", "100.64.0.1", "127.0.0.1"].map(|ip| ip.parse().unwrap());
    let found = select(
        |ip| [10, 100, 127].contains(&first(ip)).then(|| tunnel(7)),
        private.into_iter(),
    );
    assert_eq!(found.unwrap(), None);
}

#[test]
fn two_vpns_at_once_are_ambiguous() {
    let two = |ip| Some(tunnel(if first(ip) < 128 { 7 } else { 8 }));
    assert!(select(two, empty()).is_err());
}

/// Windows has no namespaces. There the same questions go to the real routes.
#[test]
fn the_routes_of_this_computer_have_an_answer() {
    let routes = uplink::system::Routes::read().unwrap();
    assert_eq!(routes.tunnel(Ipv4Addr::LOCALHOST.into()), None);
    if let Some(vpn) = routes.tunnel(uplink::HALVES[0].into()) {
        assert!(!vpn.name.is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root in a new network namespace: see docs/mesh.md"]
fn linux_routes_by_table_rule_mark_and_user() {
    use uplink::system::Routes;

    let here = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_ne!(here, std::fs::read_link("/proc/1/ns/net").unwrap());
    let ip = |text: &str| {
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let done = std::process::Command::new("ip").args(line.split(' ')).status().unwrap();
            assert!(done.success(), "ip {line}");
        }
    };
    let any: IpAddr = uplink::HALVES[0].into();
    let high: IpAddr = uplink::HALVES[1].into();
    let relay: IpAddr = "8.8.8.8".parse().unwrap();
    let found = |ip| {
        let tunnel = Routes::read().unwrap().tunnel(ip)?;
        Some(tunnel.name)
    };
    let name = Some("tun0".to_owned());
    // An idle tunnel, and no route to anywhere.
    ip("link set lo up
        link add eth0 type dummy
        addr add 192.168.1.2/24 dev eth0
        link set eth0 up
        tuntap add dev tun0 mode tun
        addr add 10.2.0.2/32 dev tun0
        link set tun0 up
        tuntap add dev abyss0 mode tun
        addr add 100.64.0.1/10 dev abyss0
        link set abyss0 up");
    assert_eq!(found(any), None);
    ip("route add default via 192.168.1.1");
    assert_eq!(found(any), None);
    assert_eq!(found("100.64.0.9".parse().unwrap()), None, "our own interface");

    // OpenVPN: both halves, and its server next to them.
    ip("route add 0.0.0.0/1 dev tun0
        route add 128.0.0.0/1 dev tun0
        route add 8.8.8.8/32 via 192.168.1.1");
    assert_eq!(
        (found(any), found(high), found(relay)),
        (name.clone(), name.clone(), None)
    );
    let vpn = Routes::read().unwrap().tunnel(any).unwrap();
    assert_eq!(Routes::read().unwrap().mark(&vpn), None, "it has no mark");
    ip("route del 0.0.0.0/1 dev tun0
        route del 128.0.0.0/1 dev tun0
        route del 8.8.8.8/32");

    // A company's VPN with the network of a relay.
    ip("route add 8.8.0.0/16 dev tun0");
    assert_eq!((found(any), found(relay)), (None, name.clone()));
    ip("route del 8.8.0.0/16");

    // wg-quick, Mullvad and others: a table for all packets without a mark.
    ip("route add default dev tun0 table 51820
        rule add not fwmark 51820 table 51820
        rule add table main suppress_prefixlength 0");
    assert_eq!((found(any), found(relay)), (name.clone(), name.clone()));
    let vpn = Routes::read().unwrap().tunnel(any).unwrap();
    assert_eq!(Routes::read().unwrap().mark(&vpn), Some(51820));

    // Our own exit leaves out the user of the agent, here root.
    ip("rule add pref 88 uidrange 0-0 table main");
    assert_eq!(found(any), None);
}
