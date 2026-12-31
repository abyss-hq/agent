use abyss_portmap::{Network, observe};

#[cfg(target_os = "macos")]
#[test]
fn only_current_addresses_on_the_requested_card_are_usable() {
    use abyss_portmap::usable_ipv6;
    use std::net::Ipv6Addr;
    assert!(usable_ipv6("lo0", Ipv6Addr::LOCALHOST));
    assert!(!usable_ipv6("lo0", "2001:db8::1".parse().unwrap()));
    assert!(!usable_ipv6("lo0\0", Ipv6Addr::LOCALHOST));
    assert!(!usable_ipv6(&"a".repeat(libc::IFNAMSIZ), Ipv6Addr::LOCALHOST));
}

#[tokio::test]
async fn network_observation_is_read_only() {
    let observer = observe();
    let state = observer.borrow().clone();
    if state.router().is_some() {
        assert!(state.gateway.unwrap().is_private());
        assert!(
            state
                .addresses
                .iter()
                .any(|ip| matches!(ip, std::net::IpAddr::V4(a) if a.is_private()))
        );
    }
    if !state.interface.is_empty() {
        assert!(state.addresses.windows(2).all(|p| p[0] <= p[1]));
    }
    drop(observer);
    let _ = Network::current();
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires a Mac with an active primary IPv4 service"]
async fn primary_service_matches_macos_route() {
    let network = observe();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let route = std::process::Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .unwrap();
    assert!(route.status.success());
    let output = String::from_utf8(route.stdout).unwrap();
    let field = |key| {
        output
            .lines()
            .find_map(|s| s.trim().strip_prefix(key).map(str::trim))
            .unwrap()
    };
    let snapshot = network.borrow();
    assert_eq!(snapshot.interface, field("interface:"));
    assert_eq!(snapshot.gateway, Some(field("gateway:").parse().unwrap()));
    assert!(!snapshot.addresses.is_empty());
}
