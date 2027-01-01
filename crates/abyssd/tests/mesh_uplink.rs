#![cfg(target_os = "macos")]
#[path = "../src/computer/uplink.rs"]
mod uplink;
use route_manager::Route;
use std::iter::empty;
use uplink::select;

fn route(name: &str, index: u32, ip: &str, prefix: u8) -> Route {
    Route::new(ip.parse().unwrap(), prefix)
        .with_if_name(name.into())
        .with_if_index(index)
}

#[test]
fn idle_tunnels_and_mesh_routes_do_not_select_a_vpn() {
    let routes = [
        route("en0", 5, "0.0.0.0", 0),
        route("utun2", 9, "::", 0).with_if_scope(true),
        route("utun519", 12, "100.64.0.0", 10),
    ];
    assert_eq!(select(&routes, empty(), false).unwrap(), None);
    assert!(select(&routes, empty(), true).is_err());
    assert!(select(&[], empty(), false).is_err());
}

#[test]
fn follow_external_route_and_notice_index_reuse() {
    let mut routes = [
        route("en0", 1, "0.0.0.0", 0).with_if_scope(true),
        route("utun23", 30, "0.0.0.0", 0),
        route("utun23", 30, "::", 0),
        route("en0", 1, "8.8.8.8", 32),
    ];
    let vpn = select(&routes, ["8.8.8.8".parse().unwrap()].into_iter(), false)
        .unwrap()
        .unwrap();
    assert_eq!(vpn.name, "utun23");
    assert_eq!(vpn.index.get(), 30);
    routes[1] = route("utun23", 31, "0.0.0.0", 0);
    assert!(select(&routes, empty(), true).is_err());
    routes[2] = route("utun23", 31, "::", 0);
    assert_ne!(select(&routes, empty(), true).unwrap().unwrap(), vpn);
}

#[test]
fn split_routes_cover_both_default_halves_or_a_specific_relay() {
    let mut routes = vec![route("en1", 8, "0.0.0.0", 0), route("utun7", 9, "8.8.0.0", 16)];
    assert_eq!(select(&routes, empty(), false).unwrap(), None);
    assert_eq!(
        select(&routes, ["8.8.8.8".parse().unwrap()].into_iter(), false)
            .unwrap()
            .unwrap()
            .name,
        "utun7"
    );
    routes.extend([route("utun7", 9, "0.0.0.0", 1), route("utun7", 9, "128.0.0.0", 1)]);
    assert_eq!(select(&routes, empty(), false).unwrap().unwrap().name, "utun7");
}

#[test]
#[ignore = "read the live routing table on a Mac with an external VPN"]
fn current_vpn_route_matches_the_kernel() {
    let map = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    let vpn = uplink::detect(&map, false).unwrap().expect("missing VPN");
    // Exercise the same bind order as the running agent without sending packets.
    let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let socket = socket2::SockRef::from(&udp);
    socket.bind_device_by_index_v4(Some(vpn.index)).unwrap();
    assert_eq!(socket.device_index_v4().unwrap(), Some(vpn.index));
    let output = std::process::Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .any(|s| s.trim() == format!("interface: {}", vpn.name))
    );
}
