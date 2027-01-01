#![cfg(target_os = "macos")]
// These tests compile only the pure policy. No PF device, VPN or privileges.
#[path = "../src/computer/mesh_pf/policy.rs"]
mod policy;

use abyss_protocol::DeviceMap;
use pfctl::{
    Direction, Endpoint, FilterRuleAction, FilterRuleBuilder, IcmpType, Port, PortUnaryModifier, Proto, StatePolicy,
};
use std::net::Ipv4Addr;

fn map() -> DeviceMap {
    serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap()
}

#[test]
fn requires_an_unambiguous_order_and_tunnel_policy() {
    let main = r#"scrub-anchor "com.apple/*" all fragment reassemble
anchor "com.apple/*" all
anchor "example-vpn" all
anchor "com.apple.internet-sharing" all"#;
    assert_eq!(policy::vpn_anchor(main), Some("example-vpn"));
    for invalid in [
        "",
        r#"anchor "com.apple/*" all"#,
        "anchor \"external\" all\nanchor \"com.apple/*\" all",
        "anchor \"com.apple/*\" all\nanchor \"com.apple.internet-sharing\" all",
        "anchor \"com.apple/*\" all\nanchor \"external/*\" all",
        &format!("block all\n{main}"),
        &format!("{main}\npass quick on en0 all"),
    ] {
        assert_eq!(policy::vpn_anchor(invalid), None);
    }
    let vpn = "pass quick on utun4 all flags S/SA keep state\nblock return out quick all\nblock drop quick all";
    assert!(policy::protects(vpn, "utun4"));
    assert!(!policy::protects(vpn, "utun40"));
    assert!(!policy::protects(&vpn.replace("utun4", "utun40"), "utun4"));
    assert!(!policy::protects("block drop quick all", "utun4"));
    assert!(!policy::protects("pass quick on utun4 all", "utun4"));
    assert!(!policy::protects(
        "pass quick on utun4 all unknown\nblock drop quick all",
        "utun4"
    ));
}

#[test]
fn no_exception_for_another_network_or_the_outer_tunnel() {
    let mut map = map();
    for (mesh, vpn) in [
        ("en0", "utun1"),
        ("utun519", "utun519"),
        ("utun5", "utun4"),
        ("utun519", "en0"),
        ("utun519", "utun+"),
    ] {
        assert!(policy::Policy::new(mesh, Some(vpn), &map, map.issued_at).is_err());
    }
    assert!(policy::Policy::new("utun519", None, &map, map.issued_at).is_err());
    assert!(policy::Policy::new("utun519", Some("utun4"), &map, map.expires_at).is_err());
    let invalid = |map: &DeviceMap| policy::Policy::new("utun519", Some("utun4"), map, map.issued_at).is_err();
    map.peers[0].ipv4 = "192.168.0.1".to_string();
    assert!(invalid(&map));
    map.peers.remove(0);
    map.this.ipv4 = "100.128.0.0".to_string();
    assert!(invalid(&map));
    map.this.ipv4 = "100.64.0.1".to_string();
    map.peers.clear();
    assert!(invalid(&map));
}

#[test]
fn only_the_local_address_and_remaining_signed_peer_match() {
    let mut map = map();
    assert_eq!(
        policy::Policy::new("utun519", Some("utun4"), &map, map.issued_at)
            .unwrap()
            .rules()
            .unwrap()
            .len(),
        16
    );
    map.peers.remove(0);
    map.this.ipv4 = "100.64.0.1".to_owned();
    let rules = policy::Policy::new("utun519", Some("utun4"), &map, map.issued_at)
        .unwrap()
        .rules()
        .unwrap();
    let local = Ipv4Addr::new(100, 64, 0, 1);
    let remote = Ipv4Addr::new(100, 120, 9, 3);
    assert_eq!(rules.len(), 8);
    for (dir, src, dst) in [(Direction::In, remote, local), (Direction::Out, local, remote)] {
        let mut base = FilterRuleBuilder::default();
        base.action(FilterRuleAction::Pass)
            .direction(dir)
            .interface("utun519")
            .label("io.abyssd.mesh")
            .quick(true)
            .keep_state(StatePolicy::None);
        for proto in [Proto::Tcp, Proto::Udp] {
            let not_dns = Port::One(53, PortUnaryModifier::NotEqual);
            let rule = base
                .clone()
                .proto(proto)
                .from(Endpoint::new(src, not_dns))
                .to(Endpoint::new(dst, not_dns))
                .build()
                .unwrap();
            assert!(rules.contains(&rule));
        }
        for echo in [IcmpType::EchoReq, IcmpType::EchoRep] {
            let rule = base
                .clone()
                .proto(Proto::Icmp)
                .from(src)
                .to(dst)
                .icmp_type(echo)
                .build()
                .unwrap();
            assert!(rules.contains(&rule));
        }
    }
}

#[test]
fn never_replace_or_flush_another_owners_rules() {
    assert_eq!(policy::owned("").unwrap(), 0);
    let rule = r#"pass out quick on utun519 inet proto icmp from 100.64.0.1 to 100.70.0.3 icmp-type echoreq no state label "io.abyssd.mesh""#;
    assert_eq!(policy::owned(rule).unwrap(), 1);
    assert!(policy::owned(&format!("{rule}\npass all")).is_err());
    assert!(policy::owned(&rule.replace("io.abyssd.mesh", "io.abyssd.mesh-test")).is_err());
}
