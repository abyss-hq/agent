use abyss_core::listen;
use std::{
    io,
    net::{Ipv6Addr, SocketAddr},
};

#[test]
fn concrete_listeners_do_not_occupy_other_addresses() -> io::Result<()> {
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let tcp = listen::tcp(local)?;
    let udp = listen::udp(local)?;
    assert_eq!(tcp.local_addr()?.ip(), local.ip());
    assert_eq!(udp.local_addr()?.ip(), local.ip());
    if std::net::UdpSocket::bind("[::1]:0").is_ok() {
        let tcp6 = listen::tcp((Ipv6Addr::LOCALHOST, tcp.local_addr()?.port()).into())?;
        let udp6 = listen::udp((Ipv6Addr::LOCALHOST, udp.local_addr()?.port()).into())?;
        assert!(tcp6.local_addr()?.is_ipv6());
        assert!(udp6.local_addr()?.is_ipv6());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn a_wildcard_bind_cannot_report_success_if_ipv6_is_taken() -> io::Result<()> {
    let Ok(tcp) = std::net::TcpListener::bind("[::1]:0") else {
        return Ok(());
    };
    let udp = std::net::UdpSocket::bind("[::1]:0")?;
    for ip in [
        std::net::Ipv4Addr::UNSPECIFIED.into(),
        std::net::Ipv6Addr::UNSPECIFIED.into(),
    ] {
        let conflict = listen::tcp(SocketAddr::new(ip, tcp.local_addr()?.port())).unwrap_err();
        assert_eq!(conflict.kind(), io::ErrorKind::AddrInUse);
        let conflict = listen::udp(SocketAddr::new(ip, udp.local_addr()?.port())).unwrap_err();
        assert_eq!(conflict.kind(), io::ErrorKind::AddrInUse);
    }
    Ok(())
}
