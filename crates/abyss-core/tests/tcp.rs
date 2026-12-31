#![cfg(target_os = "linux")]

use abyss_core::TcpMonitor;
use socket2::SockRef;
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

#[test]
#[ignore = "requires Linux SOCK_DIAG and IPv4/IPv6 loopback"]
fn tcp_info_tracks_only_its_live_socket() {
    for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let tcp = TcpMonitor::capture(&client);
        assert!(tcp.metrics()["tcp_mss"] > 0);
        let mut acked = 0;
        assert!(!tcp.underway(&mut acked));
        let start = acked;
        client.write_all(b"hello").unwrap();
        let mut buf = [0u8; 5];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(buf, *b"hello");
        let deadline = Instant::now() + Duration::from_secs(2);
        while acked < start + 5 {
            assert!(!tcp.underway(&mut acked));
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(tcp.metrics()["tcp_bytes_sent"] >= 5);
        drop(client);
        assert_eq!(server.read(&mut buf).unwrap(), 0, "monitor must not retain a socket");
        drop(server);
        assert!(tcp.metrics().is_empty());
    }
}

#[test]
#[ignore = "requires Linux SOCK_DIAG and a TCP receive window"]
fn queued_data_delays_probes_only_while_acks_advance() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    SockRef::from(&listener).set_recv_buffer_size(8192).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let monitor = TcpMonitor::capture(&client);
    let mut acked = 0;
    assert!(!monitor.underway(&mut acked));
    client.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
    client.write_all(&[1; 128 * 1024]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !monitor.underway(&mut acked) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(monitor.metrics()["tcp_notsent_bytes"] > 0);
    while monitor.underway(&mut acked) {
        assert!(Instant::now() < deadline);
    }
    server.read_exact(&mut [0; 8192]).unwrap();
    while !monitor.underway(&mut acked) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
}
