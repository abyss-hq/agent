#![cfg(windows)]
use abyss_win::net::{bind_interface, ignore_unreachable, index, is_physical, metric};
use std::{io::ErrorKind, net::UdpSocket, time::Duration};

/// Windows always gives this index to the loopback interface.
const LOOPBACK: u32 = 1;
const NONE: u32 = 0x00ff_fff0;

/// Without it a datagram to a closed port makes the next receive fail, which
/// would end the traffic to everybody else on this socket.
#[test]
fn a_closed_port_does_not_disturb_the_socket() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let closed = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let mut buffer = [0; 8];
    socket.send_to(b"a", closed).unwrap();
    let before = socket.recv_from(&mut buffer).unwrap_err().kind();
    assert_eq!(before, ErrorKind::ConnectionReset);
    ignore_unreachable(&socket).unwrap();
    socket.send_to(b"a", closed).unwrap();
    let after = socket.recv_from(&mut buffer).unwrap_err().kind();
    assert_eq!(after, ErrorKind::TimedOut);
}

#[test]
fn a_socket_follows_the_interface_it_is_bound_to() {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    bind_interface(&socket, LOOPBACK, false).unwrap();
    let outside = socket.send_to(b"a", "192.0.2.1:9");
    assert!(outside.is_err());
    bind_interface(&socket, 0, false).unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").unwrap();
    back.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    socket.send_to(b"a", back.local_addr().unwrap()).unwrap();
    assert_eq!(back.recv(&mut [0; 8]).unwrap(), 1);
}

#[test]
fn an_absent_interface_has_no_metric() {
    assert!(metric(LOOPBACK, false).is_some());
    assert!(metric(NONE, false).is_none());
    assert!(!is_physical(LOOPBACK) && !is_physical(NONE));
    assert!(index("no such interface").is_err());
}
