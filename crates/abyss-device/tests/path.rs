//! Two user-space TUNs and real loopback sockets. The relay stream is a
//! duplex pipe at the VLESS boundary, with the actual v1 server behind it.
use abyss_device::{Device, DeviceHandle, public_key};
use abyss_protocol::{DeviceMap, DeviceMapPeer};
use abyss_relay::{Relay, Transport};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::duplex,
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::{sleep, timeout},
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

fn ip(id: u8) -> Ipv4Addr {
    Ipv4Addr::new(100, 65, 0, id)
}
fn map(me: u8, other: u8) -> DeviceMap {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut map: DeviceMap =
        serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    map.issued_at = now;
    map.expires_at = now + 3600;
    map.this.ipv4 = ip(me).to_string();
    map.this.key = URL_SAFE_NO_PAD.encode(public_key([me; 32]));
    map.peers = vec![DeviceMapPeer {
        id: map.peers[0].id.clone(),
        name: "test".into(),
        key: URL_SAFE_NO_PAD.encode(public_key([other; 32])),
        ipv4: ip(other).to_string(),
        accepts: vec!["udp:443".into()],
    }];
    map.relays.clear();
    map
}
fn udp(me: u8, other: u8) -> Vec<u8> {
    let mut packet = vec![0; 31];
    packet[0] = 0x45;
    packet[3] = 31;
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&ip(me).octets());
    packet[16..20].copy_from_slice(&ip(other).octets());
    packet[20..22].copy_from_slice(&50000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&443u16.to_be_bytes());
    packet[24..26].copy_from_slice(&11u16.to_be_bytes());
    packet[28..].copy_from_slice(b"awg");
    packet
}
struct Host {
    handle: DeviceHandle,
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    task: JoinHandle<anyhow::Result<()>>,
}
impl Host {
    async fn start(socket: UdpSocket, me: u8, map: &DeviceMap, direct: Option<SocketAddr>) -> Self {
        let mut device = Device::new([me; 32], map).unwrap();
        if let Some(addr) = direct {
            device.set_endpoint(map.peers[0].ipv4.parse().unwrap(), addr).unwrap();
        }
        let handle = device.handle();
        // The same queues as in the agent.
        let (tx, tun_rx) = mpsc::channel(512);
        let (tun_tx, rx) = mpsc::channel(512);
        let task = tokio::spawn(device.run(socket, tun_rx, tun_tx));
        Self { handle, tx, rx, task }
    }
    async fn stop(self) {
        drop(self.tx);
        timeout(Duration::from_secs(1), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    async fn deliver(&self, other: &mut Self, packet: Vec<u8>) {
        self.tx.send(packet.clone()).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), other.rx.recv()).await.unwrap(),
            Some(packet)
        );
    }
}

#[tokio::test]
async fn direct_awg_and_atomic_map_update() {
    let a = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let b = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let alice = Host::start(a, 11, &map(11, 22), Some(b_addr)).await;
    let mut bob_map = map(22, 11);
    let mut bob = Host::start(b, 22, &bob_map, Some(a_addr)).await;
    alice.deliver(&mut bob, udp(11, 22)).await;
    let mut invalid = bob_map.clone();
    invalid.this.key = invalid.peers[0].key.clone();
    assert!(bob.handle.apply(invalid).await.is_err());
    alice.deliver(&mut bob, udp(11, 22)).await;
    bob_map.peers[0].accepts.clear();
    bob.handle.apply(bob_map.clone()).await.unwrap();
    alice.tx.send(udp(11, 22)).await.unwrap();
    assert!(timeout(Duration::from_millis(150), bob.rx.recv()).await.is_err());
    let details = bob.handle.details().await.unwrap();
    let filter = details.filter;
    assert_eq!(
        (
            filter.rules,
            filter.accepted,
            filter.replies,
            filter.dropped,
            filter.conntrack
        ),
        (0, 1, 1, 1, 0)
    );
    let paths = &details.peers[0].paths;
    assert!(paths[0].tx_packets > 0 && paths[0].rx_packets >= 4);
    bob_map.peers[0].accepts.push("udp:443".into());
    bob.handle.apply(bob_map.clone()).await.unwrap();
    alice.deliver(&mut bob, udp(11, 22)).await;
    let filter = bob.handle.details().await.unwrap().filter;
    assert_eq!((filter.accepted, filter.replies, filter.conntrack), (2, 1, 1));
    bob_map.peers[0].key = URL_SAFE_NO_PAD.encode(public_key([12; 32]));
    bob.handle.apply(bob_map).await.unwrap();
    let next = bob.handle.details().await.unwrap().filter;
    assert_eq!((next.accepted, next.replies, next.conntrack), (2, 1, 0));
    alice.stop().await;
    bob.stop().await;
}

#[tokio::test]
async fn local_ip_change_keeps_the_authenticated_session_but_retires_the_old_flows() {
    let a = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let b = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let alice = Host::start(a, 11, &map(11, 22), Some(b_addr)).await;
    let mut bob_map = map(22, 11);
    let mut bob = Host::start(b, 22, &bob_map, Some(a_addr)).await;
    alice.deliver(&mut bob, udp(11, 22)).await;
    let old = bob.handle.details().await.unwrap();
    assert_eq!(old.filter.conntrack, 1);
    for invalid in [LOCAL, ip(11)] {
        bob_map.this.ipv4 = invalid.to_string();
        assert!(bob.handle.apply(bob_map.clone()).await.is_err());
        assert_eq!(bob.handle.details().await.unwrap().filter.conntrack, 1);
    }
    bob_map.this.ipv4 = ip(33).to_string();
    bob.handle.apply(bob_map).await.unwrap();
    let moved = bob.handle.details().await.unwrap();
    assert_eq!(moved.filter.conntrack, 0);
    assert_eq!(bob.handle.status().await.unwrap().direct, 1);
    assert!(moved.peers[0].traffic.last_handshake.is_some());
    assert_eq!(moved.peers[0].traffic.received, old.peers[0].traffic.received);
    // The other endpoint still has the previous address. Its authenticated
    // traffic must reach the filter but never the TUN.
    alice.tx.send(udp(11, 22)).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while bob.handle.details().await.unwrap().filter.dropped == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(bob.rx.try_recv().is_err());
    let mut alice_map = map(11, 22);
    alice_map.peers[0].ipv4 = ip(33).to_string();
    alice.handle.apply(alice_map).await.unwrap();
    assert_eq!(alice.handle.details().await.unwrap().filter.conntrack, 0);
    assert_eq!(alice.handle.status().await.unwrap().direct, 1);
    assert!(
        alice.handle.details().await.unwrap().peers[0]
            .traffic
            .last_handshake
            .is_some()
    );
    alice.tx.send(udp(11, 22)).await.unwrap();
    alice.deliver(&mut bob, udp(11, 33)).await;
    assert_eq!(bob.handle.details().await.unwrap().filter.conntrack, 1);
    alice.stop().await;
    bob.stop().await;
}

#[tokio::test]
async fn a_burst_keeps_the_size_and_order_of_every_packet() {
    let a = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let b = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    let alice = Host::start(a, 11, &map(11, 22), Some(b_addr)).await;
    let mut bob = Host::start(b, 22, &map(22, 11), Some(a_addr)).await;
    alice.deliver(&mut bob, udp(11, 22)).await;
    // Runs of equal packets, each one ending with a shorter or longer one.
    let sizes = (0..400usize).map(|n| match n % 40 {
        39 => 100 + n,
        20 => 1280,
        _ => 1200,
    });
    let packets: Vec<_> = sizes
        .enumerate()
        .map(|(n, size)| {
            let mut packet = udp(11, 22);
            packet.resize(size, n as u8);
            packet[2..4].copy_from_slice(&(size as u16).to_be_bytes());
            packet[24..26].copy_from_slice(&(size as u16 - 20).to_be_bytes());
            packet[4..6].copy_from_slice(&(n as u16).to_be_bytes());
            packet
        })
        .collect();
    let burst = packets.clone();
    let tx = alice.tx.clone();
    let sending = tokio::spawn(async move {
        for packet in burst {
            tx.send(packet).await.unwrap();
        }
    });
    for packet in packets {
        let received = timeout(Duration::from_secs(2), bob.rx.recv()).await.unwrap().unwrap();
        assert!(received == packet, "packet {:?} arrived damaged", &packet[4..6]);
    }
    sending.await.unwrap();
    alice.stop().await;
    bob.stop().await;
}

/// The network can deliver faster for a moment than the agent takes over. On
/// Windows a copy of the socket does not know, but the burst above gets lost.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_socket_has_room_for_a_burst() {
    let socket = std::net::UdpSocket::bind((LOCAL, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let same = socket.try_clone().unwrap();
    let host = Host::start(UdpSocket::from_std(socket).unwrap(), 11, &map(11, 22), None).await;
    host.handle.status().await.unwrap();
    let limit = std::fs::read_to_string("/proc/sys/net/core/rmem_max").unwrap();
    let limit: usize = limit.trim().parse().unwrap();
    let room = socket2::SockRef::from(&same).recv_buffer_size().unwrap();
    assert!(room >= limit.min(4 << 20), "{room} bytes");
    host.stop().await;
}

async fn watch_ports(relay: &Relay) -> u16 {
    for _ in 0..30 {
        let port = UdpSocket::bind((LOCAL, 0)).await.unwrap().local_addr().unwrap().port();
        if port <= 65530 && relay.start_watch(LOCAL.into(), port, port + 5, 16).await.is_ok() {
            return port;
        }
    }
    panic!("no free loopback watch range");
}

#[tokio::test]
async fn relay_to_direct_with_authenticated_discovery() {
    let relay = Relay::new(
        Transport::Reality,
        [33; 32],
        [44; 32],
        [public_key([11; 32]), public_key([22; 32])],
    )
    .unwrap();
    let port = watch_ports(&relay).await;
    let relay_map = |me, other| {
        let mut m = map(me, other);
        let sample: DeviceMap =
            serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
        m.relays = sample.relays;
        let r = &mut m.relays[0];
        r.key = URL_SAFE_NO_PAD.encode(public_key([33; 32]));
        r.token = URL_SAFE_NO_PAD.encode([44; 32]);
        r.reality.as_mut().unwrap().address = LOCAL.to_string();
        r.watch.as_mut().unwrap().from = port;
        r.watch.as_mut().unwrap().to = port + 5;
        m
    };
    let alice = Host::start(UdpSocket::bind((LOCAL, 0)).await.unwrap(), 11, &relay_map(11, 22), None).await;
    let mut bob = Host::start(UdpSocket::bind((LOCAL, 0)).await.unwrap(), 22, &relay_map(22, 11), None).await;
    let mut tasks = vec![];
    for h in [&alice, &bob] {
        let (server, client) = duplex(32768);
        let relay = relay.clone();
        let device = h.handle.clone();
        tasks.push(tokio::spawn(async move {
            let _ = relay.serve(server).await;
        }));
        tasks.push(tokio::spawn(async move {
            let _ = device.attach(2, client).await;
        }));
    }
    timeout(Duration::from_secs(3), async {
        while alice.handle.status().await.unwrap().relays != 1 || bob.handle.status().await.unwrap().relays != 1 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both clients must register");
    assert_eq!(alice.handle.status().await.unwrap().direct, 0);
    alice.deliver(&mut bob, udp(11, 22)).await;
    assert!(relay.take_usage().up > 0);
    let details = bob.handle.details().await.unwrap();
    let stats = &details.relays[0];
    assert_eq!(stats.connects, 1);
    assert!(stats.tx_bytes >= 92 && stats.rx_bytes >= 148);
    assert!(stats.tx_frames >= 1 && stats.rx_frames >= 2);
    assert_eq!(stats.drops, 0);
    assert!(alice.handle.details().await.unwrap().bind.stripped_obf > 0);
    timeout(Duration::from_secs(9), async {
        while alice.handle.status().await.unwrap().direct == 0 || bob.handle.status().await.unwrap().direct == 0 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("WATCH, SEEN, CALL, PUNCH and PONG must establish a direct path");
    // Re-measure one side while preserving both the relay and AWG session.
    alice.handle.network_changed().await.unwrap();
    let pending = alice.handle.status().await.unwrap();
    assert_eq!((pending.direct, pending.relays), (0, 1));
    alice.deliver(&mut bob, udp(11, 22)).await;
    // A fresh call within five seconds of the previous inbound call
    // is ignored. Allow time for the ordinary unanswered-call retry.
    timeout(Duration::from_secs(14), async {
        while alice.handle.status().await.unwrap().direct == 0 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("a moving peer should be able to rejoin");
    relay.shutdown();
    for task in tasks {
        timeout(Duration::from_secs(2), task).await.unwrap().unwrap();
    }
    timeout(Duration::from_secs(2), async {
        while alice.handle.status().await.unwrap().relays != 0 || bob.handle.status().await.unwrap().relays != 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    alice.deliver(&mut bob, udp(11, 22)).await;
    alice.stop().await;
    bob.stop().await;
}

fn two_relays(me: u8, other: u8) -> DeviceMap {
    let mut m = map(me, other);
    let example: DeviceMap =
        serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    m.relays = example.relays;
    let a = &mut m.relays[0];
    a.name = "A".into();
    a.key = URL_SAFE_NO_PAD.encode(public_key([33; 32]));
    a.token = URL_SAFE_NO_PAD.encode([44; 32]);
    a.reality.as_mut().unwrap().address = LOCAL.to_string();
    let mut b = a.clone();
    b.name = "B".into();
    b.id = "f55869e9-aae5-4f10-9206-961f4bcc5f2b".into();
    b.key = URL_SAFE_NO_PAD.encode(public_key([55; 32]));
    b.path = 3;
    m.relays.push(b);
    m
}

fn relay(secret: u8) -> Relay {
    Relay::new(
        Transport::Reality,
        [secret; 32],
        [44; 32],
        [public_key([11; 32]), public_key([22; 32])],
    )
    .unwrap()
}

async fn register(host: &Host, relay: &Relay, path: u8) {
    let (server, client) = duplex(32768);
    let relay = relay.clone();
    let handle = host.handle.clone();
    tokio::spawn(async move { relay.serve(server).await });
    tokio::spawn(async move { handle.attach(path, client).await });
    timeout(Duration::from_secs(2), async {
        while host.handle.details().await.unwrap().relays[(path - 2) as usize]
            .entrance
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Relay did not confirm registration");
}

#[tokio::test(start_paused = true)]
async fn map_checks_find_a_shared_relay_lose_and_recover_an_idle_peer_then_stop() {
    let a = relay(33);
    let b = relay(55);
    let alice = Host::start(
        UdpSocket::bind((LOCAL, 0)).await.unwrap(),
        11,
        &two_relays(11, 22),
        None,
    )
    .await;
    let bob = Host::start(
        UdpSocket::bind((LOCAL, 0)).await.unwrap(),
        22,
        &two_relays(22, 11),
        None,
    )
    .await;
    register(&alice, &a, 2).await;
    register(&alice, &b, 3).await;
    register(&bob, &b, 3).await;
    let snapshot = || async { alice.handle.details().await.unwrap().peers.remove(0) };
    assert!(
        snapshot()
            .await
            .paths
            .iter()
            .all(|p| p.last_pong.is_none() && p.probes_sent == 0)
    );
    // A is local only. Multiple viewers share one check.
    for _ in 0..10 {
        alice.handle.probe_map();
    }
    sleep(Duration::from_millis(100)).await;
    let missing = snapshot().await;
    assert_eq!(missing.paths[0].down_reason, Some("peer-gone"));
    assert_eq!((missing.paths[0].probes_sent, missing.paths[1].probes_sent), (1, 0));
    sleep(Duration::from_secs(5)).await;
    alice.handle.probe_map();
    sleep(Duration::from_millis(100)).await;
    let online = snapshot().await;
    assert_eq!(online.relay.as_deref(), Some("B"));
    assert!(online.paths[1].last_pong.is_some());
    assert_eq!(online.paths[1].down_reason, None);
    assert_eq!(online.direct.state, "asleep");
    assert_eq!(online.traffic.last_handshake, None);
    assert_eq!(bob.handle.details().await.unwrap().peers[0].direct.state, "asleep");
    b.set_devices([public_key([11; 32])]);
    sleep(Duration::from_secs(5)).await;
    alice.handle.probe_map();
    sleep(Duration::from_millis(100)).await;
    assert_eq!(snapshot().await.paths[1].down_reason, Some("peer-gone"));
    // The peer rejoins on A. No application packet is necessary.
    register(&bob, &a, 2).await;
    sleep(Duration::from_secs(5)).await;
    alice.handle.probe_map();
    sleep(Duration::from_millis(100)).await;
    let back = snapshot().await;
    assert_eq!(back.relay.as_deref(), Some("A"));
    assert_eq!(back.paths[0].down_reason, None);
    assert!(back.paths[0].last_pong.is_some());
    for _ in 0..6 {
        sleep(Duration::from_secs(3)).await;
        let idle = snapshot().await;
        assert_eq!((idle.paths[0].probes_sent, idle.paths[1].probes_sent), (2, 2));
        assert_eq!(idle.traffic.last_handshake, None);
        assert_eq!(idle.direct.state, "asleep");
    }
    assert!(snapshot().await.paths[0].last_pong.unwrap() >= Duration::from_secs(18));
    alice.stop().await;
    bob.stop().await;
}

#[tokio::test]
async fn the_first_packet_finds_the_shared_relay_before_rekey() {
    let a = relay(33);
    let b = relay(55);
    let alice = Host::start(
        UdpSocket::bind((LOCAL, 0)).await.unwrap(),
        11,
        &two_relays(11, 22),
        None,
    )
    .await;
    let mut bob = Host::start(
        UdpSocket::bind((LOCAL, 0)).await.unwrap(),
        22,
        &two_relays(22, 11),
        None,
    )
    .await;
    register(&alice, &a, 2).await;
    register(&bob, &b, 3).await;
    register(&alice, &b, 3).await;
    assert_eq!(
        alice.handle.details().await.unwrap().peers[0].relay.as_deref(),
        Some("A")
    );

    // A is healthy, but has no registration for Bob. A single datagram
    // must arrive through B before WireGuard retries five seconds later.
    alice.deliver(&mut bob, udp(11, 22)).await;
    assert_eq!(
        alice.handle.details().await.unwrap().peers[0].relay.as_deref(),
        Some("B")
    );
    assert!(timeout(Duration::from_millis(100), bob.rx.recv()).await.is_err());
    assert_eq!(alice.handle.status().await.unwrap().relays, 2);
    alice.stop().await;
    bob.stop().await;
}

// Keep control of the registration and the negative acknowledgements
// without substituting the device or its WireGuard implementation.
async fn link(host: &Host, path: u8, secret: u8) -> tokio::io::DuplexStream {
    use abyss_wire::{Frame, link, stream};
    let (mut server, client) = duplex(32768);
    let handle = host.handle.clone();
    tokio::spawn(async move { handle.attach(path, client).await });
    let Frame::Hello(hello) = stream::read_frame(&mut server).await.unwrap() else {
        panic!("HELLO")
    };
    let mut acceptor = link::Server::new(link::Transport::Reality, [secret; 32], [44; 32], 0).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    let (_, welcome) = acceptor.accept(&hello, now, |k| *k == public_key([11; 32])).unwrap();
    stream::write_frame(&mut server, &Frame::Welcome(welcome))
        .await
        .unwrap();
    timeout(Duration::from_secs(1), async {
        while host.handle.details().await.unwrap().relays[(path - 2) as usize]
            .entrance
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server
}

async fn initiation(stream: &mut tokio::io::DuplexStream, size: usize) -> Vec<u8> {
    loop {
        if let abyss_wire::Frame::Send { payload, key, .. } = abyss_wire::stream::read_frame(stream).await.unwrap()
            && key == public_key([22; 32])
            && payload.len() == size
        {
            return payload;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_gone_peer_gets_one_attempt_per_relay_even_when_the_second_registers_late() {
    use abyss_wire::{Frame, stream::write_frame};
    let gone = Frame::PeerGone(public_key([22; 32]));
    for revoke in [false, true] {
        let mut m = two_relays(11, 22);
        let size = 148 + m.awg.s1;
        let alice = Host::start(UdpSocket::bind((LOCAL, 0)).await.unwrap(), 11, &m, None).await;
        let mut a = link(&alice, 2, 33).await;
        alice.tx.send(udp(11, 22)).await.unwrap();
        let original = timeout(Duration::from_secs(1), initiation(&mut a, size)).await.unwrap();
        write_frame(&mut a, &gone).await.unwrap();
        sleep(Duration::from_millis(100)).await;
        if revoke {
            let peers = std::mem::take(&mut m.peers);
            alice.handle.apply(m.clone()).await.unwrap();
            m.peers = peers;
            alice.handle.apply(m).await.unwrap();
        }
        let mut b = link(&alice, 3, 55).await;
        if !revoke {
            assert_eq!(
                timeout(Duration::from_secs(1), initiation(&mut b, size)).await.unwrap(),
                original
            );
        }
        for stream in [&mut a, &mut b] {
            write_frame(stream, &gone).await.unwrap();
            write_frame(stream, &gone).await.unwrap();
        }
        for stream in [&mut a, &mut b] {
            assert!(
                timeout(Duration::from_millis(400), initiation(stream, size))
                    .await
                    .is_err()
            );
        }
        alice.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn replacing_a_lane_before_housekeeping_cannot_strand_a_handshake() {
    let m = two_relays(11, 22);
    let size = 148 + m.awg.s1;
    let alice = Host::start(UdpSocket::bind((LOCAL, 0)).await.unwrap(), 11, &m, None).await;
    let mut a = link(&alice, 2, 33).await;
    let mut b = link(&alice, 3, 55).await;
    alice.tx.send(udp(11, 22)).await.unwrap();
    let original = timeout(Duration::from_secs(1), initiation(&mut a, size)).await.unwrap();

    // A new queue can replace the old one before tick observes it closed.
    // We must not wait for a response on a lane that is no longer current.
    let mut next_a = link(&alice, 2, 33).await;
    assert_eq!(
        timeout(Duration::from_secs(1), initiation(&mut b, size)).await.unwrap(),
        original
    );
    assert!(
        timeout(Duration::from_millis(400), initiation(&mut next_a, size))
            .await
            .is_err()
    );
    alice.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_full_lane_queue_does_not_lose_the_first_handshake() {
    use abyss_wire::{
        Frame,
        probe::{Keys, Message},
        stream::write_frame,
    };

    let mut m = two_relays(11, 22);
    let size = 148 + m.awg.s1;
    for n in 60..124 {
        let mut peer = map(11, n).peers.remove(0);
        peer.id = format!("6706e17c-ab18-49dd-ad90-706d93f62d{n:02x}");
        peer.name = format!("load-{n}");
        m.peers.push(peer);
    }
    let alice = Host::start(UdpSocket::bind((LOCAL, 0)).await.unwrap(), 11, &m, None).await;
    let mut a = link(&alice, 2, 33).await;
    let mut b = link(&alice, 3, 55).await;
    // Leave A's writer blocked. Authenticated PINGs from the other
    // computers fill that lane's real queue with replies, not B's.
    for n in 60..124 {
        let mut keys = Keys::new([n; 32], public_key([11; 32])).unwrap();
        let key = public_key([n; 32]);
        for seq in 0..32 {
            let payload = keys.seal(m.awg.s4, &Message::ping(2, seq, 0)).unwrap();
            write_frame(&mut a, &Frame::Recv { key, lane: 0, payload })
                .await
                .unwrap();
        }
        if alice.handle.details().await.unwrap().relays[0].drops > 0 {
            break;
        }
    }
    let before = alice.handle.details().await.unwrap();
    assert!(before.relays[0].drops > 0);
    assert_eq!(before.relays[1].drops, 0);
    alice.tx.send(udp(11, 22)).await.unwrap();
    timeout(Duration::from_secs(1), initiation(&mut b, size)).await.unwrap();
    assert!(
        timeout(Duration::from_millis(400), initiation(&mut b, size))
            .await
            .is_err()
    );
    alice.stop().await;
}

type Offers = mpsc::Receiver<(usize, tokio::io::DuplexStream)>;

async fn managed() -> (Host, DeviceMap, Offers) {
    managed_with_buffer(16384).await
}

async fn managed_with_buffer(size: usize) -> (Host, DeviceMap, Offers) {
    let mut m = map(11, 22);
    let sample: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    m.relays = sample.relays;
    let r = &mut m.relays[0];
    r.key = URL_SAFE_NO_PAD.encode(public_key([33; 32]));
    r.token = URL_SAFE_NO_PAD.encode([44; 32]);
    r.reality.as_mut().unwrap().address = LOCAL.to_string();
    r.entrances = serde_json::from_value(serde_json::json!([{"address":"127.0.0.1","port":8443}])).unwrap();
    let host = Host::start(UdpSocket::bind((LOCAL, 0)).await.unwrap(), 11, &m, None).await;
    let (send, offers) = mpsc::channel(4);
    let handle = host.handle.clone();
    tokio::spawn(async move {
        handle
            .maintain(2, move |_, index| {
                let send = send.clone();
                async move {
                    let (client, server) = duplex(size);
                    send.send((index, server)).await.unwrap();
                    Ok(client)
                }
            })
            .await
            .unwrap();
    });
    (host, m, offers)
}

async fn offered(offers: &mut Offers, index: usize, token: u8) -> (tokio::io::DuplexStream, abyss_wire::Frame) {
    use abyss_wire::{Frame, link};
    let (n, mut conn) = timeout(Duration::from_secs(6), offers.recv()).await.unwrap().unwrap();
    assert_eq!(n, index);
    let Frame::Hello(hello) = abyss_wire::stream::read_frame(&mut conn).await.unwrap() else {
        panic!("HELLO")
    };
    let mut server = link::Server::new(link::Transport::Reality, [33; 32], [token; 32], 0).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    let (session, welcome) = server.accept(&hello, now, |k| *k == public_key([11; 32])).unwrap();
    assert_eq!(session.lane, 2);
    (conn, Frame::Welcome(welcome))
}

async fn registered(offers: &mut Offers) -> tokio::io::DuplexStream {
    let (mut conn, welcome) = offered(offers, 0, 44).await;
    abyss_wire::stream::write_frame(&mut conn, &welcome).await.unwrap();
    // An idle peer no longer sends probes. A single authenticated ping
    // elicits one reply to start the lane's unanswered-write timer.
    let mut codec = abyss_wire::probe::Keys::new([22; 32], public_key([11; 32])).unwrap();
    let payload = codec.seal(16, &abyss_wire::probe::Message::ping(2, 1, 1)).unwrap();
    abyss_wire::stream::write_frame(
        &mut conn,
        &abyss_wire::Frame::Recv {
            key: public_key([22; 32]),
            lane: 0,
            payload,
        },
    )
    .await
    .unwrap();
    conn
}

#[tokio::test(start_paused = true)]
async fn the_first_ready_relay_takes_the_unsent_initiation_once_before_rekey() {
    use abyss_wire::{
        Frame,
        stream::{read_frame, write_frame},
    };
    for (age, remove, want) in [(150, false, 1), (5000, false, 0), (100, true, 0)] {
        let (host, mut map, mut offers) = managed().await;
        let (mut stream, welcome) = offered(&mut offers, 0, 44).await;
        host.tx.send(udp(11, 22)).await.unwrap();
        timeout(Duration::from_millis(100), async {
            while host.handle.status().await.unwrap().tun_rx == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(host.handle.status().await.unwrap().relays, 0);
        if remove {
            let peers = std::mem::take(&mut map.peers);
            host.handle.apply(map.clone()).await.unwrap();
            map.peers = peers;
            host.handle.apply(map.clone()).await.unwrap();
        }
        sleep(Duration::from_millis(age)).await;
        write_frame(&mut stream, &welcome).await.unwrap();
        let mut sent = 0;
        let _ = timeout(Duration::from_millis(300), async {
            loop {
                if let Frame::Send { payload, key, .. } = read_frame(&mut stream).await.unwrap()
                    && key == public_key([22; 32])
                    && payload.len() == 148 + map.awg.s1
                {
                    sent += 1;
                }
            }
        })
        .await;
        assert_eq!(host.handle.status().await.unwrap().relays, 1);
        assert_eq!(sent, want, "age {age} ms, peer removed {remove}");
        host.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn forwarder_handover_buffers_awg_until_welcome_even_when_old_is_closed() {
    use abyss_wire::Frame;
    use abyss_wire::stream::{read_frame, write_frame};
    let (host, _, mut offers) = managed().await;
    let mut old = registered(&mut offers).await;
    let mut questions = 0;
    while questions < 2 {
        if matches!(read_frame(&mut old).await.unwrap(), Frame::Ping(_)) {
            questions += 1
        }
    }
    let (mut new, welcome) = offered(&mut offers, 1, 44).await;
    write_frame(&mut old, &Frame::Close(2)).await.unwrap();
    drop(old);
    host.tx.send(udp(11, 22)).await.unwrap();
    sleep(Duration::from_millis(300)).await;
    assert_eq!(host.handle.status().await.unwrap().tun_rx, 31);
    assert_eq!(host.handle.details().await.unwrap().relays[0].entrance, Some(0));
    assert!(timeout(Duration::from_millis(100), read_frame(&mut new)).await.is_err());
    write_frame(&mut new, &welcome).await.unwrap();
    timeout(Duration::from_millis(500), async {
        loop {
            if let Frame::Send { payload, key, .. } = read_frame(&mut new).await.unwrap()
                && key == public_key([22; 32])
                && payload.len() == 148 + 31
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    let details = host.handle.details().await.unwrap();
    assert_eq!(details.relays[0].entrance, Some(1));
    assert_eq!(details.relays[0].connects, 1);
    assert_eq!(details.relays[0].extra["entrance_changes"], 1);
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stalled_write_can_move_the_queue_without_reconnecting() {
    use abyss_wire::stream::write_frame;
    let (host, map, mut offers) = managed_with_buffer(16).await;
    // The remote reads through HELLO and then stops. Only a prefix of
    // the first reply fits, leaving no room to send a PING behind it.
    let _old = registered(&mut offers).await;
    assert!(timeout(Duration::from_millis(2900), offers.recv()).await.is_err());
    let (mut new, welcome) = timeout(Duration::from_secs(2), offered(&mut offers, 1, 44))
        .await
        .unwrap();
    host.tx.send(udp(11, 22)).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    let before = host.handle.details().await.unwrap();
    assert_eq!(before.relays[0].entrance, Some(0));
    assert!(before.relays[0].extra["queue_frames"] > 0);
    write_frame(&mut new, &welcome).await.unwrap();
    timeout(Duration::from_millis(500), initiation(&mut new, 148 + map.awg.s1))
        .await
        .unwrap();
    let after = host.handle.details().await.unwrap();
    assert_eq!(after.relays[0].entrance, Some(1));
    assert_eq!(after.relays[0].connects, 1);
    assert_eq!(after.relays[0].extra["entrance_changes"], 1);
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stalled_write_resumes_at_the_same_byte_after_an_unsuccessful_handover() {
    use abyss_wire::{
        Frame,
        stream::{read_frame, write_frame},
    };
    let (host, _, mut offers) = managed_with_buffer(16).await;
    let mut old = registered(&mut offers).await;
    let (new, _) = offered(&mut offers, 1, 44).await;
    drop(new);
    // Replaying the prefix would corrupt the first frame or the next one.
    write_frame(&mut old, &Frame::Ping(8)).await.unwrap();
    timeout(Duration::from_millis(500), async {
        assert!(matches!(read_frame(&mut old).await.unwrap(), Frame::Send { .. }));
        assert_eq!(read_frame(&mut old).await.unwrap(), Frame::Pong(8));
    })
    .await
    .unwrap();
    let info = host.handle.details().await.unwrap();
    assert_eq!(info.relays[0].entrance, Some(0));
    assert_eq!(info.relays[0].connects, 1);
    assert_eq!(info.relays[0].extra["entrance_changes"], 0);
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn incoming_frames_clear_a_stalled_writes_timer_even_with_an_alternate_entrance() {
    use abyss_wire::{
        Frame,
        stream::{read_frame, write_frame},
    };
    let (host, _, mut offers) = managed_with_buffer(16).await;
    let mut old = registered(&mut offers).await;
    // The write is still blocked. A healthy Relay sends a PING every
    // five seconds, longer than the ordinary three probe intervals.
    for token in 1..=4 {
        sleep(Duration::from_secs(if token == 1 { 2 } else { 5 })).await;
        write_frame(&mut old, &Frame::Ping(token)).await.unwrap();
        assert!(offers.try_recv().is_err());
    }
    timeout(Duration::from_millis(500), async {
        assert!(matches!(read_frame(&mut old).await.unwrap(), Frame::Send { .. }));
        for token in 1..=4 {
            assert_eq!(read_frame(&mut old).await.unwrap(), Frame::Pong(token));
        }
    })
    .await
    .unwrap();
    let info = host.handle.details().await.unwrap();
    assert_eq!(info.relays[0].extra["entrance_tries"], 0);
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn forged_welcome_cannot_replace_a_slow_lane() {
    use abyss_wire::Frame;
    use abyss_wire::stream::{read_frame, write_frame};
    let (host, _, mut offers) = managed().await;
    let mut old = registered(&mut offers).await;
    let (mut new, _) = offered(&mut offers, 1, 44).await;
    write_frame(&mut new, &Frame::Welcome(vec![0; 128])).await.unwrap();
    assert!(read_frame(&mut new).await.is_err());
    write_frame(&mut old, &Frame::Ping(739)).await.unwrap();
    timeout(Duration::from_millis(250), async {
        while read_frame(&mut old).await.unwrap() != Frame::Pong(739) {}
    })
    .await
    .unwrap();
    assert_eq!(host.handle.details().await.unwrap().relays[0].entrance, Some(0));
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn rename_watch_and_peer_updates_preserve_stream_but_key_rotation_replaces_it() {
    use abyss_wire::Frame;
    use abyss_wire::stream::{read_frame, write_frame};
    let (host, mut map, mut offers) = managed().await;
    let mut stream = registered(&mut offers).await;
    assert!(matches!(read_frame(&mut stream).await.unwrap(), Frame::Send { .. }));
    map.relays[0].name = "renamed".into();
    map.relays[0].watch.as_mut().unwrap().from += 5;
    map.peers.clear();
    let mut extra = map.relays[0].clone();
    extra.path = 3;
    extra.id = "f55869e9-aae5-4f10-9206-961f4bcc5f2b".into();
    extra.key = URL_SAFE_NO_PAD.encode(public_key([55; 32]));
    extra.name = "extra".into();
    map.relays.push(extra);
    host.handle.apply(map.clone()).await.unwrap();
    write_frame(&mut stream, &Frame::Ping(1234)).await.unwrap();
    timeout(Duration::from_millis(200), async {
        while read_frame(&mut stream).await.unwrap() != Frame::Pong(1234) {}
    })
    .await
    .unwrap();
    let status = host.handle.details().await.unwrap();
    assert_eq!(status.relays[0].name, "renamed");
    assert_eq!(status.relays[0].entrance, Some(0));
    assert_eq!(status.relays[1].entrance, None);
    assert_eq!(status.relays[0].connects, 1);
    assert!(status.relays[0].tx_frames > 0);
    assert_eq!(status.relays[1].connects, 0);
    assert!(status.peers.is_empty());
    assert!(offers.try_recv().is_err());
    map.relays[0].token = URL_SAFE_NO_PAD.encode([45; 32]);
    host.handle.apply(map).await.unwrap();
    let (mut replacement, welcome) = offered(&mut offers, 0, 45).await;
    assert_eq!(host.handle.status().await.unwrap().relays, 0);
    let fresh = host.handle.details().await.unwrap();
    assert_eq!((fresh.relays[0].connects, fresh.relays[0].tx_frames), (0, 0));
    write_frame(&mut replacement, &welcome).await.unwrap();
    write_frame(&mut replacement, &Frame::Ping(45)).await.unwrap();
    assert_eq!(read_frame(&mut replacement).await.unwrap(), Frame::Pong(45));
    assert_eq!(host.handle.status().await.unwrap().relays, 1);
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failed_initial_handshake_tries_every_entrance_before_backoff() {
    let (host, _, mut offers) = managed().await;
    let (first, _) = offered(&mut offers, 0, 44).await;
    drop(first);
    let (second, _) = timeout(Duration::from_millis(100), offered(&mut offers, 1, 44))
        .await
        .unwrap();
    drop(second);
    // After a complete failed round the lane must not spin.
    // The first 500 ms delay has 20% jitter.
    assert!(timeout(Duration::from_millis(399), offers.recv()).await.is_err());
    let mut ready = registered(&mut offers).await;
    let _ = abyss_wire::stream::read_frame(&mut ready).await.unwrap();
    let details = host.handle.details().await.unwrap();
    let stats = &details.relays[0];
    assert_eq!((stats.connects, stats.failures), (1, 2));
    assert_eq!(stats.last_error, Some("registration failed"));
    assert!(stats.tx_frames > 0);
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn traffic_without_a_route_wakes_one_retry_and_resets_the_backoff() {
    use tokio::time::Instant;
    let (host, _, mut offers) = managed().await;
    for round in 0..4 {
        let (first, _) = offered(&mut offers, 0, 44).await;
        drop(first);
        let (second, _) = offered(&mut offers, 1, 44).await;
        drop(second);
        // 500, 1000, 2000, 4000 ms with +/-20 percent jitter.
        sleep(Duration::from_millis(380 * (1 << round))).await;
        assert!(offers.try_recv().is_err());
        if round == 3 {
            let down = host.handle.details().await.unwrap();
            assert_eq!(down.relays[0].state, "down");
            assert_eq!(down.relays[0].failures, 8);
            host.tx.send(udp(11, 22)).await.unwrap();
            let (next, _) = timeout(Duration::from_millis(150), offered(&mut offers, 0, 44))
                .await
                .unwrap();
            let connecting = host.handle.details().await.unwrap();
            assert_eq!(connecting.relays[0].state, "connecting");
            drop(next);
            let (fallback, _) = offered(&mut offers, 1, 44).await;
            drop(fallback);
            let retry = Instant::now();
            let _retry = timeout(Duration::from_millis(650), registered(&mut offers))
                .await
                .unwrap();
            assert!(retry.elapsed() >= Duration::from_millis(400));
        }
    }
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn removal_cancels_both_pending_welcomes() {
    use abyss_wire::stream::read_frame;
    let (host, mut m, mut offers) = managed().await;
    let (mut pending, _) = offered(&mut offers, 0, 44).await;
    let (mut peer, client) = duplex(8192);
    let handle = host.handle.clone();
    let attached = tokio::spawn(async move { handle.attach(2, client).await });
    assert!(matches!(
        read_frame(&mut peer).await.unwrap(),
        abyss_wire::Frame::Hello(_)
    ));
    m.relays.clear();
    host.handle.apply(m).await.unwrap();
    timeout(Duration::from_millis(100), async {
        assert!(read_frame(&mut pending).await.is_err());
        assert!(read_frame(&mut peer).await.is_err());
        attached.await.unwrap().unwrap();
        assert!(offers.recv().await.is_none());
    })
    .await
    .unwrap();
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn reconnect_remembers_the_entrance_verified_during_a_detour() {
    use abyss_wire::stream::write_frame;
    let (host, _, mut offers) = managed().await;
    let _old = registered(&mut offers).await;
    let (mut new, welcome) = offered(&mut offers, 1, 44).await;
    write_frame(&mut new, &welcome).await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(host.handle.details().await.unwrap().relays[0].entrance, Some(1));
    drop(new);
    // The entrance after number one is zero, even though this lane initially
    // connected to zero before switching over.
    let _again = registered(&mut offers).await;
    host.stop().await;
}

#[tokio::test(start_paused = true)]
async fn handover_delivers_what_the_old_stream_still_carries_behind_a_pong() {
    use abyss_wire::Frame;
    use abyss_wire::stream::{read_frame, write_frame};
    let (host, _, mut offers) = managed().await;
    let mut old = registered(&mut offers).await;
    let mut questions = vec![];
    while questions.len() < 2 {
        if let Frame::Ping(token) = read_frame(&mut old).await.unwrap() {
            questions.push(token);
        }
    }
    let (mut new, welcome) = offered(&mut offers, 1, 44).await;
    write_frame(&mut new, &welcome).await.unwrap();
    sleep(Duration::from_millis(10)).await;
    assert_eq!(host.handle.details().await.unwrap().relays[0].entrance, Some(1));
    let late = Frame::Recv {
        lane: 0,
        key: [7; 32],
        payload: vec![1; 40],
    };
    for frame in [
        &late,
        &Frame::Pong(questions[0]),
        &Frame::PeerGone(public_key([22; 32])),
        &late,
        &Frame::Ping(5),
        &Frame::Pad(vec![0; 9]),
        &late,
        &Frame::Close(2),
    ] {
        write_frame(&mut old, frame).await.unwrap();
    }
    sleep(Duration::from_millis(10)).await;
    let details = host.handle.details().await.unwrap();
    // The device counts the packets of an unknown sender one by one.
    assert_eq!(details.bind.lane_unknown, 3);
    // The old stream must not change the live entrance or the peer's
    // reachability on the new registration.
    assert_eq!(details.relays[0].entrance, Some(1));
    let path = details.peers[0].paths.iter().find(|p| p.id == 2).unwrap();
    assert_ne!(path.down_reason, Some("peer-gone"));
    host.stop().await;
}

#[tokio::test]
async fn expiration_keeps_tun_handle_and_rejects_stale_traffic_until_refresh() {
    let (host, mut m, mut offers) = managed().await;
    let mut conn = registered(&mut offers).await;
    abyss_wire::stream::read_frame(&mut conn).await.unwrap();
    assert_eq!(host.handle.status().await.unwrap().relays, 1);
    let fresh = m.clone();
    m.expires_at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 2;
    host.handle.apply(m.clone()).await.unwrap();
    timeout(Duration::from_secs(3), async {
        while host.handle.status().await.unwrap().relays != 0 {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    let details = host.handle.details().await.unwrap();
    assert!(details.peers.is_empty() && details.relays.is_empty() && details.events.is_empty());
    assert!(offers.recv().await.is_none());
    assert!(host.handle.apply(m).await.is_err());
    host.tx.send(udp(11, 22)).await.unwrap();
    sleep(Duration::from_millis(30)).await;
    assert_eq!(host.handle.status().await.unwrap().tun_rx, 0);
    let mut stale = fresh.clone();
    stale.issued_at -= 1;
    assert!(host.handle.apply(stale).await.is_err());
    host.handle.apply(fresh).await.unwrap();
    assert_eq!(host.handle.status().await.unwrap().peers, 1);
    host.tx.send(udp(11, 22)).await.unwrap();
    sleep(Duration::from_millis(30)).await;
    assert_eq!(host.handle.status().await.unwrap().tun_rx, 31);
    host.stop().await;
}

#[tokio::test]
async fn after_restart_a_peer_rebuilds_the_session_without_local_application_traffic() {
    let a = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let b = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let mut alice = Host::start(a, 11, &map(11, 22), Some(b_addr)).await;
    let bob = Host::start(b, 22, &map(22, 11), Some(a_addr)).await;
    bob.deliver(&mut alice, udp(22, 11)).await;
    bob.stop().await;
    let restart = std::time::Instant::now();
    let mut restarted = Host::start(UdpSocket::bind(b_addr).await.unwrap(), 22, &map(22, 11), Some(a_addr)).await;
    // The responder does not switch sessions until it receives the
    // initiator's first authenticated transport packet (a keepalive).
    timeout(Duration::from_secs(6), async {
        for host in [&restarted, &alice] {
            while host.handle.details().await.unwrap().peers[0]
                .traffic
                .last_handshake
                .is_none_or(|age| age > restart.elapsed())
            {
                sleep(Duration::from_millis(20)).await;
            }
        }
    })
    .await
    .expect("the old session reported by an authenticated ping must trigger a fresh handshake");
    alice.deliver(&mut restarted, udp(11, 22)).await;
    restarted.stop().await;
    alice.stop().await;
}
