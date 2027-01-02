//! The peer and relay emulate NAT observations over actual Noise lanes and
//! UDP sockets. Predicted ports use loopback. The isolated IPv6 test uses a dummy NIC.
use abyss_device::{Device, DeviceHandle, public_key};
use abyss_protocol::DeviceMap;
use abyss_wire::stream::{read_frame, write_frame};
use abyss_wire::{
    Control, Frame, link,
    probe::{Keys, Kind, Message, Offer, Window},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{DuplexStream, duplex},
    net::UdpSocket,
    sync::mpsc,
    time::{sleep, timeout},
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const TRANSLATED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const WAN: Ipv4Addr = Ipv4Addr::new(10, 12, 13, 16);

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

fn fixture() -> DeviceMap {
    let mut map: DeviceMap =
        serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    map.issued_at = now().as_secs();
    map.expires_at = map.issued_at + 600;
    map.this.key = URL_SAFE_NO_PAD.encode(public_key([11; 32]));
    map.peers.truncate(1);
    map.peers[0].key = URL_SAFE_NO_PAD.encode(public_key([22; 32]));
    map.peers[0].accepts = vec!["*".into()];
    map.relays[0].key = URL_SAFE_NO_PAD.encode(public_key([33; 32]));
    map.relays[0].token = URL_SAFE_NO_PAD.encode([44; 32]);
    map
}

struct Link {
    map: DeviceMap,
    handle: DeviceHandle,
    stream: DuplexStream,
    watches: Vec<UdpSocket>,
    peer: Keys,
    window: Window,
    input: mpsc::Sender<Vec<u8>>,
    _output: mpsc::Receiver<Vec<u8>>,
}

impl Link {
    async fn start(relay: IpAddr, addr: Ipv4Addr) -> Self {
        Self::with_ports(relay, addr, 3).await
    }
    async fn with_ports(relay: IpAddr, addr: Ipv4Addr, count: u16) -> Self {
        Self::on_network(relay, addr, count, None).await
    }
    async fn on_network(relay: IpAddr, addr: Ipv4Addr, count: u16, addresses: Option<&[String]>) -> Self {
        let mut map = fixture();
        let mut watches = Vec::new();
        // Systems give out higher ports, on Windows one after the other.
        static NEXT: AtomicU16 = AtomicU16::new(30_000);
        for _ in 0..50 {
            let port = NEXT.fetch_add(count, Ordering::Relaxed);
            let last = port + count - 1;
            let Ok(s) = UdpSocket::bind((relay, port)).await else {
                continue;
            };
            watches = vec![s];
            for next in port + 1..=last {
                let Ok(socket) = UdpSocket::bind((relay, next)).await else {
                    break;
                };
                watches.push(socket);
            }
            if watches.len() == usize::from(count) {
                map.relays[0].watch.as_mut().unwrap().from = port;
                map.relays[0].watch.as_mut().unwrap().to = last;
                break;
            }
        }
        assert_eq!(watches.len(), usize::from(count));
        map.relays[0].reality.as_mut().unwrap().address = relay.to_string();
        Self::open(map, watches, addr, addresses).await
    }
    /// The relay is behind a server that passes on nothing but WebSockets.
    #[cfg(target_os = "linux")]
    async fn without_udp(addr: Ipv4Addr) -> Self {
        let mut map = fixture();
        let relay = &mut map.relays[0];
        relay.reality = None;
        relay.watch = None;
        relay.url = "wss://relay.example.com/063a61c3-7635-4a78-af4a-64804a13d619".into();
        Self::open(map, Vec::new(), addr, None).await
    }
    async fn open(map: DeviceMap, watches: Vec<UdpSocket>, addr: Ipv4Addr, addresses: Option<&[String]>) -> Self {
        let mut device = Device::new([11; 32], &map).unwrap();
        if let Some(addresses) = addresses {
            device.set_local_addresses(addresses);
        }
        let handle = device.handle();
        let (input, rx) = mpsc::channel(10);
        let (tx, output) = mpsc::channel(10);
        let socket = UdpSocket::bind((addr, 0)).await.unwrap();
        tokio::spawn(device.run(socket, rx, tx));
        let stream = Self::attach(&handle, &map).await;
        Self {
            map,
            handle,
            stream,
            watches,
            peer: Keys::new([22; 32], public_key([11; 32])).unwrap(),
            window: Window::default(),
            input,
            _output: output,
        }
    }
    async fn attach(handle: &DeviceHandle, map: &DeviceMap) -> DuplexStream {
        let transport = if map.relays[0].url.is_empty() {
            link::Transport::Reality
        } else {
            link::Transport::WebSocket
        };
        let (mut stream, client) = duplex(32768);
        let link = handle.clone();
        let started = now().as_millis() as i64;
        tokio::spawn(async move { link.attach(2, client).await });
        let Frame::Hello(hello) = read_frame(&mut stream).await.unwrap() else {
            panic!("HELLO")
        };
        let mut server = link::Server::new(transport, [33; 32], [44; 32], started).unwrap();
        let (_, welcome) = server
            .accept(&hello, now().as_millis() as i64, |k| *k == public_key([11; 32]))
            .unwrap();
        write_frame(&mut stream, &Frame::Welcome(welcome)).await.unwrap();
        stream
    }
    async fn reconnect(&mut self) {
        use tokio::io::AsyncWriteExt;
        self.stream.shutdown().await.unwrap();
        while self.handle.status().await.unwrap().relays != 0 {
            sleep(Duration::from_millis(20)).await;
        }
        self.stream = Self::attach(&self.handle, &self.map).await;
        while self.handle.status().await.unwrap().relays == 0 {
            sleep(Duration::from_millis(20)).await;
        }
    }
    async fn idle_until(&mut self, deadline: tokio::time::Instant) {
        while tokio::time::Instant::now() < deadline {
            write_frame(&mut self.stream, &Frame::Ping(7)).await.unwrap();
            tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + Duration::from_secs(5))).await;
        }
    }

    async fn wake(&self) {
        let mut udp = vec![0; 28];
        udp[0] = 0x45;
        udp[3] = 28;
        udp[8] = 64;
        udp[9] = 17;
        udp[12..16].copy_from_slice(&self.map.this.ipv4.parse::<Ipv4Addr>().unwrap().octets());
        udp[16..20].copy_from_slice(&self.map.peers[0].ipv4.parse::<Ipv4Addr>().unwrap().octets());
        udp[20..22].copy_from_slice(&24001u16.to_be_bytes());
        udp[22..24].copy_from_slice(&443u16.to_be_bytes());
        udp[25] = 8;
        self.input.send(udp).await.unwrap();
    }
    async fn sight(&mut self, ports: [u16; 3]) -> Offer {
        self.wake().await;
        self.watch(ports).await
    }
    async fn watch(&mut self, ports: [u16; 3]) -> Offer {
        let req = self.request().await;
        let pings = self.pings().await;
        self.reply(req, &pings, ports).await;
        self.call().await
    }
    async fn request(&mut self) -> u32 {
        loop {
            if let Frame::Send { key, payload, .. } = read_frame(&mut self.stream).await.unwrap()
                && key == public_key([33; 32])
                && let Ok(Control::Watch { req }) = Control::decode(&payload)
            {
                return req;
            }
        }
    }
    async fn pings(&self) -> Vec<(u32, u8, SocketAddr)> {
        let codec = Keys::new([33; 32], public_key([11; 32])).unwrap();
        let mut replies = Vec::new();
        for _ in 0..250 {
            for (idx, socket) in self.watches.iter().enumerate() {
                let mut packet = [0; 512];
                if let Ok((size, addr)) = socket.try_recv_from(&mut packet) {
                    let ping = codec
                        .open(16, &packet[..size], &mut Window::default(), Instant::now())
                        .unwrap()
                        .expect("a fresh watch ping");
                    assert_eq!((ping.path, ping.kind), (0, Kind::Ping { attempt: None }));
                    replies.push((ping.seq, idx as u8, addr));
                }
            }
            if replies.len() >= 3 {
                break;
            }
            sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(replies.len(), 3);
        replies.sort_by(|a, b| (a.0.wrapping_sub(b.0) as i32).cmp(&0));
        replies
    }
    async fn reply(&mut self, req: u32, pings: &[(u32, u8, SocketAddr)], ports: [u16; 3]) {
        for (&(seq, port, mut addr), mapped) in pings.iter().zip(ports).rev() {
            if mapped != 0 {
                addr = SocketAddr::from((if addr.ip().is_loopback() { TRANSLATED } else { WAN }, mapped));
            }
            self.seen(req, port, seq, addr).await;
        }
    }
    async fn seen(&mut self, req: u32, port: u8, seq: u32, addr: SocketAddr) {
        let payload = Control::Seen { req, port, addr, seq }.encode();
        write_frame(
            &mut self.stream,
            &Frame::Recv {
                key: public_key([33; 32]),
                lane: 0,
                payload,
            },
        )
        .await
        .unwrap();
    }
    async fn call(&mut self) -> Offer {
        loop {
            if let Frame::Send { key, payload, .. } = read_frame(&mut self.stream).await.unwrap()
                && key == public_key([22; 32])
                && let Some(Message {
                    kind: Kind::Call(offer),
                    ..
                }) = self.peer.open(16, &payload, &mut self.window, Instant::now()).unwrap()
            {
                return offer;
            }
        }
    }
    async fn answer(&mut self, offer: Offer) {
        let mut msg = Message::ping(2, 0, 0);
        msg.kind = Kind::Call(offer);
        let payload = self.peer.seal(16, &msg).unwrap();
        write_frame(
            &mut self.stream,
            &Frame::Recv {
                lane: 0,
                key: public_key([22; 32]),
                payload,
            },
        )
        .await
        .unwrap();
    }
    async fn challenge(&mut self, socket: &UdpSocket) -> (Message, SocketAddr) {
        let mut packet = [0; 512];
        let (size, from) = socket.recv_from(&mut packet).await.unwrap();
        let mut ping = self
            .peer
            .open(16, &packet[..size], &mut self.window, Instant::now())
            .unwrap()
            .unwrap();
        assert_eq!(ping.kind, Kind::Ping { attempt: Some(987) });
        ping.kind = Kind::Pong {
            punch: true,
            seen: Some(from),
        };
        (ping, from)
    }
    async fn prove(&mut self, socket: &UdpSocket) {
        let (ping, from) = self.challenge(socket).await;
        let mut stale = ping.clone();
        stale.sent_ns -= 1;
        socket
            .send_to(&self.peer.seal(16, &stale).unwrap(), from)
            .await
            .unwrap();
        sleep(Duration::from_millis(10)).await;
        assert_eq!(self.handle.status().await.unwrap().direct, 0);
        let first = self.peer.seal(16, &ping).unwrap();
        socket.send_to(&first, from).await.unwrap();
        socket.send_to(&first, from).await.unwrap();
        // Even another authenticated frame with exactly the same challenge
        // response cannot confirm an address.
        socket.send_to(&self.peer.seal(16, &ping).unwrap(), from).await.unwrap();
        let (final_ping, source) = self.challenge(socket).await;
        assert_eq!(source, from);
        assert_eq!(self.handle.status().await.unwrap().direct, 0);
        let details = self.handle.details().await.unwrap();
        assert!(details.bind.probes_bad > 0);
        assert_eq!(details.peers[0].direct.state, "punching");
        assert_ne!(final_ping.sent_ns, ping.sent_ns);
        socket
            .send_to(&self.peer.seal(16, &final_ping).unwrap(), from)
            .await
            .unwrap();
        while self.handle.status().await.unwrap().direct != 1 {
            sleep(Duration::from_millis(10)).await;
        }
        let direct = self.handle.details().await.unwrap().peers[0].direct;
        assert_eq!(direct.state, "direct");
        assert!(direct.next_try.is_none());
    }
}

fn response(to: &Offer, address: SocketAddr, step: i8) -> Offer {
    Offer {
        answers: to.attempt,
        attempt: 987,
        at: now().as_secs() as u32,
        rtt_ms: 0,
        nat: if step == 0 { 2 } else { 3 },
        step,
        addresses: vec![(1, address)],
    }
}

// Reserve every possible prediction and spacer. Otherwise a probe can
// reach another test's ephemeral port, with the same fixture identity.
async fn counting_peer(step: u16) -> (SocketAddr, Vec<UdpSocket>, Vec<UdpSocket>) {
    // Systems give out higher ports, on Windows one after the other.
    static NEXT: AtomicU16 = AtomicU16::new(20_000);
    'retry: for _ in 0..50 {
        let port = NEXT.fetch_add(100, Ordering::Relaxed);
        let Ok(first) = UdpSocket::bind((LOCAL, port)).await else {
            continue;
        };
        let observed = port - step;
        let mut targets = vec![first];
        let mut spacers = Vec::new();
        for i in 2..=31 {
            let Ok(socket) = UdpSocket::bind((LOCAL, observed + i * step)).await else {
                continue 'retry;
            };
            targets.push(socket);
        }
        for offset in 1000..1012 {
            let Ok(socket) = UdpSocket::bind((LOCAL, observed + offset)).await else {
                continue 'retry;
            };
            spacers.push(socket);
        }
        return (SocketAddr::from((LOCAL, observed)), targets, spacers);
    }
    panic!("no free loopback port range for a counting router")
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn direct_remembers_the_address_that_confirmed_the_route() {
    timeout(Duration::from_secs(6), async {
        let mut lane = Link::start(LOCAL.into(), Ipv4Addr::UNSPECIFIED).await;
        let call = lane.sight([0; 3]).await;
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        lane.answer(response(&call, peer.local_addr().unwrap(), 0)).await;
        for _ in 0..2 {
            let (pong, source) = lane.challenge(&peer).await;
            // The kernel picks 127.0.0.1 for an unpinned send. Deliver the
            // replies to a different address of the same wildcard socket.
            peer.send_to(&lane.peer.seal(16, &pong).unwrap(), (TRANSLATED, source.port()))
                .await
                .unwrap();
        }
        let mut buf = [0; 2048];
        loop {
            let (n, from) = peer.recv_from(&mut buf).await.unwrap();
            if let Ok(Some(Message {
                kind: Kind::Ping { attempt: None },
                ..
            })) = lane.peer.open(16, &buf[..n], &mut lane.window, Instant::now())
            {
                assert_eq!(from.ip(), TRANSLATED);
                assert_eq!(lane.handle.status().await.unwrap().direct, 1);
                break;
            }
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
async fn replies_from_each_address(peer: IpAddr, destinations: [IpAddr; 2]) {
    let map = fixture();
    let server = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let client = UdpSocket::bind((peer, 0)).await.unwrap();
    let mut device = Device::new([11; 32], &map).unwrap();
    device
        .set_endpoint(map.peers[0].ipv4.parse().unwrap(), client.local_addr().unwrap())
        .unwrap();
    let (_input, rx) = mpsc::channel(1);
    let (tx, _output) = mpsc::channel(1);
    let handle = device.handle();
    tokio::spawn(device.run(server, rx, tx));
    // The second socket is acquired by run(), not by bind().
    handle.status().await.unwrap();
    let mut codec = Keys::new([22; 32], public_key([11; 32])).unwrap();
    let mut window = Window::default();
    let mut buf = [0; 512];
    for (seq, ip) in (1..).zip(destinations) {
        let dest = SocketAddr::new(ip, port);
        let ping = codec.seal(16, &Message::ping(1, seq, 0)).unwrap();
        client.send_to(&ping, dest).await.unwrap();
        loop {
            let (n, from) = client.recv_from(&mut buf).await.unwrap();
            if let Some(Message {
                kind: Kind::Pong { .. },
                seq: echo,
                ..
            }) = codec.open(16, &buf[..n], &mut window, Instant::now()).unwrap()
            {
                assert_eq!((from, echo), (dest, seq));
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wildcard_udp_responds_from_the_probed_ipv4_address() {
    let check = replies_from_each_address(LOCAL.into(), [TRANSLATED.into(), LOCAL.into()]);
    timeout(Duration::from_secs(2), check).await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs an isolated network namespace with a dual-stack test link, see docs/mesh.md"]
async fn wildcard_udp_responds_from_the_probed_ipv6_address() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap(),
        "use unshare -n"
    );
    let ips = ["2001:db8::2".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    let check = replies_from_each_address(ips[1], ips);
    timeout(Duration::from_secs(2), check).await.unwrap();
}

#[tokio::test]
async fn step_nat_reordered_observations_mapping_change_and_rediscovery() {
    timeout(Duration::from_secs(6), async {
        let mut lane = Link::with_ports(LOCAL.into(), LOCAL, 6).await;
        let mapped = "10.12.13.14:44555".parse().unwrap();
        assert!(
            lane.handle
                .set_mapped_endpoint(Some("127.0.0.1:53".parse().unwrap()))
                .await
                .is_err()
        );
        lane.handle.set_mapped_endpoint(Some(mapped)).await.unwrap();
        let call = lane.sight([40504, 40502, 40500]).await;
        assert_eq!((call.nat, call.step), (3, -2));
        assert_eq!(lane.handle.details().await.unwrap().peers[0].direct.state, "calling");
        let router = lane.handle.details().await.unwrap().router;
        assert_eq!((router.udp, router.kind, router.mapped), ("open", "step", false));
        assert_eq!(call.addresses[0], (1, SocketAddr::from((TRANSLATED, 40500))));
        assert!(
            !call.addresses.contains(&(2, mapped)),
            "a second NAT hides the gateway lease"
        );
        let (addr, targets, _spacers) = counting_peer(2).await;
        let peer = &targets[0];
        lane.answer(response(&call, addr, 2)).await;
        lane.prove(peer).await;
        lane.handle.network_changed().await.unwrap();
        let status = lane.handle.status().await.unwrap();
        assert_eq!((status.direct, status.relays), (0, 1));
        assert!(lane.handle.details().await.unwrap().peers[0].direct.lost.is_some());
        let fresh = lane.sight([0; 3]).await;
        assert_ne!(fresh.attempt, call.attempt);
        assert!(!fresh.addresses.iter().any(|(kind, _)| *kind == 2));
        lane.answer(response(&fresh, peer.local_addr().unwrap(), 0)).await;
        lane.prove(peer).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_restarted_peer_on_the_relay_no_longer_receives_replies_at_its_old_udp_address() {
    timeout(Duration::from_secs(6), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let call = lane.sight([0; 3]).await;
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        lane.answer(response(&call, peer.local_addr().unwrap(), 0)).await;
        lane.prove(&peer).await;
        assert_eq!(lane.handle.details().await.unwrap().peers[0].path, "direct");

        // A healthy peer still checks its Relay. Only a verified change of
        // sender epoch means the next reply should leave the learned path.
        for seq in 1..=2 {
            if seq == 2 {
                lane.peer = Keys::new([22; 32], public_key([11; 32])).unwrap();
            }
            let ping = Message::ping(2, seq, 0);
            let payload = lane.peer.seal(16, &ping).unwrap();
            write_frame(
                &mut lane.stream,
                &Frame::Recv {
                    lane: 0,
                    key: public_key([22; 32]),
                    payload,
                },
            )
            .await
            .unwrap();
            loop {
                if let Frame::Send { key, payload, .. } = read_frame(&mut lane.stream).await.unwrap()
                    && key == public_key([22; 32])
                    && let Ok(Some(msg)) = lane.peer.open(16, &payload, &mut lane.window, Instant::now())
                    && matches!(msg.kind, Kind::Pong { .. })
                    && msg.seq == seq
                {
                    break;
                }
            }
            let info = &lane.handle.details().await.unwrap().peers[0];
            assert_eq!(info.path, if seq == 1 { "direct" } else { "relay" });
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn two_fast_restarts_recover_direct_without_accepting_an_early_call() {
    timeout(Duration::from_secs(5), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let call = lane.sight([0; 3]).await;
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        lane.answer(response(&call, peer.local_addr().unwrap(), 0)).await;
        lane.prove(&peer).await;

        // Recreate each process with the same identity and a new UDP port.
        // Keep the previous sockets bound so a port cannot be reused.
        let second = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let third = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        for (id, socket) in [(987, &second), (988, &third)] {
            lane.peer = Keys::new([22; 32], public_key([11; 32])).unwrap();
            let address = socket.local_addr().unwrap();
            let mut request = response(&call, address, 0);
            request.attempt = id;
            request.answers = 0;
            lane.answer(request).await;
            let offer = timeout(Duration::from_secs(1), lane.call())
                .await
                .expect("a restart must not leave both peers waiting");
            if id == 987 {
                assert_eq!(offer.answers, id);
            } else {
                assert_eq!(offer.answers, 0, "the inbound CALL limit still applies");
                lane.answer(response(&offer, address, 0)).await;
            }
            for _ in 0..2 {
                let (pong, from) = lane.challenge(socket).await;
                assert_eq!(lane.handle.details().await.unwrap().peers[0].path, "relay");
                socket.send_to(&lane.peer.seal(16, &pong).unwrap(), from).await.unwrap();
            }
            while lane.handle.details().await.unwrap().peers[0].path != "direct" {
                sleep(Duration::from_millis(5)).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dual_stack_ipv6_discovery_and_authenticated_pong() {
    if UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.is_err() {
        return;
    }
    timeout(Duration::from_secs(6), async {
        let mut lane = Link::start(Ipv6Addr::LOCALHOST.into(), Ipv4Addr::UNSPECIFIED).await;
        let call = lane.sight([0; 3]).await;
        assert!(call.addresses[0].1.is_ipv6());
        let peer = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        lane.answer(response(&call, peer.local_addr().unwrap(), 0)).await;
        lane.prove(&peer).await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn authenticated_replies_are_limited_and_regain_fractional_credit() {
    let map = fixture();
    let mut device = Device::new([11; 32], &map).unwrap();
    let server = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let dest = server.local_addr().unwrap();
    let client = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    device
        .set_endpoint(map.peers[0].ipv4.parse().unwrap(), client.local_addr().unwrap())
        .unwrap();
    let (_input, rx) = mpsc::channel(1);
    let (tx, _output) = mpsc::channel(1);
    tokio::spawn(device.run(server, rx, tx));
    let mut codec = Keys::new([22; 32], public_key([11; 32])).unwrap();
    let mut window = Window::default();
    let mut seq = 0;
    for (ms, want) in [(0, 40), (49, 0), (1, 1), (75, 1), (25, 1), (1000, 20), (10000, 40)] {
        tokio::time::advance(Duration::from_millis(ms)).await;
        let mut received = 0;
        for _ in 0..45 {
            seq += 1;
            let packet = codec.seal(16, &Message::ping(1, seq, 0)).unwrap();
            client.send_to(&packet, dest).await.unwrap();
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            let mut packet = [0; 512];
            while let Ok((size, _)) = client.try_recv_from(&mut packet) {
                if let Some(Message {
                    kind: Kind::Pong { .. },
                    ..
                }) = codec.open(16, &packet[..size], &mut window, Instant::now()).unwrap()
                {
                    received += 1;
                }
            }
        }
        assert_eq!(received, want, "delay {ms} ms");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs an isolated network namespace with a dual-stack test link, see docs/mesh.md"]
async fn ipv6_local_candidate_when_ipv4_watch_is_unavailable() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap(),
        "use unshare -n"
    );
    timeout(Duration::from_secs(6), async {
        let mut lane = Link::start(LOCAL.into(), Ipv4Addr::UNSPECIFIED).await;
        // Emulate an IPv4-blocking network by never sending SEEN replies.
        lane.wake().await;
        let call = lane.call().await;
        // Two expired privacy addresses sort ahead of these on the test
        // link. They must not consume the two slots for IPv6 candidates.
        let addresses: Vec<_> = call.addresses.iter().map(|(kind, a)| (*kind, a.ip())).collect();
        assert_eq!(
            addresses,
            [(4, "2001:db8::1".parse().unwrap()), (4, "2001:db8::2".parse().unwrap())]
        );
        let peer = UdpSocket::bind("[2001:db8::2]:0").await.unwrap();
        let mut remote = response(&call, peer.local_addr().unwrap(), 0);
        remote.addresses[0].0 = 4;
        lane.answer(remote).await;
        lane.prove(&peer).await;
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs an isolated network namespace with a dual-stack test link, see docs/mesh.md"]
async fn a_neighbor_is_found_over_a_relay_that_sees_no_udp() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap(),
        "use unshare -n"
    );
    timeout(Duration::from_secs(6), async {
        let mut lane = Link::without_udp(Ipv4Addr::UNSPECIFIED).await;
        lane.wake().await;
        let call = lane.call().await;
        assert_eq!(call.nat, 0);
        let lan = |a: &(u8, SocketAddr)| (a.0, a.1.ip()) == (4, "10.12.13.14".parse().unwrap());
        assert!(call.addresses.iter().any(lan) && call.addresses.iter().all(|a| a.0 == 4));
        let peer = UdpSocket::bind("10.12.13.15:0").await.unwrap();
        let mut remote = response(&call, peer.local_addr().unwrap(), 0);
        remote.addresses[0].0 = 4;
        lane.answer(remote).await;
        lane.prove(&peer).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unanswered_call_reports_retry_without_publishing_an_address() {
    timeout(Duration::from_secs(7), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let call = lane.sight([0; 3]).await;
        for _ in 0..3 {
            let repeat = lane.call().await;
            assert_eq!(call.attempt, repeat.attempt);
        }
        loop {
            let direct = lane.handle.details().await.unwrap().peers[0].direct;
            if direct.state == "waiting" {
                assert_eq!(direct.reason, Some("no-answer"));
                assert!(
                    direct
                        .next_try
                        .is_some_and(|d| d > Duration::ZERO && d <= Duration::from_secs(5))
                );
                break;
            }
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_startup_call_reaches_a_peer_still_limiting_the_previous_process() {
    let mut lane = Link::start(LOCAL.into(), LOCAL).await;
    let call = lane.sight([0; 3]).await;
    let start = tokio::time::Instant::now();
    // The old process last called 1.5 seconds ago. The peer accepts a new
    // attempt only after five seconds. Earlier retries get no answer.
    for _ in 0..3 {
        let last = timeout(Duration::from_secs(2), lane.call()).await.unwrap();
        assert_eq!(last.attempt, call.attempt);
        assert_eq!(last.answers, 0);
    }
    assert!((Duration::from_millis(3500)..Duration::from_secs(4)).contains(&start.elapsed()));
    tokio::time::resume();
    let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    lane.answer(response(&call, peer.local_addr().unwrap(), 0)).await;
    timeout(Duration::from_secs(2), lane.prove(&peer)).await.unwrap();
}

#[tokio::test]
async fn crossed_calls_get_an_answer_when_the_other_response_is_lost() {
    timeout(Duration::from_secs(5), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let call = lane.sight([0; 3]).await;
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let mut cross = response(&call, peer.local_addr().unwrap(), 0);
        cross.answers = 0;
        lane.answer(cross).await;
        let answer = loop {
            let msg = lane.call().await;
            if msg.answers != 0 {
                break msg;
            }
        };
        assert_eq!(answer.answers, 987);
        assert_eq!(answer.attempt, call.attempt);
        lane.prove(&peer).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_call_sent_over_one_relay_can_be_answered_on_another() {
    timeout(Duration::from_secs(5), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let call = lane.sight([0; 3]).await;
        let mut map = lane.map.clone();
        let mut extra = map.relays[0].clone();
        extra.key = URL_SAFE_NO_PAD.encode(public_key([55; 32]));
        extra.path = 3;
        extra.id = "f55869e9-aae5-4f10-9206-961f4bcc5f2b".into();
        map.relays.push(extra);
        lane.handle.apply(map).await.unwrap();
        let (mut stream, client) = duplex(16384);
        let handle = lane.handle.clone();
        tokio::spawn(async move { handle.attach(3, client).await });
        let Frame::Hello(hello) = read_frame(&mut stream).await.unwrap() else {
            panic!("HELLO")
        };
        let mut server = link::Server::new(link::Transport::Reality, [55; 32], [44; 32], 0).unwrap();
        let (_, welcome) = server
            .accept(&hello, now().as_millis() as i64, |k| *k == public_key([11; 32]))
            .unwrap();
        write_frame(&mut stream, &Frame::Welcome(welcome)).await.unwrap();
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let mut answer = Message::ping(3, 0, 0);
        answer.kind = Kind::Call(response(&call, peer.local_addr().unwrap(), 0));
        write_frame(
            &mut stream,
            &Frame::Recv {
                lane: 0,
                key: public_key([22; 32]),
                payload: lane.peer.seal(16, &answer).unwrap(),
            },
        )
        .await
        .unwrap();
        lane.prove(&peer).await;
        let details = lane.handle.details().await.unwrap();
        assert_eq!(details.relays[1].rx_frames, 1);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn authenticated_registrations_queue_only_one_pending_gateway_check() {
    timeout(Duration::from_secs(2), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        while lane.handle.status().await.unwrap().relays == 0 {
            sleep(Duration::from_millis(20)).await;
        }
        lane.reconnect().await;
        lane.handle.ready().await;
        assert!(timeout(Duration::from_millis(100), lane.handle.ready()).await.is_err());
        lane.reconnect().await;
        lane.handle.ready().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn returning_relay_restarts_discovery_without_interrupting_a_proven_path() {
    timeout(Duration::from_secs(5), async {
        let mut lane = Link::with_ports(LOCAL.into(), LOCAL, 9).await;
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let addr = peer.local_addr().unwrap();
        let old = lane.sight([0; 3]).await;
        lane.reconnect().await;
        let fresh = lane.watch([0; 3]).await;
        assert_ne!(old.attempt, fresh.attempt);
        lane.answer(response(&old, addr, 0)).await;
        let mut closed = response(&fresh, addr, 0);
        closed.addresses.clear();
        lane.answer(closed).await;
        sleep(Duration::from_millis(100)).await;
        let direct = lane.handle.details().await.unwrap().peers[0].direct;
        assert_eq!(direct.reason, Some("peer-udp-closed"));
        assert!(direct.next_try.unwrap() > Duration::from_secs(60));
        lane.reconnect().await;
        let retry = lane.watch([0; 3]).await;
        assert_ne!(retry.attempt, fresh.attempt);
        lane.answer(response(&retry, addr, 0)).await;
        lane.prove(&peer).await;
        lane.reconnect().await;
        let info = lane.handle.details().await.unwrap();
        assert_eq!(info.peers[0].path, "direct");
        assert_eq!(info.peers[0].direct.state, "direct");
        assert_eq!(lane.handle.status().await.unwrap().direct, 1);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn two_calls_that_wake_an_idle_peer_without_data_exhaust_the_free_retries() {
    let mut lane = Link::start(LOCAL.into(), LOCAL).await;
    let mut request = Offer {
        answers: 0,
        attempt: 987,
        at: now().as_secs() as u32,
        rtt_ms: 0,
        nat: 2,
        step: 0,
        addresses: Vec::new(),
    };
    for i in 0..2 {
        lane.answer(request.clone()).await;
        let answer = timeout(Duration::from_secs(2), async {
            if i == 0 {
                lane.watch([0; 3]).await
            } else {
                lane.call().await
            }
        })
        .await
        .unwrap();
        assert_eq!(answer.answers, request.attempt);
        lane.idle_until(tokio::time::Instant::now() + Duration::from_secs(11))
            .await;
        assert_eq!(lane.handle.details().await.unwrap().peers[0].direct.state, "asleep");
        request.attempt += 1;
    }
    lane.answer(request).await;
    sleep(Duration::from_millis(150)).await;
    let info = lane.handle.details().await.unwrap();
    assert_eq!(info.peers[0].direct.state, "asleep");
    assert!(info.peers[0].direct.next_try.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_peer_cannot_repeatedly_request_new_targets_while_answering_on_the_old_path() {
    let mut lane = Link::start(LOCAL.into(), LOCAL).await;
    let call = lane.sight([0; 3]).await;
    let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    lane.answer(response(&call, peer.local_addr().unwrap(), 0)).await;
    timeout(Duration::from_secs(2), lane.prove(&peer)).await.unwrap();
    let other = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let mut request = response(&call, other.local_addr().unwrap(), 0);
    request.answers = 0;
    for attempt in [988, 989] {
        request.attempt = attempt;
        lane.answer(request.clone()).await;
        let answer = timeout(Duration::from_secs(1), lane.call()).await.unwrap();
        assert_eq!(answer.answers, attempt);
        // Keep answering ordinary probes only on the proven path. The
        // pending offer for the new address becomes unnecessary.
        let until = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut b = [0; 2048];
        while let Ok(result) = tokio::time::timeout_at(until, peer.recv_from(&mut b)).await {
            let (n, from) = result.unwrap();
            let Some(mut msg) = lane.peer.open(16, &b[..n], &mut lane.window, Instant::now()).unwrap() else {
                continue;
            };
            assert_eq!(msg.kind, Kind::Ping { attempt: None });
            msg.kind = Kind::Pong {
                punch: false,
                seen: None,
            };
            peer.send_to(&lane.peer.seal(16, &msg).unwrap(), from).await.unwrap();
        }
        assert_eq!(lane.handle.details().await.unwrap().peers[0].direct.state, "direct");
    }
    request.attempt += 1;
    lane.answer(request).await;
    sleep(Duration::from_millis(150)).await;
    assert_eq!(lane.handle.details().await.unwrap().peers[0].direct.state, "direct");
}

#[tokio::test]
async fn another_candidate_can_confirm_when_the_fastest_goes_silent() {
    timeout(Duration::from_secs(6), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let call = lane.sight([0; 3]).await;
        let first = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let second = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let mut offer = response(&call, first.local_addr().unwrap(), 0);
        offer.addresses.push((2, second.local_addr().unwrap()));
        lane.answer(offer).await;
        let (pong, from) = lane.challenge(&first).await;
        first.send_to(&lane.peer.seal(16, &pong).unwrap(), from).await.unwrap();
        let (pong, from) = lane.challenge(&second).await;
        sleep(Duration::from_millis(20)).await;
        second.send_to(&lane.peer.seal(16, &pong).unwrap(), from).await.unwrap();
        let mut late = None;
        for _ in 0..3 {
            late = Some(lane.challenge(&first).await.0);
        }
        let (final_pong, from) = lane.challenge(&second).await;
        first
            .send_to(&lane.peer.seal(16, &late.unwrap()).unwrap(), from)
            .await
            .unwrap();
        sleep(Duration::from_millis(15)).await;
        assert_eq!(lane.handle.status().await.unwrap().direct, 0);
        second
            .send_to(&lane.peer.seal(16, &final_pong).unwrap(), from)
            .await
            .unwrap();
        while lane.handle.status().await.unwrap().direct != 1 {
            sleep(Duration::from_millis(10)).await
        }
        let details = lane.handle.details().await.unwrap();
        assert_eq!(details.peers[0].paths.iter().filter(|p| p.id == 1).count(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn idle_peer_wakes_to_answer_an_authenticated_call_before_any_local_packet() {
    timeout(Duration::from_secs(5), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        assert!(
            timeout(Duration::from_millis(250), read_frame(&mut lane.stream))
                .await
                .is_err()
        );
        assert_eq!(lane.handle.details().await.unwrap().peers[0].direct.state, "asleep");
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let request = Offer {
            answers: 0,
            attempt: 987,
            at: now().as_secs() as u32,
            rtt_ms: 0,
            nat: 2,
            step: 0,
            addresses: vec![(1, peer.local_addr().unwrap())],
        };
        lane.answer(request.clone()).await;
        let answer = lane.watch([0; 3]).await;
        assert_eq!(answer.answers, 987);
        lane.answer(request.clone()).await;
        let repeat = lane.call().await;
        assert_eq!((repeat.attempt, repeat.answers), (answer.attempt, 987));
        lane.prove(&peer).await;
        // A delayed retransmission and an entirely new call within five
        // seconds must both leave the recently established route intact.
        lane.answer(request.clone()).await;
        lane.answer(Offer {
            attempt: 988,
            ..request
        })
        .await;
        sleep(Duration::from_millis(100)).await;
        let details = lane.handle.details().await.unwrap();
        assert_eq!(details.peers[0].direct.state, "direct");
        assert_eq!(lane.handle.status().await.unwrap().tun_rx, 0);
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "uses two isolated LAN addresses with a default route, see docs/mesh.md"]
async fn random_nat_uses_a_verified_mapping_and_listens_before_sending() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap(),
        "use unshare -n"
    );
    timeout(Duration::from_secs(5), async {
        let router = Ipv4Addr::new(10, 12, 13, 14);
        let mut lane = Link::start(router.into(), Ipv4Addr::UNSPECIFIED).await;
        let mapped = SocketAddr::from((WAN, 61020));
        lane.handle.set_mapped_endpoint(Some(mapped)).await.unwrap();
        let offer = lane.sight([42133, 45722, 41228]).await;
        assert_eq!(offer.nat, 4);
        assert!(offer.addresses.contains(&(2, mapped)));
        assert!(lane.handle.details().await.unwrap().router.mapped);
        let peer = UdpSocket::bind(("10.12.13.15", 0)).await.unwrap();
        lane.answer(response(&offer, peer.local_addr().unwrap(), 0)).await;
        assert!(timeout(Duration::from_millis(300), peer.readable()).await.is_err());
        lane.prove(&peer).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_embedded_device_only_announces_its_selected_network() {
    timeout(Duration::from_secs(5), async {
        for with_lan in [true, false] {
            let mut addresses = vec![
                "100.64.0.1/10".into(),
                "127.0.0.1/8".into(),
                "fe80::1/64".into(),
                "10.0.0.2/0".into(),
                "malformed".into(),
            ];
            if with_lan {
                addresses.push("192.168.66.7/24".into());
            }
            let mut lane = Link::on_network(LOCAL.into(), Ipv4Addr::UNSPECIFIED, 3, Some(&addresses)).await;
            let offer = lane.sight([41000; 3]).await;
            let local: Vec<_> = offer
                .addresses
                .into_iter()
                .filter(|(kind, _)| *kind == 4)
                .map(|(_, addr)| addr.ip())
                .collect();
            if with_lan {
                assert_eq!(local, [IpAddr::from([192, 168, 66, 7])]);
            } else {
                assert!(local.is_empty());
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn sequential_routers_allocate_different_port_strides() {
    timeout(Duration::from_secs(5), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let offer = lane.sight([41235, 41236, 41237]).await;
        let lower = public_key([11; 32]) < public_key([22; 32]);
        let (addr, targets, spacers) = counting_peer(1).await;
        lane.answer(response(&offer, addr, 1)).await;
        lane.challenge(&targets[0]).await;
        lane.challenge(&targets[2]).await;
        if lower {
            assert!(timeout(Duration::from_millis(60), targets[1].readable()).await.is_err());
            assert!(timeout(Duration::from_millis(60), spacers[0].readable()).await.is_err());
        } else {
            lane.challenge(&targets[1]).await;
            lane.challenge(&spacers[0]).await;
        }
        assert_eq!(lane.handle.status().await.unwrap().direct, 0);
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "uses the isolated LAN with a default route, see docs/mesh.md"]
async fn lease_during_a_call_skips_the_backoff_for_the_old_observation() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap(),
        "use unshare -n"
    );
    timeout(Duration::from_secs(7), async {
        let router = Ipv4Addr::new(10, 12, 13, 14);
        let mut lane = Link::start(router.into(), Ipv4Addr::UNSPECIFIED).await;
        let old = lane.sight([41200; 3]).await;
        let lease = SocketAddr::from((WAN, 41201));
        assert!(!old.addresses.contains(&(2, lease)));
        lane.handle.set_mapped_endpoint(Some(lease)).await.unwrap();
        loop {
            let next = lane.call().await;
            if next.attempt != old.attempt {
                assert!(next.addresses.contains(&(2, lease)));
                break;
            }
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "adds an address to the isolated LAN, see docs/mesh.md"]
async fn another_address_of_the_computer_keeps_the_router_mapping() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap(),
        "use unshare -n"
    );
    let start = tokio::time::Instant::now();
    let router = Ipv4Addr::new(10, 12, 13, 14);
    let mut lane = Link::with_ports(router.into(), Ipv4Addr::UNSPECIFIED, 6).await;
    let lease = SocketAddr::from((WAN, 61021));
    lane.handle.set_mapped_endpoint(Some(lease)).await.unwrap();
    assert!(lane.sight([61000; 3]).await.addresses.contains(&(2, lease)));
    // The other tests of this LAN are over by now.
    lane.idle_until(start + Duration::from_secs(20)).await;
    // Drop the offers without the new address.
    while timeout(Duration::from_millis(50), read_frame(&mut lane.stream))
        .await
        .is_ok()
    {}
    let added = std::process::Command::new("ip")
        .args(["addr", "add", "10.12.14.2/24", "dev", "meshwan0"])
        .status()
        .unwrap();
    assert!(added.success());
    // The device compares its addresses twice a minute, then asks again.
    lane.idle_until(start + Duration::from_secs(29)).await;
    let offer = timeout(Duration::from_secs(5), lane.watch([61000; 3])).await.unwrap();
    let card = IpAddr::from([10, 12, 14, 2]);
    assert!(offer.addresses.iter().any(|(_, addr)| addr.ip() == card));
    assert!(offer.addresses.contains(&(2, lease)));
}

#[tokio::test]
async fn watch_recovers_the_allocation_step_after_a_restart_without_another_registration() {
    timeout(Duration::from_secs(4), async {
        let mut lane = Link::with_ports(LOCAL.into(), LOCAL, 6).await;
        lane.wake().await;
        let req = lane.request().await;
        let first = lane.pings().await;
        lane.reply(req, &first, [40100, 51000, 40102]).await;
        let second = lane.pings().await;
        assert!(first.iter().all(|p| !second.iter().any(|q| p.1 == q.1)));
        // Replaying old SEEN frames must not affect the new measurement.
        lane.reply(req, &first, [31415; 3]).await;
        lane.reply(req, &second, [55777, 40104, 40106]).await;
        let call = lane.call().await;
        assert_eq!((call.nat, call.step), (3, 2));
        assert_eq!(call.addresses[0], (1, SocketAddr::from((TRANSLATED, 40106))));
        assert_eq!(lane.handle.details().await.unwrap().router.kind, "step");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn watch_stops_after_fifteen_unclear_startup_observations() {
    timeout(Duration::from_secs(4), async {
        let mut lane = Link::with_ports(LOCAL.into(), LOCAL, 18).await;
        lane.wake().await;
        let req = lane.request().await;
        let mut used = std::collections::HashSet::new();
        for ports in [
            [40000, 9000, 40002],
            [21000, 33000, 45000],
            [57000, 12000, 24000],
            [36000, 48000, 60000],
            [15000, 27000, 39000],
        ] {
            let pings = lane.pings().await;
            assert!(pings.iter().all(|p| used.insert(p.1)));
            lane.reply(req, &pings, ports).await;
        }
        let call = lane.call().await;
        assert_eq!((call.nat, call.step), (4, 0));
        lane.handle.network_changed().await.unwrap();
        let _ = lane.request().await;
        assert!(lane.pings().await.iter().all(|p| used.insert(p.1)));
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn watch_retries_only_unanswered_ports_and_rests_from_the_last_ping() {
    use tokio::time::{Instant as Clock, sleep_until};
    let mut lane = Link::start(LOCAL.into(), LOCAL).await;
    lane.wake().await;
    let req = lane.request().await;
    let start = Clock::now();
    let pings = lane.pings().await;
    lane.reply(req, &pings[..2], [52001, 52002, 0]).await;
    let (seq, port, mut addr) = pings[2];
    addr.set_port(0);
    lane.seen(req, port, seq, addr).await;
    addr.set_port(52003);
    lane.seen(req.wrapping_add(1), port, seq, addr).await;
    lane.seen(req, port, seq.wrapping_add(555), addr).await;
    let codec = Keys::new([33; 32], public_key([11; 32])).unwrap();
    let mut window = Window::default();
    for ms in [100, 300, 700] {
        let mut packet = [0; 512];
        sleep_until(start + Duration::from_millis(ms - 10)).await;
        assert!(lane.watches.iter().all(|s| s.try_recv_from(&mut packet).is_err()));
        let socket = &lane.watches[usize::from(port)];
        let (size, _) = timeout(Duration::from_millis(90), socket.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
        let ping = codec
            .open(16, &packet[..size], &mut window, Instant::now())
            .unwrap()
            .unwrap();
        assert!(ping.sent_ns >= ms as i64 * 1_000_000);
        assert_eq!(ping.path, 0);
        assert!(matches!(ping.kind, Kind::Ping { attempt: None }));
    }
    sleep_until(start + Duration::from_millis(1450)).await;
    assert_eq!(lane.handle.details().await.unwrap().peers[0].direct.state, "looking");
    sleep_until(start + Duration::from_millis(1600)).await;
    let info = lane.handle.details().await.unwrap();
    assert_eq!(info.router.kind, "step");
    assert!(info.router.age.unwrap() >= Duration::from_millis(1500));
    lane.handle.network_changed().await.unwrap();
    lane.idle_until(start + Duration::from_secs(59)).await;
    lane.wake().await;
    sleep_until(start + Duration::from_millis(65600)).await;
    let mut packet = [0; 512];
    assert!(lane.watches.iter().all(|s| s.try_recv_from(&mut packet).is_err()));
    let _ = timeout(Duration::from_millis(250), lane.request()).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(65700));
}

#[tokio::test(start_paused = true)]
async fn watch_expires_a_stable_view_twenty_seconds_after_its_first_ping() {
    let mut lane = Link::with_ports(LOCAL.into(), LOCAL, 6).await;
    lane.wake().await;
    let req = lane.request().await;
    let start = tokio::time::Instant::now();
    let first = lane.pings().await;
    lane.reply(req, &first, [48500; 3]).await;
    let initial = lane.call().await;
    assert_eq!(initial.nat, 2);
    let next = loop {
        let retry = lane.call().await;
        if retry.attempt != initial.attempt {
            break retry;
        }
    };
    assert_eq!(next.nat, 2);
    assert!(start.elapsed() < Duration::from_secs(10));
    lane.idle_until(start + Duration::from_millis(20100)).await;
    lane.handle
        .set_mapped_endpoint(Some(SocketAddr::from((WAN, 44555))))
        .await
        .unwrap();
    let _ = timeout(Duration::from_millis(250), lane.request()).await.unwrap();
    let second = lane.pings().await;
    assert!(first.iter().all(|p| !second.iter().any(|q| p.1 == q.1)));
}

#[tokio::test(start_paused = true)]
async fn watch_reports_closed_after_four_rounds_and_waits_one_minute() {
    let mut lane = Link::with_ports(LOCAL.into(), LOCAL, 6).await;
    lane.wake().await;
    let _ = lane.request().await;
    sleep(Duration::from_millis(1600)).await;
    let details = lane.handle.details().await.unwrap();
    let direct = &details.peers[0].direct;
    assert_eq!(details.router.udp, "closed");
    assert_eq!(direct.state, "waiting");
    assert_eq!(direct.reason, Some("udp-closed"));
    assert!((Duration::from_secs(59)..=Duration::from_secs(60)).contains(&direct.next_try.unwrap()));
    let mut packet = [0; 512];
    let mut counts: Vec<_> = lane
        .watches
        .iter()
        .map(|s| {
            let mut count = 0;
            while s.try_recv_from(&mut packet).is_ok() {
                count += 1;
            }
            count
        })
        .collect();
    counts.sort();
    assert_eq!(counts, [0, 0, 0, 4, 4, 4]);
    lane.idle_until(tokio::time::Instant::now() + Duration::from_secs(57))
        .await;
    lane.wake().await;
    assert!(timeout(Duration::from_secs(2), lane.request()).await.is_err());
    assert!(timeout(Duration::from_secs(2), lane.request()).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn an_empty_answer_sets_peer_udp_closed_without_a_punch_delay() {
    let mut lane = Link::start(LOCAL.into(), LOCAL).await;
    let call = lane.sight([0; 3]).await;
    let mut answer = response(&call, SocketAddr::from((LOCAL, 49000)), 0);
    answer.addresses.clear();
    lane.answer(answer).await;
    sleep(Duration::from_millis(100)).await;
    let direct = lane.handle.details().await.unwrap().peers[0].direct;
    assert_eq!(direct.reason, Some("peer-udp-closed"));
    assert_eq!(direct.state, "waiting");
    assert!((Duration::from_secs(64)..=Duration::from_secs(65)).contains(&direct.next_try.unwrap()));
}

#[tokio::test(start_paused = true)]
async fn watch_reports_a_local_udp_failure_to_an_incoming_caller() {
    let mut lane = Link::start(LOCAL.into(), LOCAL).await;
    lane.answer(Offer {
        answers: 0,
        attempt: 987,
        at: now().as_secs() as u32,
        rtt_ms: 0,
        nat: 2,
        step: 0,
        addresses: vec![(1, SocketAddr::from((LOCAL, 49000)))],
    })
    .await;
    let answer = timeout(Duration::from_secs(2), lane.call()).await.unwrap();
    assert_eq!(answer.answers, 987);
    assert!(answer.addresses.is_empty());
    let direct = lane.handle.details().await.unwrap().peers[0].direct;
    assert_eq!(direct.reason, Some("udp-closed"));
    assert_eq!(direct.state, "waiting");
}

impl Link {
    // The relay has delivered our CALL, but its answer may be slower than
    // the UDP packets from the other side.
    async fn ping_from(&mut self, socket: &UdpSocket, target: SocketAddr, seq: u32, attempt: Option<u64>) {
        let mut ping = Message::ping(1, seq, i64::from(seq));
        ping.kind = Kind::Ping { attempt };
        socket
            .send_to(&self.peer.seal(16, &ping).unwrap(), target)
            .await
            .unwrap();
    }

    async fn received(&mut self, socket: &UdpSocket) -> Message {
        let mut b = [0u8; 512];
        let n = timeout(Duration::from_millis(650), socket.recv(&mut b))
            .await
            .unwrap()
            .unwrap();
        self.peer
            .open(16, &b[..n], &mut self.window, Instant::now())
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn a_punch_before_the_call_answer_admits_probes_but_cannot_redirect_data() {
    timeout(Duration::from_secs(4), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let call = lane.sight([0; 3]).await;
        let target = call.addresses[0].1;
        let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        lane.ping_from(&peer, target, 1, None).await;
        lane.ping_from(&peer, target, 2, Some(call.attempt.wrapping_add(1).max(1)))
            .await;
        lane.ping_from(&peer, target, 3, Some(call.attempt)).await;
        let first = lane.received(&peer).await;
        assert_eq!(
            first.seq, 3,
            "only the current authenticated challenge admits the source"
        );
        assert_eq!(
            first.kind,
            Kind::Pong {
                punch: true,
                seen: Some(peer.local_addr().unwrap())
            }
        );
        lane.ping_from(&peer, target, 4, None).await;
        let ordinary = lane.received(&peer).await;
        assert_eq!(ordinary.seq, 4);
        assert_eq!(
            ordinary.kind,
            Kind::Pong {
                punch: false,
                seen: None
            }
        );
        let details = lane.handle.details().await.unwrap();
        assert_eq!(details.peers[0].path, "relay");
        assert_eq!(details.peers[0].direct.state, "calling");
        assert_eq!(lane.handle.status().await.unwrap().direct, 0);
        lane.answer(response(&call, peer.local_addr().unwrap(), 0)).await;
        lane.prove(&peer).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn incoming_candidates_are_bounded_and_forgotten_on_rekey() {
    timeout(Duration::from_secs(4), async {
        let mut lane = Link::start(LOCAL.into(), LOCAL).await;
        let call = lane.sight([0; 3]).await;
        let target = call.addresses[0].1;
        let mut sockets = Vec::new();
        for seq in 1..=4 {
            let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
            lane.ping_from(&peer, target, seq, Some(call.attempt)).await;
            assert_eq!(lane.received(&peer).await.seq, seq);
            sockets.push(peer);
        }
        let extra = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        lane.ping_from(&extra, target, 5, Some(call.attempt)).await;
        lane.ping_from(&extra, target, 6, None).await;
        assert!(timeout(Duration::from_millis(100), extra.readable()).await.is_err());
        let mut map = lane.map.clone();
        map.peers[0].key = URL_SAFE_NO_PAD.encode(public_key([12; 32]));
        lane.handle.apply(map).await.unwrap();
        lane.ping_from(&sockets[0], target, 7, None).await;
        let mut b = [0; 512];
        assert!(
            timeout(Duration::from_millis(100), sockets[0].recv(&mut b))
                .await
                .is_err()
        );
        assert_eq!(lane.handle.status().await.unwrap().direct, 0);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_regular_ping_from_an_accepted_candidate_recovers_a_lost_confirmation() {
    let mut lane = Link::start(LOCAL.into(), LOCAL).await;
    let call = lane.sight([0; 3]).await;
    let target = call.addresses[0].1;
    let peer = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    lane.ping_from(&peer, target, 1, Some(call.attempt)).await;
    assert_eq!(lane.received(&peer).await.seq, 1);
    sleep(Duration::from_millis(4200)).await;
    assert_eq!(
        lane.handle.details().await.unwrap().peers[0].direct.reason,
        Some("no-answer")
    );
    // Only the unanswered CALL needed a simulated timeout. Let the kernel
    // deliver the real UDP replies before the next retry timer can fire.
    tokio::time::resume();
    lane.ping_from(&peer, target, 2, None).await;
    assert_eq!(lane.received(&peer).await.seq, 2);
    let mut ping = lane.received(&peer).await;
    assert_eq!(ping.kind, Kind::Ping { attempt: Some(1) });
    ping.kind = Kind::Pong {
        punch: true,
        seen: Some(target),
    };
    peer.send_to(&lane.peer.seal(16, &ping).unwrap(), target).await.unwrap();
    let mut confirm = lane.received(&peer).await;
    assert_eq!(confirm.kind, Kind::Ping { attempt: Some(1) });
    assert_ne!(ping.sent_ns, confirm.sent_ns);
    assert_eq!(lane.handle.status().await.unwrap().direct, 0);
    confirm.kind = Kind::Pong {
        punch: true,
        seen: Some(target),
    };
    peer.send_to(&lane.peer.seal(16, &confirm).unwrap(), target)
        .await
        .unwrap();
    timeout(Duration::from_millis(200), async {
        while lane.handle.status().await.unwrap().direct == 0 {
            sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the acknowledged confirmation promotes the accepted address");
}
