//! Devices that have no Relay in common. The test stands in for the panel
//! and takes their sealed CALLs from one to the other.
use abyss_device::{Call, Device, DeviceHandle, public_key};
use abyss_protocol::{DeviceMap, DeviceMapPeer};
use abyss_wire::{
    Frame, link,
    probe::{Keys, Kind, Message, Offer, Window},
    stream::{read_frame, write_frame},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{DuplexStream, duplex},
    net::UdpSocket,
    sync::mpsc,
    time::{sleep, timeout},
};

const S4: usize = 16;

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

fn ip(id: u8) -> Ipv4Addr {
    Ipv4Addr::new(100, 65, 0, id)
}

fn id(device: u8) -> String {
    format!("0f0aa2a5-8a3f-4d55-9f5e-0000000000{device:02}")
}

fn map(me: u8, other: u8) -> DeviceMap {
    let mut map: DeviceMap =
        serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    map.issued_at = now().as_secs();
    map.expires_at = map.issued_at + 3600;
    map.this.id = id(me);
    map.this.ipv4 = ip(me).to_string();
    map.this.key = URL_SAFE_NO_PAD.encode(public_key([me; 32]));
    map.peers = vec![DeviceMapPeer {
        id: id(other),
        name: "test".into(),
        key: URL_SAFE_NO_PAD.encode(public_key([other; 32])),
        ipv4: ip(other).to_string(),
        accepts: vec!["udp:443".into()],
    }];
    map.relays.clear();
    map
}

fn udp(me: u8, other: u8, mark: u8) -> Vec<u8> {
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
    packet[30] = mark;
    packet
}

struct Host {
    handle: DeviceHandle,
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    calls: mpsc::Receiver<Call>,
}

async fn start(me: u8, map: &DeviceMap, addr: Ipv4Addr) -> Host {
    start_device(Device::new([me; 32], map).unwrap(), addr).await
}

async fn start_device(mut device: Device, addr: Ipv4Addr) -> Host {
    let (outbox, calls) = mpsc::channel(16);
    device.call_through(outbox);
    let handle = device.handle();
    let (tx, tun_rx) = mpsc::channel(64);
    let (tun_tx, rx) = mpsc::channel(64);
    let socket = UdpSocket::bind((addr, 0)).await.unwrap();
    tokio::spawn(device.run(socket, tun_rx, tun_tx));
    Host { handle, tx, rx, calls }
}

struct Peer {
    keys: Keys,
    window: Window,
}

impl Peer {
    fn new() -> Self {
        Self {
            keys: Keys::new([22; 32], public_key([11; 32])).unwrap(),
            window: Window::default(),
        }
    }
    fn open(&mut self, sealed: &[u8]) -> Offer {
        let message = self.keys.open(S4, sealed, &mut self.window, Instant::now()).unwrap();
        let Some(Message {
            kind: Kind::Call(offer),
            ..
        }) = message
        else {
            panic!("only a CALL may go through the panel")
        };
        offer
    }
    fn call(&mut self, attempt: u64, answers: u64) -> Vec<u8> {
        let mut message = Message::ping(0, 0, 0);
        message.kind = Kind::Call(Offer {
            attempt,
            answers,
            at: now().as_secs() as u32,
            rtt_ms: 0,
            nat: 0,
            step: 0,
            addresses: vec![(2, "198.18.0.22:41000".parse().unwrap())],
        });
        self.keys.seal(S4, &message).unwrap()
    }
}

async fn quiet(calls: &mut mpsc::Receiver<Call>) -> bool {
    timeout(Duration::from_millis(300), calls.recv()).await.is_err()
}

#[test]
fn vpn_accepts_only_public_ipv4_endpoints() {
    let mut device = Device::new([11; 32], &map(11, 22)).unwrap();
    device.restrict_to_vpn();
    for addr in [
        "127.0.0.1:32768",
        "10.0.0.1:32768",
        "100.64.0.1:32768",
        "[2001:4860::1]:32768",
    ] {
        assert!(device.set_endpoint(ip(22), addr.parse().unwrap()).is_err());
    }
    device.set_endpoint(ip(22), "8.8.8.8:32768".parse().unwrap()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn vpn_never_offers_a_router_lease_or_a_physical_address() {
    let mut device = Device::new([11; 32], &map(11, 22)).unwrap();
    device.restrict_to_vpn();
    let mut host = start_device(device, Ipv4Addr::UNSPECIFIED).await;
    let mut peer = Peer::new();
    host.handle.set_panel(true).await.unwrap();
    host.handle.network_changed().await.unwrap();
    // A late lease cannot be disclosed, even when no Relay can observe us.
    host.handle
        .set_mapped_endpoint(Some("8.8.8.8:32768".parse().unwrap()))
        .await
        .unwrap();
    host.tx.send(udp(11, 22, 0)).await.unwrap();
    let call = timeout(Duration::from_secs(1), host.calls.recv())
        .await
        .unwrap()
        .unwrap();
    let offer = peer.open(&call.sealed);
    assert!(offer.addresses.is_empty());
    // This peer proposes a reserved endpoint as its only candidate.
    host.handle
        .call(Call {
            peer: id(22),
            sealed: peer.call(987, offer.attempt),
        })
        .await
        .unwrap();
    sleep(Duration::from_millis(150)).await;
    let details = host.handle.details().await.unwrap();
    assert_eq!(details.peers[0].direct.reason, Some("peer-udp-closed"));
}

#[tokio::test]
async fn without_a_relay_a_device_calls_through_the_panel_once_it_carries_calls() {
    let mut host = start(11, &map(11, 22), Ipv4Addr::LOCALHOST).await;
    let mut peer = Peer::new();
    host.tx.send(udp(11, 22, 0)).await.unwrap();
    assert!(quiet(&mut host.calls).await, "an older panel takes no calls");
    host.handle.set_panel(true).await.unwrap();
    // The router is asked for a port now, although there is no Relay.
    timeout(Duration::from_millis(200), host.handle.ready()).await.unwrap();
    let call = timeout(Duration::from_secs(1), host.calls.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.peer, id(22));
    let offer = peer.open(&call.sealed);
    assert_eq!((offer.answers, offer.nat), (0, 0));
    assert_eq!(host.handle.details().await.unwrap().peers[0].direct.state, "calling");
    // The same attempt is called again until an answer comes.
    let again = timeout(Duration::from_secs(1), host.calls.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.open(&again.sealed).attempt, offer.attempt);
    let answer = Call {
        peer: id(22),
        sealed: peer.call(987, offer.attempt),
    };
    host.handle.call(answer).await.unwrap();
    assert_eq!(host.handle.details().await.unwrap().peers[0].direct.state, "punching");
    host.handle.set_panel(false).await.unwrap();
    assert!(quiet(&mut host.calls).await);
    assert!(host.rx.try_recv().is_err(), "a call is no packet");
}

#[tokio::test]
async fn only_a_peer_of_the_map_is_answered_through_the_panel() {
    let mut host = start(11, &map(11, 22), Ipv4Addr::LOCALHOST).await;
    host.handle.set_panel(true).await.unwrap();
    let mut peer = Peer::new();
    let sealed = peer.call(987, 0);
    let mut damaged = sealed.clone();
    *damaged.last_mut().unwrap() ^= 1;
    // The name of a stranger, and a name that the seal does not prove.
    for (from, sealed) in [(id(33), sealed.clone()), (id(22), damaged), (id(22), vec![0; 4096])] {
        host.handle.call(Call { peer: from, sealed }).await.unwrap();
    }
    assert!(quiet(&mut host.calls).await);
    let genuine = Call {
        peer: id(22),
        sealed: sealed.clone(),
    };
    host.handle.call(genuine).await.unwrap();
    let answer = timeout(Duration::from_secs(1), host.calls.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer.peer, id(22));
    assert_eq!(peer.open(&answer.sealed).answers, 987);
    // Every server of the panel may hand out the same call.
    let copy = Call { peer: id(22), sealed };
    host.handle.call(copy).await.unwrap();
    assert!(quiet(&mut host.calls).await);
    let mut closed = map(11, 22);
    closed.peers[0].accepts.clear();
    host.handle.apply(closed).await.unwrap();
    let late = Call {
        peer: id(22),
        sealed: peer.call(988, 0),
    };
    host.handle.call(late).await.unwrap();
    assert!(
        quiet(&mut host.calls).await,
        "nobody may learn where a closed device is"
    );
}

/// A Relay without UDP, so that it is asked for nothing but calls.
async fn attach(handle: &DeviceHandle) -> DuplexStream {
    let (mut stream, client) = duplex(32768);
    let link = handle.clone();
    tokio::spawn(async move { link.attach(2, client).await });
    let Frame::Hello(hello) = read_frame(&mut stream).await.unwrap() else {
        panic!("HELLO")
    };
    let mut server = link::Server::new(link::Transport::WebSocket, [33; 32], [44; 32], 0).unwrap();
    let (_, welcome) = server
        .accept(&hello, now().as_millis() as i64, |k| *k == public_key([11; 32]))
        .unwrap();
    write_frame(&mut stream, &Frame::Welcome(welcome)).await.unwrap();
    stream
}

async fn call_on(stream: &mut DuplexStream, peer: &mut Peer) -> Offer {
    loop {
        if let Frame::Send { payload, .. } = read_frame(stream).await.unwrap()
            && payload.len() <= S4 + 176
            && let Ok(Some(message)) = peer.keys.open(S4, &payload, &mut peer.window, Instant::now())
            && let Kind::Call(offer) = message.kind
        {
            return offer;
        }
    }
}

#[tokio::test]
async fn the_panel_is_asked_only_after_the_relay_has_said_that_the_peer_is_gone() {
    let mut with_relay = map(11, 22);
    let sample: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json")).unwrap();
    with_relay.relays = sample.relays;
    let relay = &mut with_relay.relays[0];
    relay.path = 2;
    relay.key = URL_SAFE_NO_PAD.encode(public_key([33; 32]));
    relay.token = URL_SAFE_NO_PAD.encode([44; 32]);
    relay.reality = None;
    relay.watch = None;
    relay.url = "wss://relay.example.com/063a61c3-7635-4a78-af4a-64804a13d619".into();
    let mut host = start(11, &with_relay, Ipv4Addr::LOCALHOST).await;
    let mut peer = Peer::new();
    host.handle.set_panel(true).await.unwrap();
    let mut stream = attach(&host.handle).await;
    while host.handle.status().await.unwrap().relays == 0 {
        sleep(Duration::from_millis(10)).await;
    }
    host.tx.send(udp(11, 22, 0)).await.unwrap();
    let first = timeout(Duration::from_secs(2), call_on(&mut stream, &mut peer))
        .await
        .unwrap();
    assert!(host.calls.try_recv().is_err(), "the Relay may know the peer");
    write_frame(&mut stream, &Frame::PeerGone(public_key([22; 32])))
        .await
        .unwrap();
    let second = timeout(Duration::from_secs(2), host.calls.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.open(&second.sealed).attempt, first.attempt);
}

/// What the panel does, with the time of a request.
#[cfg(target_os = "linux")]
fn postman(mut from: mpsc::Receiver<Call>, sender: String, to: DeviceHandle) {
    tokio::spawn(async move {
        while let Some(call) = from.recv().await {
            sleep(Duration::from_millis(20)).await;
            let call = Call {
                peer: sender.clone(),
                sealed: call.sealed,
            };
            if to.call(call).await.is_err() {
                break;
            }
        }
    });
}

#[cfg(target_os = "linux")]
async fn deliver(from: &Host, to: &mut Host, packet: Vec<u8>, within: Duration) -> Duration {
    let start = Instant::now();
    from.tx.send(packet.clone()).await.unwrap();
    assert!(timeout(within, to.rx.recv()).await.expect("no packet") == Some(packet));
    start.elapsed()
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs an isolated network namespace with two addresses, see docs/mesh.md"]
async fn two_devices_connect_directly_without_any_relay() {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap(),
        "use unshare -n"
    );
    // Sooner than WireGuard repeats a handshake that got lost.
    let soon = Duration::from_secs(3);
    let mut alice = start(11, &map(11, 22), Ipv4Addr::new(198, 18, 0, 11)).await;
    let mut bob = start(22, &map(22, 11), Ipv4Addr::new(198, 18, 0, 22)).await;
    let (_, nothing) = mpsc::channel(1);
    postman(std::mem::replace(&mut alice.calls, nothing), id(11), bob.handle.clone());
    let (_, nothing) = mpsc::channel(1);
    postman(std::mem::replace(&mut bob.calls, nothing), id(22), alice.handle.clone());
    for host in [&alice, &bob] {
        host.handle.set_panel(true).await.unwrap();
    }
    let first = deliver(&alice, &mut bob, udp(11, 22, 1), soon).await;
    let back = deliver(&bob, &mut alice, udp(22, 11, 2), soon).await;
    // The old address is forgotten. A session exists, so nothing but the
    // device itself can keep the packet until there is another way.
    alice.handle.network_changed().await.unwrap();
    assert_eq!(alice.handle.status().await.unwrap().direct, 0);
    let moved = deliver(&alice, &mut bob, udp(11, 22, 3), Duration::from_secs(8)).await;
    println!("first {first:?}, answer {back:?}, after a change of network {moved:?}");
    let details = alice.handle.details().await.unwrap();
    assert_eq!(details.peers[0].path, "direct");
    assert!(details.relays.is_empty());
}
