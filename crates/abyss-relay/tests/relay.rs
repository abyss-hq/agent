use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use abyss_relay::{Relay, Traffic, Transport};
use abyss_wire::stream::{read_frame, write_frame};
use abyss_wire::{
    Control, Frame, Key, PRIMARY, link,
    probe::{Keys, Kind, Message},
    public_key,
};
use tokio::{
    io::{DuplexStream, duplex},
    net::UdpSocket,
    time::timeout,
};

const RELAY: Key = [0x18; 32];
const A: Key = [0x01; 32];
const B: Key = [0x32; 32];
const TOKEN: Key = [0x45; 32];
const WAIT: Duration = Duration::from_secs(3);

fn relay() -> Relay {
    Relay::new(Transport::Reality, RELAY, TOKEN, [public_key(A), public_key(B)]).unwrap()
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

async fn socket(relay: &Relay) -> DuplexStream {
    let (a, b) = duplex(16384);
    let server = relay.clone();
    tokio::spawn(async move {
        let _ = server.serve(b).await;
    });
    a
}

async fn connect(relay: &Relay, private: Key, lane: u8) -> DuplexStream {
    connect_over(relay, Transport::Reality, private, lane).await
}

async fn connect_over(relay: &Relay, transport: Transport, private: Key, lane: u8) -> DuplexStream {
    let mut client = socket(relay).await;
    let (pending, hello) = link::begin(transport, private, public_key(RELAY), TOKEN, lane, now()).unwrap();
    write_frame(&mut client, &Frame::Hello(hello)).await.unwrap();
    let Frame::Welcome(welcome) = next(&mut client).await else {
        panic!("expected welcome")
    };
    let session = pending.finish(&welcome).unwrap();
    assert_eq!(session.client, public_key(private));
    assert_eq!(session.lane, lane);
    client
}

async fn next(c: &mut DuplexStream) -> Frame {
    timeout(WAIT, read_frame(c)).await.unwrap().unwrap()
}

async fn send(c: &mut DuplexStream, peer: Key, lane: u8, primary: bool, bytes: &[u8]) {
    write_frame(
        c,
        &Frame::Send {
            lane,
            key: public_key(peer),
            flags: if primary { PRIMARY } else { 0 },
            payload: bytes.to_vec(),
        },
    )
    .await
    .unwrap()
}

async fn ping(c: &mut DuplexStream) {
    write_frame(c, &Frame::Ping(8)).await.unwrap();
    assert_eq!(next(c).await, Frame::Pong(8));
}

#[tokio::test]
async fn routes_by_primary_or_explicit_lane_and_stamps_source() {
    let r = relay();
    let mut a = connect(&r, A, 3).await;
    let mut b1 = connect(&r, B, 1).await;
    let mut b2 = connect(&r, B, 2).await;
    assert_eq!(r.online(), 2);
    assert_eq!(r.connections(), 3);
    let initial = r.stats();
    assert_eq!(initial.clients, 2);
    assert_eq!(initial.lanes["reality"], 3);
    assert!(initial.dropped.values().all(|n| *n == 0));

    send(&mut b1, A, 0, true, b"primary").await;
    assert_eq!(
        next(&mut a).await,
        Frame::Recv {
            key: public_key(B),
            lane: 1,
            payload: b"primary".to_vec()
        }
    );
    ping(&mut b2).await;
    send(&mut a, B, 0, false, b"to primary").await;
    send(&mut a, B, 2, false, b"two").await;
    assert_eq!(
        next(&mut b1).await,
        Frame::Recv {
            key: public_key(A),
            lane: 3,
            payload: b"to primary".to_vec()
        }
    );
    assert_eq!(
        next(&mut b2).await,
        Frame::Recv {
            key: public_key(A),
            lane: 3,
            payload: b"two".to_vec()
        }
    );
    assert_eq!(r.take_usage(), Traffic { up: 20, down: 20 });
    assert_eq!(r.take_usage(), Traffic::default());
    let delivered = r.stats();
    assert_eq!(delivered.started_at, initial.started_at);
    assert_eq!((delivered.frames_fwd, delivered.bytes_fwd), (3, 20));

    // A missing explicit lane is not an invitation to fall back.
    send(&mut a, B, 6, false, b"x").await;
    send(&mut a, A, 3, false, b"self").await;
    ping(&mut a).await;
    ping(&mut b1).await;
    assert_eq!(r.take_usage(), Traffic { up: 1, down: 0 });
    assert_eq!(r.stats().dropped["self"], 1);
    assert_eq!(r.stats().dropped["lane_mismatch"], 1);
    r.shutdown();
    let stopped = r.stats();
    assert_eq!(stopped.clients, 0);
    assert!(stopped.lanes.is_empty());
    assert_eq!((stopped.frames_fwd, stopped.bytes_fwd), (3, 20));
}

#[tokio::test]
async fn replacement_revocation_and_offline_throttling() {
    let r = relay();
    let mut old = connect(&r, A, 1).await;
    let mut a = connect(&r, A, 1).await;
    let mut b = connect(&r, B, 7).await;
    assert_eq!(next(&mut old).await, Frame::Close(2));
    ping(&mut a).await;
    r.set_devices([public_key(A)]);
    assert_eq!(next(&mut b).await, Frame::Close(7));
    assert_eq!(r.online(), 1);
    send(&mut a, B, 0, false, b"offline").await;
    send(&mut a, B, 0, false, b"offline").await;
    assert_eq!(next(&mut a).await, Frame::PeerGone(public_key(B)));
    ping(&mut a).await;
    assert_eq!(r.take_usage(), Traffic { up: 14, down: 0 });
    let stats = r.stats();
    assert_eq!(stats.dropped["no_dst"], 2);
    assert_eq!(stats.peer_gone_sent, 1);
    assert_eq!(stats.bytes_fwd, 0);
    r.shutdown();
    assert_eq!(next(&mut a).await, Frame::Close(4));
    assert_eq!(r.online(), 0);
}

#[tokio::test]
async fn unauthorized_and_replayed_hellos_never_register() {
    let r = relay();
    let (pending, hello) = link::begin(Transport::Reality, A, public_key(RELAY), TOKEN, 1, now()).unwrap();
    let mut a = socket(&r).await;
    let hello = Frame::Hello(hello);
    write_frame(&mut a, &hello).await.unwrap();
    let Frame::Welcome(welcome) = next(&mut a).await else {
        panic!("expected welcome")
    };
    pending.finish(&welcome).unwrap();
    let mut repeat = socket(&r).await;
    write_frame(&mut repeat, &hello).await.unwrap();
    let mut unknown = socket(&r).await;
    let (_, bad) = link::begin(Transport::Reality, [0x71; 32], public_key(RELAY), TOKEN, 2, now()).unwrap();
    write_frame(&mut unknown, &Frame::Hello(bad)).await.unwrap();
    let mut stale = socket(&r).await;
    let (_, old) = link::begin(Transport::Reality, A, public_key(RELAY), TOKEN, 2, now() - 30_000).unwrap();
    write_frame(&mut stale, &Frame::Hello(old)).await.unwrap();
    let mut future = socket(&r).await;
    let (_, early) = link::begin(Transport::Reality, A, public_key(RELAY), TOKEN, 2, now() + 300_000).unwrap();
    write_frame(&mut future, &Frame::Hello(early)).await.unwrap();
    let mut wrong = socket(&r).await;
    let (_, bad_token) = link::begin(Transport::Reality, A, public_key(RELAY), [55; 32], 2, now()).unwrap();
    write_frame(&mut wrong, &Frame::Hello(bad_token)).await.unwrap();
    let mut clients = [repeat, unknown, stale, future, wrong];
    for c in &mut clients {
        assert!(timeout(Duration::from_millis(100), read_frame(c)).await.is_err());
    }
    assert_eq!(r.online(), 1);
    ping(&mut a).await;
    let rejected = r.stats().rejected;
    assert_eq!(rejected["not_allowed"], 1);
    assert_eq!(rejected["replay"], 1);
    assert_eq!(rejected["before_start"], 1);
    assert_eq!(rejected["skew"], 1);
    assert_eq!(rejected["noise"], 1);
    assert_eq!(rejected.values().sum::<u64>(), 5);
    r.shutdown();
    for c in &mut clients {
        assert!(timeout(WAIT, read_frame(c)).await.unwrap().is_err());
    }
}

#[tokio::test]
async fn queued_relay_frames_preserve_order_across_multiple_records() {
    let r = relay();
    let mut a = connect(&r, A, 3).await;
    let mut b = connect(&r, B, 1).await;
    let key = public_key(B);
    let sender = tokio::spawn(async move {
        for n in 0..128 {
            let frame = Frame::Send {
                key,
                lane: 0,
                flags: 0,
                payload: vec![n; 512],
            };
            write_frame(&mut a, &frame).await.unwrap();
        }
        ping(&mut a).await;
    });
    let key = public_key(A);
    for n in 0..128 {
        assert_eq!(
            next(&mut b).await,
            Frame::Recv {
                key,
                lane: 3,
                payload: vec![n; 512]
            }
        );
    }
    sender.await.unwrap();
    assert_eq!(r.stats().frames_fwd, 128);
    assert_eq!(r.take_usage(), Traffic { up: 65536, down: 65536 });
    r.shutdown();
}

#[tokio::test]
async fn busy_destination_only_counts_packets_accepted_by_its_queue() {
    let r = relay();
    let mut a = connect(&r, A, 3).await;
    let _stalled = connect(&r, B, 1).await;
    let frame = Frame::Send {
        key: public_key(B),
        flags: 0,
        lane: 0,
        payload: vec![1; 2048],
    };
    for _ in 0..1100 {
        write_frame(&mut a, &frame).await.unwrap();
    }
    ping(&mut a).await;
    let stats = r.stats();
    assert!(stats.dropped["queue"] > 0);
    assert_eq!(stats.frames_fwd + stats.dropped["queue"], 1100);
    assert_eq!(stats.bytes_fwd, stats.frames_fwd * 2048);
    r.shutdown();
    assert_eq!(
        r.take_usage(),
        Traffic {
            up: 1100 * 2048,
            down: stats.bytes_fwd
        }
    );
    assert_eq!(r.take_usage(), Traffic::default());
    assert_eq!(r.stats().bytes_fwd, stats.bytes_fwd);
}

async fn reserve_watch_range() -> (u16, UdpSocket) {
    loop {
        let held = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let middle = held.local_addr().unwrap().port();
        if (1025..65535).contains(&middle)
            && UdpSocket::bind(("127.0.0.1", middle - 1)).await.is_ok()
            && UdpSocket::bind(("127.0.0.1", middle + 1)).await.is_ok()
        {
            return (middle - 1, held);
        }
    }
}

#[tokio::test]
async fn wildcard_watch_keeps_the_ipv6_port_free() {
    let r = relay();
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        return;
    }
    let (base, held) = reserve_watch_range().await;
    let ipv6 = UdpSocket::bind(("::1", base + 1)).await.unwrap();
    drop(held);
    r.start_watch(Ipv4Addr::UNSPECIFIED.into(), base, base + 2, 16)
        .await
        .unwrap();
    // Windows gives one address of a taken wildcard port to somebody else.
    let taken = if cfg!(windows) { "0.0.0.0" } else { "127.0.0.1" };
    assert!(UdpSocket::bind((taken, base + 1)).await.is_err());
    drop(ipv6);
    UdpSocket::bind(("::1", base + 1)).await.unwrap();
    r.shutdown();
}

#[tokio::test]
async fn a_busy_watch_range_is_retried_without_blocking_the_relay() {
    let r = relay();
    let local = Ipv4Addr::LOCALHOST.into();
    r.watch_or_retry(local, 0, 0, 0).await.unwrap();
    assert!(r.watch_or_retry(local, 4000, 4001, 16).await.is_err());
    let (base, held) = reserve_watch_range().await;
    r.watch_or_retry(local, base, base + 2, 16).await.unwrap();
    // The failed attempt must release all earlier sockets.
    UdpSocket::bind(("127.0.0.1", base)).await.unwrap();
    let mut a = connect(&r, A, 1).await;
    ping(&mut a).await;
    drop(a);
    drop(held);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    timeout(WAIT, async {
        while UdpSocket::bind(("127.0.0.1", base + 2)).await.is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut a = connect(&r, A, 2).await;
    send(&mut a, RELAY, 0, false, &Control::Watch { req: 27 }.encode()).await;
    ping(&mut a).await;
    let mut keys = Keys::new(A, public_key(RELAY)).unwrap();
    assert_eq!(seen(&mut a, &mut keys, base, 1).await, 27);
    r.shutdown();
}

async fn bind_watch(relay: &Relay) -> u16 {
    for _ in 0..50 {
        let reservation = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let base = reservation.local_addr().unwrap().port();
        drop(reservation);
        if base < 65534
            && relay
                .start_watch(Ipv4Addr::LOCALHOST.into(), base, base + 2, 16)
                .await
                .is_ok()
        {
            return base;
        }
    }
    panic!("cannot reserve three consecutive UDP ports")
}

#[tokio::test]
async fn watch_reports_seen_only_on_authorized_lane() {
    let r = relay();
    let base = bind_watch(&r).await;
    let mut a = connect(&r, A, 1).await;
    send(&mut a, RELAY, 0, false, &Control::Watch { req: 27 }.encode()).await;
    ping(&mut a).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = client.local_addr().unwrap();
    let port = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), base + 2);
    let mut keys = Keys::new(A, public_key(RELAY)).unwrap();
    let packet = keys.seal(16, &Message::ping(0, 98, 1)).unwrap();
    client.send_to(&packet, port).await.unwrap();
    let Frame::Recv { key, lane, payload } = next(&mut a).await else {
        panic!("expected watched address")
    };
    assert_eq!(key, public_key(RELAY));
    assert_eq!(lane, 0);
    assert_eq!(
        Control::decode(&payload).unwrap(),
        Control::Seen {
            req: 27,
            seq: 98,
            port: 2,
            addr
        }
    );
    client.send_to(&packet, port).await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), client.recv_from(&mut [0; 16]))
            .await
            .is_err()
    );
    ping(&mut a).await;
    assert_eq!(r.take_usage(), Traffic::default());
    r.shutdown();
}

async fn seen(lane: &mut DuplexStream, keys: &mut Keys, port: u16, seq: u32) -> u32 {
    let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let packet = keys.seal(16, &Message::ping(0, seq, 1)).unwrap();
    source.send_to(&packet, ("127.0.0.1", port)).await.unwrap();
    let Frame::Recv { key, payload, .. } = next(lane).await else {
        panic!("missing observation")
    };
    assert_eq!(key, public_key(RELAY));
    let Control::Seen { req, addr, .. } = Control::decode(&payload).unwrap() else {
        panic!("wrong control")
    };
    assert_eq!(addr, source.local_addr().unwrap());
    req
}

#[tokio::test]
async fn watch_burst_is_per_device_and_recovers_after_a_second() {
    let relay = relay();
    let port = bind_watch(&relay).await;
    let mut a = connect(&relay, A, 1).await;
    let mut b = connect(&relay, B, 1).await;
    let mut alice = Keys::new(A, public_key(RELAY)).unwrap();
    let mut bob = Keys::new(B, public_key(RELAY)).unwrap();
    for req in 1..=4 {
        send(&mut a, RELAY, 0, false, &Control::Watch { req }.encode()).await;
    }
    ping(&mut a).await;
    send(&mut b, RELAY, 0, false, &Control::Watch { req: 4 }.encode()).await;
    ping(&mut b).await;
    assert_eq!(seen(&mut a, &mut alice, port, 1).await, 3);
    assert_eq!(seen(&mut b, &mut bob, port, 2).await, 4);
    tokio::time::sleep(Duration::from_millis(1050)).await;
    send(&mut a, RELAY, 0, false, &Control::Watch { req: 5 }.encode()).await;
    ping(&mut a).await;
    assert_eq!(seen(&mut a, &mut alice, port, 3).await, 5);
    relay.shutdown();
}

#[tokio::test]
async fn watch_ignores_unknown_probes_and_unauthorized_devices() {
    let relay = relay();
    let port = bind_watch(&relay).await;
    let mut a = connect(&relay, A, 1).await;
    let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = ("127.0.0.1", port);
    let mut keys = Keys::new(A, public_key(RELAY)).unwrap();
    let probe = keys.seal(16, &Message::ping(0, 1, 1)).unwrap();
    source.send_to(&probe, dst).await.unwrap();
    assert!(timeout(Duration::from_millis(60), read_frame(&mut a)).await.is_err());
    send(&mut a, RELAY, 0, false, &Control::Watch { req: 1 }.encode()).await;
    ping(&mut a).await;
    let invalid_path = Message::ping(1, 2, 1);
    let mut punch = Message::ping(0, 3, 1);
    punch.kind = Kind::Ping { attempt: Some(123) };
    for m in [invalid_path, punch] {
        source.send_to(&keys.seal(16, &m).unwrap(), dst).await.unwrap();
    }
    let mut other = Keys::new(B, public_key(RELAY)).unwrap();
    for n in 2..12 {
        source
            .send_to(&other.seal(16, &Message::ping(0, n, 1)).unwrap(), dst)
            .await
            .unwrap();
    }
    assert!(timeout(Duration::from_millis(60), read_frame(&mut a)).await.is_err());
    assert_eq!(seen(&mut a, &mut keys, port, 12).await, 1);
    relay.shutdown();
}

/// A platform keeps what a device has not read, so writing never blocks.
#[tokio::test]
async fn a_websocket_carries_only_what_the_device_has_acknowledged() {
    let r = Relay::new(Transport::WebSocket, RELAY, TOKEN, [public_key(A), public_key(B)]).unwrap();
    let mut a = connect_over(&r, Transport::WebSocket, A, 1).await;
    let mut b = connect_over(&r, Transport::WebSocket, B, 1).await;
    let frame = Frame::Send {
        key: public_key(B),
        flags: 0,
        lane: 0,
        payload: vec![1; 2048],
    };
    let flood = 1500;
    let sender = tokio::spawn(async move {
        for _ in 0..flood {
            write_frame(&mut a, &frame).await.unwrap();
        }
        a
    });
    let mut tokens = Vec::new();
    let mut received = 0;
    while let Ok(frame) = timeout(Duration::from_millis(500), read_frame(&mut b)).await {
        match frame.unwrap() {
            Frame::Recv { payload, .. } => received += payload.len(),
            Frame::Ping(token) => tokens.push(token),
            _ => {}
        }
    }
    assert!(received.abs_diff(1 << 20) < 65536, "{received}");
    let _a = sender.await.unwrap();
    // One acknowledgement of the last PING covers all before it.
    write_frame(&mut b, &Frame::Pong(*tokens.last().unwrap()))
        .await
        .unwrap();
    assert!(matches!(next(&mut b).await, Frame::Recv { .. }));
    r.shutdown();
}

#[tokio::test]
async fn a_registration_is_bound_to_what_carries_it() {
    let r = Relay::new(Transport::WebSocket, RELAY, TOKEN, [public_key(A)]).unwrap();
    let mut a = socket(&r).await;
    let (_, hello) = link::begin(Transport::Reality, A, public_key(RELAY), TOKEN, 1, now()).unwrap();
    write_frame(&mut a, &Frame::Hello(hello)).await.unwrap();
    assert!(timeout(Duration::from_millis(100), read_frame(&mut a)).await.is_err());
    assert_eq!(r.stats().rejected["noise"], 1);
    connect_over(&r, Transport::WebSocket, A, 1).await;
    assert_eq!(r.stats().lanes, [("websocket", 1)].into());
    r.shutdown();
}
