use abyss_cloudflare::{Machine, active_hosts, relay_credential};
use abyss_protocol::{Report, Snapshot};
use abyss_relay::Transport;
use abyss_wire::{
    Frame, Key, PRIMARY, link, public_key,
    stream::{read_frame, write_frame},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::{
    io::{DuplexStream, duplex},
    time::timeout,
};

const EDGE: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.edge.json");
const IDLE: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.idle.json");
const RELAY: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.relay-websocket.json");
const REALITY: &[u8] = include_bytes!("../../../protocol/v1/testdata/config.relay.json");

const LINK: Key = [0x18; 32];
const A: Key = [0x01; 32];
const B: Key = [0x32; 32];
const NOW: u64 = 1_796_400_120;

fn encoded(private: Key) -> String {
    URL_SAFE_NO_PAD.encode(public_key(private))
}

/// The devices of the example with keys that the test knows.
fn relay(devices: &[Key]) -> Snapshot {
    let mut snapshot = Snapshot::decode(RELAY).unwrap();
    let node = snapshot.node.as_mut().unwrap().relay.as_mut().unwrap();
    node.devices.truncate(devices.len());
    for (device, private) in node.devices.iter_mut().zip(devices) {
        device.key = encoded(*private);
    }
    snapshot
}

fn machine(snapshot: Snapshot) -> Machine {
    let mut machine = Machine::new(NOW);
    machine.apply(snapshot, LINK).unwrap();
    machine
}

fn checked(machine: &mut Machine, now: u64) -> Report {
    Report::decode(&machine.report(now).encode().unwrap()).unwrap()
}

async fn next(lane: &mut DuplexStream) -> Frame {
    timeout(Duration::from_secs(3), read_frame(lane))
        .await
        .unwrap()
        .unwrap()
}

async fn register(machine: &Machine, private: Key) -> DuplexStream {
    let assigned = machine.snapshot().node.as_ref().unwrap().relay.as_ref().unwrap();
    let relay = machine.relay(assigned.uuid.parse().unwrap()).unwrap();
    let token = URL_SAFE_NO_PAD.decode(&assigned.token).unwrap().try_into().unwrap();
    let (mut lane, server) = duplex(16384);
    tokio::spawn(async move {
        let _ = relay.serve(server).await;
    });
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    let (pending, hello) = link::begin(Transport::WebSocket, private, public_key(LINK), token, 1, now).unwrap();
    write_frame(&mut lane, &Frame::Hello(hello)).await.unwrap();
    let Frame::Welcome(welcome) = next(&mut lane).await else {
        panic!("expected welcome")
    };
    pending.finish(&welcome).unwrap();
    lane
}

#[test]
fn an_edge_follows_the_panel() {
    let mut machine = machine(Snapshot::decode(EDGE).unwrap());
    let report = checked(&mut machine, NOW);
    assert_eq!(report.roles.as_ref().unwrap(), &["edge", "relay"]);
    assert_eq!(report.node_id, machine.snapshot().node.as_ref().map(|n| n.id.clone()));
    assert_eq!(report.generation, machine.snapshot().generation);
    assert!(report.inbound.listening);
    assert!(report.inbound.link_key.is_empty());
    assert_eq!(report.edge.len(), 2);
    assert_eq!(report.edge[0].host, "links.example.org");
    assert_eq!(report.edge[0].until, 0);

    let mut snapshot = Snapshot::decode(EDGE).unwrap();
    snapshot.node.as_mut().unwrap().status = "draining".into();
    assert_eq!(active_hosts(&snapshot).len(), 2);
    snapshot.node.as_mut().unwrap().status = "disabled".into();
    machine.apply(snapshot, LINK).unwrap();
    assert!(active_hosts(machine.snapshot()).is_empty());
    assert!(!checked(&mut machine, NOW).inbound.listening);

    machine.apply(Snapshot::decode(IDLE).unwrap(), LINK).unwrap();
    let report = checked(&mut machine, NOW);
    assert!(report.node_id.is_none() && !report.inbound.listening);
    assert!(active_hosts(machine.snapshot()).is_empty());
}

#[test]
fn a_relay_needs_its_credential_in_the_path() {
    let machine = machine(relay(&[A]));
    let id = "063a61c3-7635-4a78-af4a-64804a13d619";
    let credential = |uri: String| relay_credential(&uri.parse().unwrap());
    let found = credential(format!("https://relay.example.com/{id}")).unwrap();
    assert!(machine.relay(found).is_some());
    assert!(
        machine
            .relay("163a61c3-7635-4a78-af4a-64804a13d619".parse().unwrap())
            .is_none()
    );
    for refused in [
        format!("http://relay.example.com/{id}"),
        format!("https://relay.example.com/{}", id.to_uppercase()),
        format!("https://relay.example.com/{}", id.replace('-', "")),
        format!("https://relay.example.com/{id}/"),
        "https://relay.example.com/".into(),
    ] {
        assert!(credential(refused).is_none());
    }
}

#[test]
fn a_worker_has_no_port_for_reality() {
    let mut machine = machine(Snapshot::decode(REALITY).unwrap());
    let report = checked(&mut machine, NOW);
    assert!(!report.inbound.listening);
    assert!(report.inbound.link_key.is_empty());
}

#[tokio::test]
async fn a_report_counts_what_the_relay_has_carried() {
    let mut machine = machine(relay(&[A, B]));
    let mut a = register(&machine, A).await;
    let mut b = register(&machine, B).await;
    let send = Frame::Send {
        lane: 0,
        key: public_key(B),
        flags: PRIMARY,
        payload: b"hello".to_vec(),
    };
    write_frame(&mut a, &send).await.unwrap();
    assert!(matches!(next(&mut b).await, Frame::Recv { payload, .. } if payload == b"hello"));

    let first = checked(&mut machine, NOW + 60);
    assert!(first.inbound.listening);
    assert_eq!(first.inbound.link_key, encoded(LINK));
    assert_eq!((first.seq, first.from, first.to), (1, NOW, NOW + 60));
    assert_eq!((first.online, first.traffic.up, first.traffic.down), (2, 5, 5));
    let role = first.by_role.unwrap().relay.unwrap();
    assert_eq!((role.online, role.traffic), (2, first.traffic));

    // What was carried before a change of the credential is not lost.
    write_frame(&mut a, &send).await.unwrap();
    next(&mut b).await;
    let mut other = relay(&[A, B]);
    let assigned = other.node.as_mut().unwrap().relay.as_mut().unwrap();
    assigned.uuid = "163a61c3-7635-4a78-af4a-64804a13d619".into();
    machine.apply(other, LINK).unwrap();
    assert_eq!(next(&mut a).await, Frame::Close(4));
    let second = checked(&mut machine, NOW + 120);
    assert_eq!(second.boot_id, first.boot_id);
    assert_eq!((second.seq, second.from), (2, NOW + 60));
    assert_eq!((second.online, second.traffic.up), (0, 5));
}

#[tokio::test]
async fn only_a_removed_device_loses_its_lane() {
    let mut machine = machine(relay(&[A, B]));
    let mut a = register(&machine, A).await;
    let mut b = register(&machine, B).await;
    machine.apply(relay(&[A]), LINK).unwrap();
    assert_eq!(next(&mut b).await, Frame::Close(7));
    write_frame(&mut a, &Frame::Ping(8)).await.unwrap();
    assert_eq!(next(&mut a).await, Frame::Pong(8));

    // The role is gone, and with it the relay.
    machine.apply(Snapshot::decode(IDLE).unwrap(), LINK).unwrap();
    assert_eq!(next(&mut a).await, Frame::Close(4));
}
