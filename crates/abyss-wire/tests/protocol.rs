use abyss_wire::{
    Control, Frame, MAX_PAYLOAD,
    link::{Server, Transport, begin},
    probe::{Keys, Message, Window},
    public_key,
};
use std::time::Instant;

#[test]
fn decode_all_frames_and_lengths() {
    for frame in [
        Frame::Hello(vec![1; 128]),
        Frame::Welcome(vec![2; 768]),
        Frame::Send {
            flags: 1,
            lane: 0,
            key: [3; 32],
            payload: vec![4; MAX_PAYLOAD],
        },
        Frame::Recv {
            lane: 255,
            key: [4; 32],
            payload: vec![5; 1],
        },
        Frame::Ping(7),
        Frame::Pong(u64::MAX),
        Frame::Close(7),
        Frame::Pad(vec![]),
        Frame::PeerGone([8; 32]),
    ] {
        let mut b = frame.encode().unwrap();
        assert_eq!(Frame::decode(&b).unwrap(), frame);
        for n in 0..b.len() {
            assert!(Frame::decode(&b[..n]).is_err());
        }
        b.push(0);
        assert!(Frame::decode(&b).is_err());
    }
    assert!(
        Frame::Send {
            flags: 0,
            lane: 0,
            key: [1; 32],
            payload: vec![]
        }
        .encode()
        .is_err()
    );
    assert!(Frame::decode(&[0, 1, 10]).is_err());
    assert!(Frame::decode(&[0, 1, 3]).is_err());
    assert!(Frame::decode(&[0, 0]).is_err());
}

#[test]
fn control_messages_match_the_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!("vectors/messages.json")).unwrap();
    for v in vectors.as_array().unwrap() {
        let b = hex::decode(v["bytes"].as_str().unwrap()).unwrap();
        let control = Control::decode(&b).unwrap();
        let bytes = control.encode();
        let len = if b[1] == 8 { 6 } else { 30 };
        assert_eq!(&bytes[..len], &b[..len]);
        assert_eq!(Control::decode(&bytes).unwrap(), control);
        for n in 0..len {
            assert!(Control::decode(&b[..n]).is_err());
        }
    }
}

#[test]
fn registration_identity_token_time_and_replay() {
    let relay = public_key([11; 32]);
    let mut server = Server::new(Transport::Reality, [11; 32], [9; 32], 1000).unwrap();
    let (pending, hello) = begin(Transport::Reality, [21; 32], relay, [9; 32], 7, 1200).unwrap();
    assert!(server.accept(&hello, 1200, |_| false).is_err());
    let (session, welcome) = server.accept(&hello, 1200, |id| *id == public_key([21; 32])).unwrap();
    assert_eq!(session, pending.finish(&welcome).unwrap());
    assert_eq!(session.lane, 7);
    assert!(server.accept(&hello, 1201, |_| true).is_err());
    for (token, t) in [([8; 32], 1200), ([9; 32], 999), ([9; 32], 121201)] {
        let (_, hello) = begin(Transport::Reality, [21; 32], relay, token, 7, t).unwrap();
        assert!(server.accept(&hello, 1200, |_| true).is_err());
    }
}

#[test]
fn probe_round_trip_replay_and_bad_tag() {
    let mut sender = Keys::new([21; 32], public_key([11; 32])).unwrap();
    let receiver = Keys::new([11; 32], public_key([21; 32])).unwrap();
    let m = Message::ping(0, 77, 444);
    let mut packet = sender.seal(16, &m).unwrap();
    let now = Instant::now();
    let mut window = Window::default();
    assert_eq!(sender.open(16, &packet, &mut window, now).unwrap(), None);
    assert_eq!(receiver.open(16, &packet, &mut window, now).unwrap(), Some(m));
    assert!(receiver.open(16, &packet, &mut window, now).is_err());
    *packet.last_mut().unwrap() ^= 1;
    assert!(receiver.open(16, &packet, &mut Window::default(), now).is_err());
    packet[32] ^= 1;
    assert!(
        receiver
            .open(16, &packet, &mut Window::default(), now)
            .unwrap()
            .is_none()
    );
}

// Recorded with the public test inputs below. The private ephemeral key was
// never persisted.
#[test]
fn a_recorded_initiator_registers() {
    let hello = hex::decode(include_str!("vectors/hello.hex").trim()).unwrap();
    let mut server = Server::new(Transport::Reality, [33; 32], [44; 32], 123456).unwrap();
    let (session, _) = server.accept(&hello, 123456, |k| *k == public_key([11; 32])).unwrap();
    assert_eq!(session.lane, 9);
    let mut later = Server::new(Transport::Reality, [33; 32], [44; 32], 123457).unwrap();
    assert!(later.accept(&hello, 123456, |_| true).is_err());
}
