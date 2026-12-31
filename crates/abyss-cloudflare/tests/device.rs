//! Two devices meet at a Worker in workerd. Its part is in worker.mjs.
use abyss_proxy::{Carrier, Client};
use abyss_wire::{
    Frame, Key, PRIMARY,
    link::{self, Transport},
    public_key,
    stream::{FrameReader, write_frame},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use std::{
    env::var,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf, split},
    time::timeout,
};
use uuid::Uuid;

const A: Key = [0x01; 32];
const B: Key = [0x32; 32];
const WAIT: Duration = Duration::from_secs(10);

trait Stream: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> Stream for T {}

struct Lane {
    reader: FrameReader<ReadHalf<Box<dyn Stream + Unpin>>>,
    writer: WriteHalf<Box<dyn Stream + Unpin>>,
}

impl Lane {
    async fn next(&mut self) -> Frame {
        loop {
            let frame = timeout(WAIT, self.reader.read()).await.unwrap().unwrap();
            match frame {
                Frame::Ping(token) => self.send(&Frame::Pong(token)).await,
                frame => return frame,
            }
        }
    }

    async fn send(&mut self, frame: &Frame) {
        write_frame(&mut self.writer, frame).await.unwrap();
    }
}

fn key(name: &str) -> Key {
    let bytes = URL_SAFE_NO_PAD.decode(var(name).unwrap()).unwrap();
    bytes.try_into().unwrap()
}

fn worker(credential: Uuid) -> Client {
    Client {
        server: "127.0.0.1".into(),
        port: var("WORKER_PORT").unwrap().parse().unwrap(),
        name: "relay.example.com".into(),
        uuid: credential,
        carrier: Carrier::WebSocket {
            path: format!("/{credential}"),
            roots: vec![STANDARD.decode(var("WORKER_ROOT").unwrap()).unwrap()],
        },
    }
}

async fn register(private: Key) -> Option<Lane> {
    let worker = worker(var("WORKER_CREDENTIAL").unwrap().parse().unwrap());
    let (stream, _) = timeout(WAIT, worker.relay_monitored()).await.unwrap().unwrap();
    let (reader, mut writer) = split(Box::new(stream) as Box<dyn Stream + Unpin>);
    let mut reader = FrameReader::new(reader);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    let relay = key("WORKER_KEY");
    let (pending, hello) = link::begin(Transport::WebSocket, private, relay, key("WORKER_TOKEN"), 1, now).unwrap();
    write_frame(&mut writer, &Frame::Hello(hello)).await.unwrap();
    let Ok(Frame::Welcome(welcome)) = timeout(WAIT + WAIT, reader.read()).await.unwrap() else {
        return None;
    };
    pending.finish(&welcome).unwrap();
    Some(Lane { reader, writer })
}

#[tokio::test]
#[ignore = "started by worker.mjs"]
async fn devices_meet_at_a_worker() {
    let (mut a, mut b) = tokio::join!(register(A), register(B));
    let (a, b) = (a.as_mut().unwrap(), b.as_mut().unwrap());
    // More than the relay lets a device leave unread.
    for n in 0..2000u32 {
        let payload: Vec<u8> = n.to_be_bytes().repeat(300);
        a.send(&Frame::Send {
            lane: 0,
            key: public_key(B),
            flags: PRIMARY,
            payload: payload.clone(),
        })
        .await;
        let Frame::Recv { key, payload: got, .. } = b.next().await else {
            panic!("expected a packet")
        };
        assert!(key == public_key(A) && got == payload);
    }
    b.send(&Frame::Send {
        lane: 0,
        key: public_key(A),
        flags: PRIMARY,
        payload: b"answer".to_vec(),
    })
    .await;
    assert!(matches!(a.next().await, Frame::Recv { payload, .. } if payload == b"answer"));

    // Neither another network nor a removed device gets in.
    assert!(worker(Uuid::new_v4()).relay_monitored().await.is_err());
    assert!(register([0x07; 32]).await.is_none());
}
