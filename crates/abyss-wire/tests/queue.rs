use abyss_wire::{Frame, MAX_PAYLOAD, queue, stream::read_frame};
use std::{io::ErrorKind, time::Duration};
use tokio::time::timeout;

fn send(size: usize) -> Frame {
    Frame::Send {
        flags: 0,
        lane: 1,
        key: [1; 32],
        payload: vec![5; size],
    }
}

#[tokio::test]
async fn limits_count_the_encoded_frame_and_client_drop_unblocks_the_writer() {
    let frame = send(7);
    let size = frame.encode().unwrap().len();
    let (tx, mut rx) = queue::channel(2, size);
    tx.try_send(frame.clone()).unwrap();
    assert_eq!(tx.usage(), (1, size));
    assert_eq!(tx.try_send(Frame::Pong(0)).unwrap_err().kind(), ErrorKind::WouldBlock);
    assert_eq!(rx.recv().await.unwrap(), frame.encode().unwrap());
    assert_eq!(tx.usage(), (0, 0));
    tx.try_send(Frame::Pong(2)).unwrap();
    tx.try_send(Frame::Pong(3)).unwrap();
    assert_eq!(tx.try_send(Frame::Pong(4)).unwrap_err().kind(), ErrorKind::WouldBlock);
    drop(tx);
    let batch = rx.recv().await.unwrap();
    let mut stream = &batch[..];
    assert_eq!(read_frame(&mut stream).await.unwrap(), Frame::Pong(2));
    assert_eq!(read_frame(&mut stream).await.unwrap(), Frame::Pong(3));
    assert!(stream.is_empty());
    assert!(rx.recv().await.is_none());
}

#[tokio::test]
async fn batches_fit_one_tls_record_and_a_new_payload_limit_takes_effect_on_handover() {
    let (tx, mut rx) = queue::channel(1024, 1 << 20);
    for i in 0..30 {
        tx.try_send(send(MAX_PAYLOAD)).unwrap();
        tx.try_send(Frame::Pong(i)).unwrap();
    }
    let mut received = 0;
    while received < 30 {
        let batch = rx.recv().await.unwrap();
        assert!(batch.len() <= 16 * 1024);
        let mut bytes = &batch[..];
        while !bytes.is_empty() {
            assert_eq!(read_frame(&mut bytes).await.unwrap(), send(MAX_PAYLOAD));
            assert_eq!(read_frame(&mut bytes).await.unwrap(), Frame::Pong(received));
            received += 1;
        }
    }
    assert_eq!(tx.usage(), (0, 0));
    tx.try_send(send(1500)).unwrap();
    tx.try_send(send(1200)).unwrap();
    let (batch, dropped) = rx.recv_limited(1280).await.unwrap();
    assert_eq!(batch, send(1200).encode().unwrap());
    assert_eq!(dropped, 1);
    assert_eq!(tx.usage(), (0, 0));
    assert!(tx.try_send(send(MAX_PAYLOAD + 1)).is_err());
    drop(rx);
    assert!(tx.is_closed());
    assert_eq!(tx.try_send(send(1)).unwrap_err().kind(), ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn cancelled_wait_and_repeated_empty_transitions_preserve_notifications() {
    let (tx, mut rx) = queue::channel(1, 0);
    assert!(timeout(Duration::from_millis(10), rx.recv()).await.is_err());
    timeout(Duration::from_secs(3), async {
        for i in 0..100 {
            let tx = tx.clone();
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                tx.try_send(Frame::Ping(i)).unwrap();
            });
            assert_eq!(rx.recv().await.unwrap(), Frame::Ping(i).encode().unwrap());
        }
    })
    .await
    .unwrap();
}
