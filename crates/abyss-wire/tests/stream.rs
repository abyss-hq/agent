use abyss_wire::Frame;
use abyss_wire::stream::{FrameReader, read_frame, write_frame};
use tokio::io::{AsyncWriteExt, duplex};
use tokio::time::{Duration, timeout};

#[tokio::test]
async fn partial_frames_survive_cancellation() {
    let (mut tx, rx) = duplex(4096);
    let mut reader = FrameReader::new(rx);
    let frame = Frame::Ping(100);
    let bytes = frame.encode().unwrap();
    tx.write_all(&bytes[..4]).await.unwrap();
    assert!(timeout(Duration::from_millis(10), reader.read()).await.is_err());
    tx.write_all(&bytes[4..]).await.unwrap();
    write_frame(&mut tx, &Frame::Pong(88)).await.unwrap();
    assert_eq!(reader.read().await.unwrap(), frame);
    assert_eq!(reader.read().await.unwrap(), Frame::Pong(88));
}

#[tokio::test]
async fn oversized_frame_is_dropped_before_body() {
    let (mut tx, mut rx) = duplex(4096);
    tx.write_all(&[255, 255]).await.unwrap();
    assert_eq!(
        read_frame(&mut rx).await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
}
