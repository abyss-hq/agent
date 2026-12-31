//! A full outbound TCP buffer does not prevent the Relay from sending frames.
use abyss_device::{Device, public_key};
use abyss_protocol::DeviceMap;
use abyss_wire::{
    Frame, link,
    stream::{read_frame, write_frame},
};
use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::{
    io::{DuplexStream, duplex},
    task::JoinHandle,
    time::{Duration, sleep, timeout},
};

struct Lane {
    _device: Device,
    relay: DuplexStream,
    running: JoinHandle<Result<()>>,
}

async fn congested() -> Result<Lane> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let mut map: DeviceMap = serde_json::from_str(include_str!("../../../protocol/v1/testdata/map.plain.json"))?;
    map.issued_at = now.as_secs();
    map.expires_at = map.issued_at + 3600;
    map.this.key = URL_SAFE_NO_PAD.encode(public_key([11; 32]));
    map.relays[0].key = URL_SAFE_NO_PAD.encode(public_key([33; 32]));
    map.relays[0].token = URL_SAFE_NO_PAD.encode([44; 32]);
    let device = Device::new([11; 32], &map)?;
    let handle = device.handle();
    // One PONG fits, but the next can only write the first five bytes.
    let (client, mut relay) = duplex(16);
    let running = tokio::spawn(async move { handle.attach(2, client).await });
    let Frame::Hello(hello) = read_frame(&mut relay).await? else {
        bail!("missing HELLO")
    };
    let mut server = link::Server::new(link::Transport::Reality, [33; 32], [44; 32], 0)?;
    let (session, welcome) = server.accept(&hello, now.as_millis() as i64, |k| *k == public_key([11; 32]))?;
    assert_eq!(session.keepalive, 5);
    write_frame(&mut relay, &Frame::Welcome(welcome)).await?;
    write_frame(&mut relay, &Frame::Ping(1)).await?;
    write_frame(&mut relay, &Frame::Ping(2)).await?;
    tokio::task::yield_now().await;
    Ok(Lane {
        _device: device,
        relay,
        running,
    })
}

#[tokio::test(start_paused = true)]
async fn inbound_frames_keep_the_lane_alive_during_a_partial_write() -> Result<()> {
    let mut lane = congested().await?;
    for token in 3..=7 {
        sleep(Duration::from_secs(4)).await;
        timeout(
            Duration::from_secs(1),
            write_frame(&mut lane.relay, &Frame::Ping(token)),
        )
        .await??;
        assert!(!lane.running.is_finished());
    }
    // The partially sent PONG must finish once, ahead of the later replies.
    for token in 1..=7 {
        assert_eq!(
            timeout(Duration::from_secs(1), read_frame(&mut lane.relay)).await??,
            Frame::Pong(token)
        );
    }
    drop(lane.relay);
    assert!(timeout(Duration::from_secs(1), lane.running).await??.is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn relay_shutdown_interrupts_a_blocked_write_without_waiting_for_the_watchdog() -> Result<()> {
    let mut lane = congested().await?;
    write_frame(&mut lane.relay, &Frame::Close(1)).await?;
    let error = timeout(Duration::from_millis(100), lane.running).await??.unwrap_err();
    assert_eq!(error.to_string(), "relay closed lane (1)");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn silent_relay_still_expires_after_three_keepalives_during_a_partial_write() -> Result<()> {
    let mut lane = congested().await?;
    assert!(timeout(Duration::from_secs(14), &mut lane.running).await.is_err());
    let error = timeout(Duration::from_secs(2), lane.running).await??.unwrap_err();
    assert_eq!(error.to_string(), "relay keepalive expired");
    Ok(())
}
