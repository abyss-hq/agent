//! What the end-to-end tests of both systems ask of the exit, and how.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    path::Path,
    process::Command,
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const HOME: &str = "192.168.1.5";
pub const EXITS: [&str; 2] = ["5.5.5.1", "5.5.5.2"];
pub const ORIGIN: &str = "93.184.216.34";
pub const ORIGIN_V6: &str = "2606:2800:220:1::1";

/// A registered computer with a signed map. Its panel and relays do not
/// answer, but their names resolve, and Mesh has an interface.
pub fn enroll(state: &Path) -> Result<()> {
    let signer = SigningKey::from_bytes(&[52; 32]);
    let mut map: Value = serde_json::from_str(include_str!("../../../../protocol/v1/testdata/map.plain.json"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    map["issued_at"] = json!(now);
    map["expires_at"] = json!(now + 3600);
    map["self"]["key"] = json!(URL_SAFE_NO_PAD.encode(abyss_device::public_key([11; 32])));
    map["relays"][0]["reality"]["address"] = json!(EXITS[0]);
    map["relays"][0]["entrances"] = json!([{"address": "relay.exit.test", "port": 443}]);
    let other: Value = serde_json::from_str(include_str!("../../../../protocol/v1/testdata/map.websocket.json"))?;
    map["relays"]
        .as_array_mut()
        .context("relays")?
        .push(other["relays"][1].clone());
    map["relays"][1]["url"] = json!("wss://web.exit.test/063a61c3-7635-4a78-af4a-64804a13d619");
    let id = map["self"]["id"].as_str().context("id")?;
    let credentials = json!({
        "url": "https://panel.exit.test", "device_id": id, "network_id": map["network"]["id"],
        "bearer": format!("abyss-dk1-{id}-{}", "x".repeat(43)),
        "signer": URL_SAFE_NO_PAD.encode(signer.verifying_key().to_bytes()),
        "token_sha256": "0".repeat(64),
    });
    let key = json!({"private_key": URL_SAFE_NO_PAD.encode([11; 32]), "listen_port": 41641});
    let map = map.to_string();
    let signature = signer.sign(format!("abyss-map-v1\n{map}").as_bytes());
    let answer =
        json!({"v": 1, "map": map, "revision": "a", "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes())});
    for (name, value) in [("credentials", credentials), ("wireguard", key), ("map", answer)] {
        std::fs::write(state.join(name).with_extension("json"), value.to_string())?;
    }
    Ok(())
}

pub fn contains(all: &[u8], part: &[u8]) -> bool {
    all.windows(part.len()).any(|w| w == part)
}

pub fn until(what: &str, secs: u64, mut done: impl FnMut() -> bool) -> Result<()> {
    let start = Instant::now();
    while !done() {
        ensure!(start.elapsed() < Duration::from_secs(secs), "timed out: {what}");
        sleep(Duration::from_millis(50));
    }
    eprintln!("{what}: {:.1} s", start.elapsed().as_secs_f32());
    Ok(())
}

pub fn cli(args: &[&str]) -> Result<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_abyssd")).args(args).output()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    ensure!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    Ok(text)
}

pub const PATIENCE: Duration = Duration::from_millis(2500);

/// The address that the origin saw, over TCP with an echo to follow.
pub fn tcp(to: &str) -> Result<String> {
    let to: SocketAddr = to.parse()?;
    let mut conn = TcpStream::connect_timeout(&to, PATIENCE)?;
    conn.set_read_timeout(Some(PATIENCE))?;
    let mut seen = String::new();
    while !seen.ends_with('\n') {
        let mut byte = [0];
        conn.read_exact(&mut byte)?;
        seen.push(byte[0].into());
    }
    let data = vec![7; 300_000];
    let mut writer = conn.try_clone()?;
    let copy = data.clone();
    let send = std::thread::spawn(move || {
        let result = writer.write_all(&copy);
        let _ = writer.shutdown(std::net::Shutdown::Write);
        result
    });
    let mut echo = Vec::new();
    conn.read_to_end(&mut echo)?;
    send.join().unwrap()?;
    ensure!(echo == data, "damaged echo of {} bytes", echo.len());
    Ok(seen.trim().into())
}

pub fn ask(socket: &UdpSocket, to: &str, data: &[u8]) -> Result<Vec<u8>> {
    socket.set_read_timeout(Some(PATIENCE))?;
    socket.send_to(data, to)?;
    let mut buf = [0; 2048];
    let (n, from) = socket.recv_from(&mut buf)?;
    ensure!(from.to_string() == to, "answer from {from}");
    Ok(buf[..n].to_vec())
}

pub fn udp(to: &str) -> Result<String> {
    let any = if to.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" };
    Ok(String::from_utf8(ask(&UdpSocket::bind(any)?, to, b"who am I")?)?)
}

pub fn query(id: u8, name: &str) -> Vec<u8> {
    let mut out = vec![id, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.extend([0, 0, 1, 0, 1]);
    out
}

/// A datagram can get lost, for example when many wait for a new exit.
fn some_udp(to: &str) -> Result<String> {
    udp(to).or_else(|_| udp(to)).or_else(|_| udp(to))
}

/// Run the checks side by side. Most of a blocked one is waiting.
pub fn all(checks: &[&(dyn Fn() -> Result<()> + Sync)]) -> Result<()> {
    std::thread::scope(|scope| {
        let running: Vec<_> = checks.iter().map(|check| scope.spawn(check)).collect();
        running.into_iter().try_for_each(|check| check.join().unwrap())
    })
}

pub fn foreign(seen: String) -> Result<()> {
    ensure!(seen != HOME && !seen.starts_with("2a01"), "leaked: {seen}");
    Ok(())
}

pub fn through() -> Result<()> {
    let origin = format!("[{ORIGIN_V6}]");
    all(&[
        &|| foreign(tcp(&format!("{ORIGIN}:80")).context("TCP")?),
        &|| foreign(some_udp(&format!("{ORIGIN}:7")).context("UDP")?),
        &|| foreign(tcp(&format!("{origin}:80")).context("TCP over IPv6")?),
        &|| foreign(some_udp(&format!("{origin}:7")).context("UDP over IPv6")?),
    ])
}
