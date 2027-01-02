#![cfg(target_os = "linux")]
//! The internet exit and its kill switch. The end-to-end test needs root
//! and builds its own network of two namespaces:
//!   sudo unshare -n -m target/debug/deps/exit-<hash> --ignored
//! A router with a leak counter stands between this computer and an
//! "internet" with two real Exit nodes, resolvers and an origin.
#[path = "exit/common.rs"]
mod common;

use abyss_proxy::{Access, Accounts, Carrier, Egress, Listener, Reality, User, new_key, public_key};
use abyssd::{computer::MeshTun, exit::links};
use anyhow::{Context, Result, ensure};
use common::*;
use serde_json::json;
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    path::Path,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

const AGENT: &str = "990";
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

const WEBSOCKET: &str = "vless://a3482e88-686a-4a58-8126-99c9df64b7bf@203.0.113.5?type=ws&security=tls\
     &path=%2Ffeed%2Fa&host=vpn.example.com&sni=vpn.example.com&fp=chrome&encryption=none#Web";

fn link(name: &str, tail: &str) -> String {
    format!(
        "vless://a3482e88-686a-4a58-8126-99c9df64b7bf@[2001:db8::1]:8443?type=tcp&security=reality\
         &flow=xtls-rprx-vision&sni=example.com&pbk={KEY}&sid=ab12{tail}#{name}"
    )
}

#[test]
fn reads_share_links_and_subscriptions() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let text = format!(
        "# comment\n\n{}\n{}\nhysteria2://secret@host:443#Other\n{WEBSOCKET}\n",
        link("%F0%9F%87%A9%F0%9F%87%AA%20Berlin+1", ""),
        link("%F0%9F%87%A9%F0%9F%87%AA%20Berlin+1", "&fp=chrome&encryption=none")
    );
    for text in [text.clone(), STANDARD.encode(&text)] {
        let (links, skipped) = links::read(&text).unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(links[0].name, "🇩🇪 Berlin+1");
        assert_eq!(links[1].name, "🇩🇪 Berlin+1 2");
        let client = &links[0].client;
        assert_eq!((&*client.server, client.port), ("2001:db8::1", 8443));
        assert_eq!(client.name, "example.com");
        assert!(matches!(&client.carrier, Carrier::Reality { short_id, .. } if short_id == "ab12"));
        let client = &links[2].client;
        assert_eq!((&*client.server, client.port), ("203.0.113.5", 443));
        assert_eq!(client.name, "vpn.example.com");
        assert!(matches!(&client.carrier, Carrier::WebSocket { path, .. } if path == "/feed/a"));
    }
}

#[test]
fn errors_do_not_quote_a_link() {
    for bad in [
        "vless://secret@host".to_owned(),
        link("a", "").replace("type=tcp", "type=xhttp"),
        link("a", "").replace("a3482e88", "secret"),
        link("a", "").replace("security=reality", "security=none"),
        link("a", "").replace(KEY, "secret"),
        link("a", "").replace("ab12", "secret"),
        WEBSOCKET.replace("security=tls", "security=none"),
        WEBSOCKET.replace("host=vpn", "host=secret"),
        WEBSOCKET.replace("path=%2Ffeed", "path=secret"),
        WEBSOCKET.replace("type=ws", "type=ws&flow=xtls-rprx-vision"),
        "secret".into(),
    ] {
        let error = links::read(&bad).map(|_| ()).unwrap_err();
        assert!(!format!("{error:#}{error:?}").contains("secret"), "{error:#}");
    }
    assert!(links::read("\n").is_err());
}

/// The kill switch lets the agent itself out, so it must not use that for
/// strangers such as a CA.
#[tokio::test]
async fn strangers_are_reached_through_the_exit_alone() -> Result<()> {
    use abyssd::exit::{Action, Exit};
    use tokio::{net::TcpListener, sync::mpsc, time::timeout};
    let dir = tempfile::tempdir()?;
    let state = abyss_core::StateDir::open(dir.path().join("state"))?;
    let (stranger, server) = (
        TcpListener::bind("127.0.0.1:0").await?,
        TcpListener::bind("127.0.0.1:0").await?,
    );
    let (to, through) = (stranger.local_addr()?, server.local_addr()?);
    let (replies, _packets) = mpsc::channel(16);
    let (port, _route) = abyssd::packets::Port::new(replies);
    let exit = Exit::embedded(&state, port).await;
    let dial = exit.handle.dialer();

    let (own, seen) = tokio::join!(dial("localhost".into(), to.port()), stranger.accept());
    own.and(seen)?;

    // Chosen, and not connected yet.
    let link = link("Only", "").replace("[2001:db8::1]:8443", &through.to_string());
    exit.handle.act(Action::Import(link)).await?;
    exit.handle.act(Action::Use("Only".into())).await?;
    assert!(dial("localhost".into(), to.port()).await.is_err());

    // The server hangs up, so nothing arrives. What counts is who was asked.
    exit.handle.network_changed(true).await?;
    let asked = tokio::spawn(async move {
        let mut asked = 0;
        while let Ok(Ok(_)) = timeout(Duration::from_millis(500), server.accept()).await {
            asked += 1;
        }
        asked
    });
    assert!(dial("localhost".into(), to.port()).await.is_err());
    assert!(asked.await? > 0);
    let none = timeout(Duration::from_millis(100), stranger.accept()).await;
    assert!(none.is_err(), "went past the exit");

    exit.handle.act(Action::Off).await?;
    let (own, seen) = tokio::join!(dial("localhost".into(), to.port()), stranger.accept());
    own.and(seen)?;
    exit.stop().await;
    Ok(())
}

/// The part of the test that runs in the other network namespace.
#[tokio::test]
#[ignore = "started by the end-to-end test"]
async fn role_internet() -> Result<()> {
    match std::env::var("ABYSS_EXIT_INTERNET") {
        Ok(dir) => internet(Path::new(&dir)).await,
        Err(_) => Ok(()),
    }
}

/// The same internet for a virtual machine with Windows, in the network
/// namespace of its router. The machine cannot ask anybody else, so the
/// origin also counts the leaks and switches the first exit off and on.
#[tokio::test]
#[ignore = "serves the end-to-end test on Windows, see docs/exit.md"]
async fn role_router() -> Result<()> {
    let Ok(card) = std::env::var("ABYSS_EXIT_CARD") else {
        return Ok(());
    };
    let dir = tempfile::tempdir()?;
    sh(&wiring(&card, "|| true"))?;
    let control = tokio::net::TcpListener::bind((ORIGIN, 81)).await?;
    let path = dir.path().to_owned();
    let orders = async move {
        loop {
            let (conn, _) = control.accept().await?;
            let mut conn = BufReader::new(conn);
            let mut order = String::new();
            conn.read_line(&mut order).await?;
            let read = |name| std::fs::read(path.join(name)).unwrap_or_default();
            let reply = json!({"leaks": leaks(&sh("nft -j list counter inet leak home")?)?,
                "links": String::from_utf8(read("links"))?, "asked": read("lan-dns")});
            conn.write_all(reply.to_string().as_bytes()).await?;
            conn.shutdown().await?;
            drop(conn);
            tokio::time::sleep(Duration::from_millis(300)).await;
            match order.trim() {
                "down" => sh(&format!("ip addr del {}/32 dev lo", EXITS[0]))?,
                "up" => sh(&format!("ip addr add {}/32 dev lo", EXITS[0]))?,
                _ => continue,
            };
            eprintln!("the first exit is {}", order.trim());
        }
    };
    eprintln!("the internet is ready");
    let result = tokio::select! {
        result = internet(dir.path()) => result,
        result = orders => result,
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
    };
    let v4 = [EXITS[0], EXITS[1], ORIGIN, "1.1.1.1", "9.9.9.9"];
    sh(&format!(
        "for ip in {} {ORIGIN_V6} 2606:4700:4700::1111; do ip addr del $ip dev lo || true; done
         ip addr del 192.168.1.1/24 dev {card}; ip addr del 2a01:1::1/64 dev {card}; nft delete table inet leak",
        v4.join(" ")
    ))?;
    result
}

/// The addresses of everybody outside, and a counter for what comes from the
/// computer but belongs to no exit.
fn wiring(card: &str, present: &str) -> String {
    let v4 =
        [EXITS[0], EXITS[1], ORIGIN, "1.1.1.1", "9.9.9.9"].map(|ip| format!("ip addr add {ip}/32 dev lo {present}"));
    let v6 = [ORIGIN_V6, "2606:4700:4700::1111"].map(|ip| format!("ip addr add {ip}/128 dev lo nodad {present}"));
    format!(
        "ip link set lo up; ip addr add 192.168.1.1/24 dev {card} {present}
         ip addr add 2a01:1::1/64 dev {card} nodad {present}
         ip link set {card} up; {}; {}
         nft -f - <<'END'
         table inet leak {{
           counter home {{ }}
           chain in {{
             type filter hook prerouting priority -300
             iifname != {card} accept
             ip daddr {{ {}, {} }} tcp dport 443 accept
             ip daddr 192.168.1.1 udp dport 53 accept
             ip daddr {{ 192.168.1.1, 239.255.255.250 }} udp dport {{ 1900, 5351 }} accept
             ip protocol igmp accept
             udp dport {{ 67, 547 }} accept
             icmpv6 type {{ 133, 135, 136, 143 }} accept
             counter name home
           }}
         }}
END",
        v4.join("; "),
        v6.join("; "),
        EXITS[0],
        EXITS[1]
    )
}

fn leaks(counter: &str) -> Result<u64> {
    let doc: serde_json::Value = serde_json::from_str(counter)?;
    doc["nftables"][1]["counter"]["packets"].as_u64().context("no counter")
}

async fn internet(dir: &Path) -> Result<()> {
    // Every service tells the caller its address. Traffic that did not go
    // through an exit comes from the home network.
    for ip in [ORIGIN, ORIGIN_V6, "192.168.1.1"] {
        let ip: IpAddr = ip.parse()?;
        let tcp = tokio::net::TcpListener::bind((ip, 80)).await?;
        tokio::spawn(async move {
            while let Ok((mut conn, from)) = tcp.accept().await {
                tokio::spawn(async move {
                    // The server speaks first, as SSH and mail servers do.
                    let _ = conn.write_all(format!("{}\n", from.ip()).as_bytes()).await;
                    let (mut r, mut w) = conn.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let udp = tokio::net::UdpSocket::bind((ip, 7)).await?;
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            while let Ok((_, from)) = udp.recv_from(&mut buf).await {
                let _ = udp.send_to(from.ip().to_string().as_bytes(), from).await;
            }
        });
    }
    for ip in ["1.1.1.1", "2606:4700:4700::1111", "192.168.1.1"] {
        let ip: IpAddr = ip.parse()?;
        let udp = tokio::net::UdpSocket::bind((ip, 53)).await?;
        let log = dir.join("lan-dns");
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                if ip == IpAddr::from([192, 168, 1, 1]) {
                    let mut log = std::fs::File::options().append(true).create(true).open(&log).unwrap();
                    log.write_all(&buf[..n]).unwrap();
                }
                let _ = udp.send_to(&resolve(&buf[..n]), from).await;
            }
        });
        let tcp = tokio::net::TcpListener::bind((ip, 53)).await?;
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = tcp.accept().await {
                let Ok(n) = conn.read_u16().await else { continue };
                let mut query = vec![0; n.into()];
                let _ = conn.read_exact(&mut query).await;
                let answer = resolve(&query);
                let _ = conn.write_u16(answer.len() as u16).await;
                let _ = conn.write_all(&answer).await;
            }
        });
    }
    let mut links = String::new();
    let mut servers = Vec::new();
    for (ip, host, name) in [(EXITS[0], "one.exit.test", "First"), (EXITS[1], EXITS[1], "Second")] {
        let (private, uuid) = (new_key(), Uuid::new_v4());
        let accounts = Accounts::new(Access {
            users: vec![User {
                id: "a".into(),
                uuid,
                password: None,
                expires_at: None,
            }],
            // Not the resolver of the home network, which counts as a leak.
            egress: Egress {
                dns: vec!["1.1.1.1".into()],
                // Without a default route it cannot tell what it has.
                ip_version: "ipv4".into(),
                ..Default::default()
            },
            ..Default::default()
        })?;
        let reality = Reality {
            names: vec!["test.example".into()],
            private,
            short_ids: vec!["aa01".into()],
            target: "127.0.0.1:1".into(),
            max_time_diff_sec: 120,
        };
        servers.push(
            Listener::new(reality, accounts)
                .bind(SocketAddr::new(ip.parse()?, 443))
                .await?,
        );
        links += &format!(
            "vless://{uuid}@{host}:443?type=tcp&security=reality&flow=xtls-rprx-vision\
             &sni=test.example&pbk={}&sid=aa01#{name}\n",
            public_key(private)
        );
    }
    std::fs::write(dir.join("links"), links)?;
    std::future::pending().await
}

/// Answers A and AAAA for the origin, and the address of the first exit.
fn resolve(query: &[u8]) -> Vec<u8> {
    let mut end = 12;
    while query.get(end).is_some_and(|len| *len > 0) {
        end += usize::from(query[end]) + 1;
    }
    let name = &query[12..end];
    let kind = query[end + 2];
    let mut out = query[..end + 5].to_vec();
    out[2] |= 0x80;
    out[6..12].fill(0);
    let host = if name.windows(4).any(|w| w == b"exit") {
        EXITS[0]
    } else {
        ORIGIN
    };
    let data = match (kind, host) {
        (1, host) => match host.parse().unwrap() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(_) => unreachable!(),
        },
        (28, ORIGIN) => match ORIGIN_V6.parse().unwrap() {
            IpAddr::V6(ip) => ip.octets().to_vec(),
            IpAddr::V4(_) => unreachable!(),
        },
        _ => return out,
    };
    out[7] = 1;
    out.extend([0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
    out.extend(data);
    out
}

fn sh(script: &str) -> Result<String> {
    let out = Command::new("sh")
        .args(["-ec", script])
        .stderr(Stdio::inherit())
        .output()?;
    ensure!(out.status.success(), "failed: {script}");
    Ok(String::from_utf8(out.stdout)?)
}

/// The user and the only capability that the installed service has.
fn unprivileged() -> Command {
    let mut command = Command::new("setpriv");
    command
        .args(["--reuid", AGENT, "--regid", AGENT, "--clear-groups"])
        .args(["--inh-caps", "-all,+net_admin", "--ambient-caps", "+net_admin"])
        .args(["--bounding-set", "-all,+net_admin"]);
    command
}

struct Agent(Child);

impl Agent {
    fn start(dir: &Path) -> Result<Self> {
        let _ = std::fs::remove_file(dir.join("status.sock"));
        let child = unprivileged()
            .arg(dir.with_file_name("agent"))
            .arg("--state-dir")
            .arg(dir)
            .arg("device")
            .stdout(Stdio::null())
            .spawn()?;
        let agent = Self(child);
        until("the agent starts", 5, || dir.join("status.sock").exists())?;
        Ok(agent)
    }

    fn signal(mut self, name: &str) -> Result<()> {
        sh(&format!("kill -{name} {}", self.0.id()))?;
        self.0.wait()?;
        Ok(())
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A process of this computer that insists on its network card.
fn bound(target: &str) -> bool {
    let script = "import socket,sys\ns=socket.socket()\ns.settimeout(1.5)\n\
                  s.setsockopt(1,25,b'eth0')\ns.connect((sys.argv[1],80))\ns.recv(9)";
    Command::new("python3")
        .args(["-I", "-c", script, target])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// What systemd-resolved does: bind to a card only for connect().
fn bound_dns(server: &str) -> Result<()> {
    let script = "import socket,sys\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.settimeout(3)\n\
                  s.setsockopt(1,25,b'eth0')\ns.connect((sys.argv[1],53))\ns.setsockopt(1,25,b'')\n\
                  s.send(bytes.fromhex('0909010000010000000000000562656c6c61047465737400000100 01'.replace(' ','')))\n\
                  d=s.recv(500)\nassert d[:2]==b'\\x09\\x09' and d[-4:]==bytes([93,184,216,34]),d";
    let done = Command::new("python3").args(["-I", "-c", script, server]).status()?;
    ensure!(done.success(), "no answer");
    Ok(())
}

/// A query inside of the TUN, where macOS sends all of them. Here only the
/// agent's own user can keep one away from the redirect.
fn tunnel_dns() -> Result<()> {
    let script = "import socket\nq=bytes.fromhex('0909010000010000000000000562656c6c6104746573740000010001')\n\
                  for kind in (socket.SOCK_DGRAM,socket.SOCK_STREAM):\n \
                  s=socket.socket(socket.AF_INET,kind)\n s.settimeout(3)\n s.setsockopt(1,25,b'abyss-exit')\n \
                  s.connect(('192.168.1.1',53))\n tcp=kind==socket.SOCK_STREAM\n \
                  s.sendall((len(q).to_bytes(2,'big') if tcp else b'')+q)\n d=s.recv(500)\n \
                  while tcp and len(d)<2+len(q)+16: d+=s.recv(500)\n \
                  assert d[-4:]==bytes([93,184,216,34]),d";
    let done = Command::new("setpriv")
        .args(["--reuid", AGENT, "--regid", AGENT, "--clear-groups"])
        .args(["python3", "-I", "-c", script])
        .status()?;
    ensure!(done.success(), "no answer in the tunnel");
    Ok(())
}

/// Mesh keeps its own interface next to the exit.
fn mesh() -> Result<()> {
    let sent = || sh("cat /sys/class/net/abyss0/statistics/tx_packets");
    let before = sent()?;
    UdpSocket::bind("0.0.0.0:0")?.send_to(b"hello", "100.83.4.17:53")?;
    ensure!(sent()? != before, "nothing got into Mesh");
    Ok(())
}

struct Net {
    internet: Child,
    dir: tempfile::TempDir,
}

impl Drop for Net {
    fn drop(&mut self) {
        let _ = self.internet.kill();
        let _ = self.internet.wait();
    }
}

impl Net {
    fn new() -> Result<Self> {
        ensure!(
            std::fs::read_link("/proc/self/ns/net")? != std::fs::read_link("/proc/1/ns/net")?
                && std::fs::read_link("/proc/self/ns/mnt")? != std::fs::read_link("/proc/1/ns/mnt")?,
            "run in new network and mount namespaces: unshare -n -m"
        );
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .tempdir()?;
        let path = dir.path().display();
        // The agent checks both resolver managers before /etc/resolv.conf.
        // Keep the host's DNS out of the isolated network even with both installed.
        sh(&format!(
            "mount -t sysfs sysfs /sys
             printf 'nameserver 192.168.1.1\\n' >{path}/resolv.conf
             file=$(readlink -f /etc/resolv.conf)
             [ ! -d /run/systemd/resolve ] || mount -t tmpfs tmpfs /run/systemd/resolve
             upstream=/run/NetworkManager/no-stub-resolv.conf
             [ ! -f $upstream ] || mount --bind {path}/resolv.conf $upstream
             case $file in
             /run/systemd/resolve/*) cp {path}/resolv.conf $file ;;
             *) mount --bind {path}/resolv.conf $file ;;
             esac
             printf 'hosts: files dns\\n' >{path}/nsswitch.conf
             mount --bind {path}/nsswitch.conf /etc/nsswitch.conf
             mkdir -m 700 {path}/state; chown {AGENT}:{AGENT} {path}/state
             ip link set lo up"
        ))?;
        let internet = Command::new("unshare")
            .args([
                "-n",
                "sh",
                "-ec",
                "read go; exec \"$0\" --ignored --exact role_internet --nocapture",
            ])
            .arg(std::env::current_exe()?)
            .env("ABYSS_EXIT_INTERNET", dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let mut net = Self { internet, dir };
        // The user of the agent may have no access to the build directory.
        std::fs::copy(env!("CARGO_BIN_EXE_abyssd"), net.dir.path().join("agent"))?;
        enroll(&net.state())?;
        sh(&format!(
            "cd {}; chmod 600 *.json; chown {AGENT}:{AGENT} *.json",
            net.state().display()
        ))?;
        let pid = net.internet.id();
        until("the second namespace", 5, || {
            std::fs::read_link(format!("/proc/{pid}/ns/net")).ok() != std::fs::read_link("/proc/self/ns/net").ok()
        })?;
        sh(&format!(
            "ip link add eth0 type veth peer name wan netns {pid}
             ip addr add {HOME}/24 dev eth0; ip addr add 2a01:1::5/64 dev eth0 nodad; ip link set eth0 up
             sysctl -qw net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.eth0.rp_filter=2"
        ))?;
        net.inside(&wiring("wan", ""))?;
        sh("ip route add default via 192.168.1.1; ip -6 route add default via 2a01:1::1")?;
        net.internet.stdin.take().context("stdin")?.write_all(b"go\n")?;
        let links = net.dir.path().join("links");
        until("the internet", 5, || links.exists())?;
        Ok(net)
    }

    fn inside(&self, script: &str) -> Result<String> {
        let out = Command::new("nsenter")
            .args(["-t", &self.internet.id().to_string(), "-n", "sh", "-ec", script])
            .stderr(Stdio::inherit())
            .output()?;
        ensure!(out.status.success(), "failed in the internet: {script}");
        Ok(String::from_utf8(out.stdout)?)
    }

    /// Packets of this computer that reached the router outside of an exit.
    fn leaks(&self) -> Result<u64> {
        leaks(&self.inside("nft -j list counter inet leak home")?)
    }

    /// The DNS queries that the resolver of the local network has seen.
    fn asked(&self) -> Result<Vec<u8>> {
        Ok(std::fs::read(self.dir.path().join("lan-dns"))?)
    }

    fn state(&self) -> std::path::PathBuf {
        self.dir.path().join("state")
    }

    fn exit(&self, args: &[&str]) -> Result<String> {
        let socket = self.state().join("status.sock");
        cli(&[&["exit", "-s", socket.to_str().unwrap()], args].concat())
    }

    fn import(&self) -> Result<()> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_abyssd"))
            .args(["exit", "import", "-s"])
            .arg(self.state().join("status.sock"))
            .stdin(std::fs::File::open(self.dir.path().join("links"))?)
            .spawn()?;
        ensure!(child.wait()?.success(), "import failed");
        Ok(())
    }

    fn running(&self) -> bool {
        self.exit(&["list", "--json"])
            .is_ok_and(|text| text.contains("\"running\": true"))
    }
}

fn direct() -> Result<()> {
    ensure!(tcp(&format!("{ORIGIN}:80"))? == HOME, "not a direct connection");
    ensure!(udp(&format!("{ORIGIN}:7"))? == HOME, "not a direct datagram");
    let rules = sh("ip rule; ip -6 rule; nft list tables")?;
    ensure!(
        !rules.contains("51788") && !rules.contains("abyss"),
        "left behind: {rules}"
    );
    Ok(())
}

fn blocked() -> Result<()> {
    let origin = format!("[{ORIGIN_V6}]");
    let no_tcp = |to: &str| {
        ensure!(tcp(&format!("{to}:80")).is_err(), "connected to {to}");
        Ok(())
    };
    let no_udp = |to: &str| {
        ensure!(udp(&format!("{to}:7")).is_err(), "a datagram reached {to}");
        Ok(())
    };
    let no_bound = |to: &str| {
        ensure!(!bound(to), "a bound socket reached {to}");
        Ok(())
    };
    all(&[
        &|| no_tcp(ORIGIN),
        &|| no_tcp(&origin),
        &|| no_tcp("192.168.1.1"),
        &|| no_udp(ORIGIN),
        &|| no_udp(&origin),
        &|| no_udp("192.168.1.1"),
        &|| no_bound(ORIGIN),
        &|| no_bound("192.168.1.1"),
    ])
}

/// A signed map can change the Mesh address of a running agent.
#[tokio::test]
#[ignore = "started by the end-to-end test"]
async fn role_new_address() -> Result<()> {
    let Ok(dir) = std::env::var("ABYSS_EXIT_ADDRESS") else {
        return Ok(());
    };
    let exit = abyssd::exit::Exit::start(&abyss_core::StateDir::open(Path::new(&dir))?).await;
    let mesh = MeshTun::open("100.70.0.1".parse()?, 1280)?;
    let interface = Some((mesh.name()?, mesh.index()?));
    let routed = || sh("ip route show table 51788").is_ok_and(|routes| routes.contains("100.64.0.0/10"));
    exit.handle.set_mesh(interface.clone());
    while !routed() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    mesh.set_address("100.70.0.2".parse()?)?;
    ensure!(!routed(), "the kernel keeps the route, so nobody has to restore it");
    exit.handle.set_mesh(interface);
    let restored = async {
        while !routed() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    // Well before the regular check.
    tokio::time::timeout(Duration::from_secs(2), restored).await?;
    exit.stop().await;
    Ok(())
}

/// Another process of the agent, for its connections to strangers.
#[tokio::test]
#[ignore = "started by the end-to-end test"]
async fn role_stranger() -> Result<()> {
    let Ok(dir) = std::env::var("ABYSS_EXIT_STRANGER") else {
        return Ok(());
    };
    let exit = abyssd::exit::Exit::start(&abyss_core::StateDir::open(Path::new(&dir))?).await;
    let dial = exit.handle.dialer();
    let ask = || async {
        let mut seen = String::new();
        let stream = dial("origin.test".into(), 80).await?;
        BufReader::new(stream).read_line(&mut seen).await?;
        anyhow::Ok(seen.trim_end().to_owned())
    };
    let end = tokio::time::Instant::now() + PATIENCE;
    let seen = loop {
        match ask().await {
            Ok(seen) => break seen,
            Err(_) if tokio::time::Instant::now() < end => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(err) => return Err(err),
        }
    };
    exit.stop().await;
    foreign(seen)
}

#[test]
#[ignore = "needs root in new network and mount namespaces, see the top of this file"]
fn end_to_end() -> Result<()> {
    let net = Net::new()?;
    let state = net.state();
    let dir = state.to_str().unwrap();
    direct()?;
    let agent = Agent::start(&state)?;
    ensure!(net.exit(&["use", "First"]).is_err(), "no exits yet");
    net.import()?;
    direct()?;

    // Strict reverse path filtering would cut the agent off. Say so.
    sh("sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.eth0.rp_filter=1")?;
    let error = net.exit(&["use", "First"]).unwrap_err().to_string();
    ensure!(error.contains("rp_filter"), "{error}");
    sh("sysctl -qw net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.eth0.rp_filter=2")?;
    direct()?;

    let mut old = TcpStream::connect((ORIGIN, 80))?;
    sleep(Duration::from_millis(200));
    let before = net.leaks()?;
    // The command returns once the exit answers.
    let shown = net.exit(&["use", "First"])?;
    ensure!(
        shown.contains("via First") && shown.contains("Kill switch  on"),
        "{shown}"
    );
    through()?;
    mesh()?;
    let status = cli(&["status", "-s", state.join("status.sock").to_str().unwrap()])?;
    ensure!(status.contains("\n  Internet     via First\n"), "{status}");
    ensure!(status.contains("  *.abyss.internal\n"), "{status}");
    // Names, also through a socket bound like that of systemd-resolved.
    let host = ("origin.test", 80)
        .to_socket_addrs()?
        .map(|a| a.ip().to_string())
        .collect::<Vec<_>>();
    ensure!(
        host.contains(&ORIGIN.to_owned()) && host.contains(&ORIGIN_V6.to_owned()),
        "{host:?}"
    );
    bound_dns("192.168.1.1")?;
    tunnel_dns()?;
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    ensure!(
        ask(&socket, "192.168.1.1:53", &query(5, "a.test"))?.ends_with(&[93, 184, 216, 34]),
        "wrong answer"
    );
    // Names of the Mesh are answered here. Both networks would know another
    // address for them.
    let known = query(8, "desktop.abyss.internal");
    let unknown = query(9, "printer.abyss.internal");
    ensure!(
        ask(&socket, "192.168.1.1:53", &known)?.ends_with(&[100, 83, 4, 17]),
        "a name of the Mesh went elsewhere"
    );
    ensure!(
        ask(&socket, "192.168.1.1:53", &unknown)?[3] & 15 == 3,
        "a name that the Mesh does not have went elsewhere"
    );
    // The agent asks the system for its own servers. Only the local network
    // may answer that, or a failed exit would take the relays with it.
    for name in ["panel.exit.test", "relay.exit.test", "web.exit.test"] {
        let packet = query(7, name);
        ask(&socket, "192.168.1.1:53", &packet)?;
        ensure!(contains(&net.asked()?, &packet), "{name} went through the exit");
    }
    let mut conn = TcpStream::connect("8.8.8.8:53")?;
    conn.set_read_timeout(Some(PATIENCE))?;
    let packet = query(6, "tcp.test");
    conn.write_all(&[&(packet.len() as u16).to_be_bytes()[..], &packet].concat())?;
    let mut answer = vec![0; 2 + packet.len() + 16];
    conn.read_exact(&mut answer)?;
    ensure!(answer.ends_with(&[93, 184, 216, 34]), "wrong answer over TCP");
    // The local network, bound sockets and older connections are cut off.
    all(&[
        &|| {
            ensure!(tcp("192.168.1.1:80").is_err(), "reached the local network");
            Ok(())
        },
        &|| {
            ensure!(!bound(ORIGIN) && !bound("192.168.1.1"), "a bound socket got through");
            Ok(())
        },
    ])?;
    let _ = old.write_all(b"old connection");
    sleep(Duration::from_millis(500));
    ensure!(net.leaks()? == before, "leaked with a working exit");

    // Somebody else resets the firewall or the routing rules.
    sh("nft flush ruleset")?;
    until("the firewall is back", 3, || {
        sh("nft list tables").is_ok_and(|t| t.contains("abyss_exit"))
    })?;
    sh("for f in -4 -6; do while ip $f rule del protocol 171 2>/dev/null; do :; done; done")?;
    // The agent may restore them at any moment.
    if let Ok(seen) = tcp(&format!("{ORIGIN}:80")) {
        foreign(seen)?;
    }
    ensure!(!bound(ORIGIN), "a bound socket got through");
    until("the policy routes are back", 15, || {
        // IPv6 comes last.
        sh("ip -6 rule").is_ok_and(|t| t.contains("51788"))
    })?;
    through()?;
    ensure!(net.leaks()? == before, "leaked after a reset");

    // The exit goes away. A fixed choice waits, automatic mode moves on.
    net.inside(&format!("ip addr del {}/32 dev lo", EXITS[0]))?;
    let rules = "nft -a list table inet abyss_exit; ip rule; ip -6 rule; ip route show table 51788";
    let installed = sh(rules)?;
    until("the failure is noticed", 40, || !net.running())?;
    // Regular checks leave intact rules alone.
    ensure!(sh(rules)? == installed, "installed again without a reason");
    blocked()?;
    eprintln!("{}", net.exit(&["auto"])?);
    until("the second exit works", 40, || net.running())?;
    through()?;
    ensure!(net.exit(&["list"])?.contains("●  2  Second"), "wrong exit");
    ensure!(net.leaks()? == before, "leaked with a failed exit");

    // A crash and a restart, with the first exit still down.
    agent.signal("KILL")?;
    blocked()?;
    let agent = Agent::start(&state)?;
    until("the exit works after a crash", 10, || net.running())?;
    through()?;
    ensure!(
        cli(&["--state-dir", dir, "exit", "recover"]).is_err(),
        "released a running agent"
    );
    agent.signal("TERM")?;
    blocked()?;
    ensure!(net.leaks()? == before, "leaked without the agent");
    cli(&["--state-dir", dir, "exit", "recover"])?;
    direct()?;

    // A damaged choice still means protection, also early in the boot.
    std::fs::write(state.join("exit.json"), "{")?;
    sh(&format!(
        "chmod 600 {dir}/exit.json; chown {AGENT}:{AGENT} {dir}/exit.json"
    ))?;
    let before = net.leaks()?;
    cli(&["--state-dir", dir, "exit", "protect"])?;
    blocked()?;
    let agent = Agent::start(&state)?;
    blocked()?;
    ensure!(net.leaks()? == before, "leaked with a damaged choice");
    eprintln!("{}", net.exit(&["use", "2"])?);
    until("a new choice works", 10, || net.running())?;
    through()?;
    ensure!(net.leaks()? == before, "leaked after a repair");
    agent.signal("TERM")?;
    let test = net.dir.path().join("test");
    std::fs::copy(std::env::current_exe()?, &test)?;
    let moved = unprivileged()
        .arg(test)
        .args(["--ignored", "--exact", "role_new_address"])
        .env("ABYSS_EXIT_ADDRESS", &state)
        .status()?;
    ensure!(moved.success(), "Mesh lost its route after a new address");
    let stranger = unprivileged()
        .arg(net.dir.path().join("test"))
        .args(["--ignored", "--exact", "role_stranger"])
        .env("ABYSS_EXIT_STRANGER", &state)
        .status()?;
    ensure!(stranger.success(), "the agent went past the exit by itself");
    ensure!(net.leaks()? == before, "leaked with a connection of the agent");
    let agent = Agent::start(&state)?;
    until("the exit works again", 10, || net.running())?;
    // Without a network a connection ends at once. It must not wait for nothing.
    sh("ip link set eth0 down")?;
    let mut conn = TcpStream::connect((ORIGIN, 80))?;
    conn.set_read_timeout(Some(PATIENCE))?;
    let ended = match conn.read(&mut [0]) {
        Ok(0) => true,
        Err(err) => err.kind() == std::io::ErrorKind::ConnectionReset,
        Ok(_) => false,
    };
    ensure!(ended, "a connection waits without a network");
    sh("ip link set eth0 up; ip route add default via 192.168.1.1 dev eth0")?;
    net.exit(&["off"])?;
    direct()?;
    agent.signal("TERM")?;
    direct()?;
    // The agent asked the local network only for its own servers.
    let asked = net.asked()?;
    let has = |name: &[u8]| contains(&asked, name);
    ensure!(has(b"\x03one\x04exit"), "the exit was not looked up");
    ensure!(
        !has(b"origin") && !has(b"bella") && !has(b"\x01a\x04test"),
        "a name leaked to the local network"
    );
    Ok(())
}
