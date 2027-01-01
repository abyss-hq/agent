use abyssd::computer::MeshTun;
use std::net::Ipv4Addr;

#[test]
fn rejects_non_mesh_before_open() {
    assert!(MeshTun::open(Ipv4Addr::LOCALHOST, 1280).is_err());
    assert!(MeshTun::open(Ipv4Addr::new(100, 64, 0, 1), 1500).is_err());
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
#[ignore = "requires a disposable Linux netns or a dedicated macOS test host"]
async fn kernel_udp_roundtrip() {
    use std::time::Duration;
    use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
    #[cfg(target_os = "linux")]
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap(),
        "use an isolated network namespace"
    );
    let a = Ipv4Addr::new(100, 70, 0, 1);
    let b = Ipv4Addr::new(100, 70, 0, 2);
    let defaults = default_routes();
    let dns = std::fs::read("/etc/resolv.conf").unwrap();
    #[cfg(target_os = "macos")]
    let before = {
        assert_eq!(std::env::var("ABYSS_TEST_UTUN").as_deref(), Ok("1"));
        let routes = mesh_routes();
        assert!(routes.is_empty(), "existing route in 100.0.0.0/8");
        routes
    };
    let previous = Ipv4Addr::new(100, 70, 0, 4);
    let tun = MeshTun::open(previous, 1280).unwrap();
    let name = tun.name().unwrap();
    assert!(tun.set_address(Ipv4Addr::LOCALHOST).is_err());
    drop(UdpSocket::bind((previous, 0)).await.unwrap());
    let (tx, mut read) = mpsc::channel(1);
    let (write, rx) = mpsc::channel(1);
    let loopback = tokio::spawn(tun.clone().run(tx, rx));
    tun.set_address(a).unwrap();
    assert_eq!(tun.name().unwrap(), name);
    assert!(UdpSocket::bind((previous, 0)).await.is_err());
    drop(tun);
    assert_eq!(default_routes(), defaults);
    assert_eq!(std::fs::read("/etc/resolv.conf").unwrap(), dns);
    #[cfg(target_os = "linux")]
    {
        let routes = std::fs::read_to_string("/proc/net/route").unwrap();
        let own: Vec<_> = routes
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields[0] == name).then(|| (fields[1], fields[7]))
            })
            .collect();
        let address = u32::from_ne_bytes([100, 64, 0, 0]);
        let mask = u32::from_ne_bytes([255, 192, 0, 0]);
        assert_eq!(
            own,
            [(format!("{address:08X}").as_str(), format!("{mask:08X}").as_str())]
        );
    }
    #[cfg(target_os = "macos")]
    {
        assert!(name.starts_with("utun"));
        // A second device cannot claim the same network. The first must
        // still own the route and carry traffic after the failed attempt.
        let conflict = MeshTun::open(Ipv4Addr::new(100, 70, 0, 3), 1280);
        let error = conflict.err().expect("second utun accepted a conflicting route");
        assert_eq!(error.to_string(), "cannot install Mesh route");
        assert!(
            mesh_routes()
                .iter()
                .any(|r| r.split_whitespace().any(|word| word == name))
        );
    }
    let socket = UdpSocket::bind((a, 0)).await.unwrap();
    socket.send_to(b"test", (b, 6000)).await.unwrap();
    let mut packet = timeout(Duration::from_secs(1), read.recv()).await.unwrap().unwrap();
    assert_eq!(&packet[28..], b"test");
    packet[12..16].copy_from_slice(&b.octets());
    packet[16..20].copy_from_slice(&a.octets());
    packet[20..24].rotate_left(2);
    // IPv4 checksum is unchanged when just swapping the addresses.
    packet[26..28].fill(0);
    write.send(packet).await.unwrap();
    let mut answer = [0; 16];
    let (n, from) = timeout(Duration::from_secs(1), socket.recv_from(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from.ip(), b);
    assert_eq!(&answer[..n], b"test");
    drop(socket);
    drop(write);
    loopback.await.unwrap().unwrap();
    assert_eq!(default_routes(), defaults);
    assert_eq!(std::fs::read("/etc/resolv.conf").unwrap(), dns);
    #[cfg(target_os = "linux")]
    assert!(
        !std::fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .any(|s| s.trim_start().starts_with(&format!("{name}:")))
    );
    #[cfg(target_os = "macos")]
    timeout(Duration::from_secs(3), async {
        while mesh_routes() != before {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("utun routes remained after shutdown");
}

/// The same on Windows, where the driver has to lie next to the program.
#[cfg(windows)]
#[tokio::test]
#[ignore = "creates a network interface: needs an administrator, and wintun.dll at ABYSS_WINTUN"]
async fn windows_udp_roundtrip() {
    use std::time::Duration;
    use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
    let wait = Duration::from_secs(20);
    let driver = std::env::current_exe().unwrap().with_file_name("wintun.dll");
    std::fs::copy(std::env::var_os("ABYSS_WINTUN").unwrap(), driver).unwrap();
    let routes = || {
        let mut all = route_manager::RouteManager::new().unwrap().list().unwrap();
        all.retain(|route| route.prefix() == 0);
        all.len()
    };
    let present = || {
        netdev::get_interfaces()
            .iter()
            .any(|card| card.name == "Abyss Mesh" || card.friendly_name.as_deref() == Some("Abyss Mesh"))
    };
    let defaults = routes();
    let (a, b) = (Ipv4Addr::new(100, 70, 0, 1), Ipv4Addr::new(100, 70, 0, 2));
    let previous = Ipv4Addr::new(100, 70, 0, 4);
    let tun = MeshTun::open(previous, 1280).unwrap();
    assert!(present());
    let (tx, mut read) = mpsc::channel(64);
    let (write, rx) = mpsc::channel(1);
    let loopback = tokio::spawn(tun.clone().run(tx, rx));
    tun.set_address(a).unwrap();
    drop(tun);
    // Windows first asks whether anybody else has the address.
    let socket = timeout(wait, async {
        loop {
            match UdpSocket::bind((a, 0)).await {
                Ok(socket) => return socket,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .unwrap();
    assert!(UdpSocket::bind((previous, 0)).await.is_err());
    assert_eq!(routes(), defaults);
    socket.send_to(b"test", (b, 6000)).await.unwrap();
    // The system also looks for its own neighbors there.
    let mut packet = timeout(wait, async {
        loop {
            let packet = read.recv().await.unwrap();
            if packet[9] == 17 && packet[16..20] == b.octets() {
                return packet;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(&packet[28..], b"test");
    packet[12..16].copy_from_slice(&b.octets());
    packet[16..20].copy_from_slice(&a.octets());
    packet[20..24].rotate_left(2);
    packet[26..28].fill(0);
    write.send(packet).await.unwrap();
    let mut answer = [0; 16];
    let (n, from) = timeout(wait, socket.recv_from(&mut answer)).await.unwrap().unwrap();
    assert_eq!((from.ip(), &answer[..n]), (b.into(), &b"test"[..]));
    drop(write);
    loopback.await.unwrap().unwrap();
    timeout(wait, async {
        while present() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the interface remained after the end");
}

#[cfg(target_os = "linux")]
fn default_routes() -> Vec<String> {
    // /sys/class/net can show the parent namespace in an unshare -n test.
    // The procfs network views always follow the calling thread.
    let mut routes = Vec::new();
    for (file, default) in [
        ("route", "00000000"),
        ("ipv6_route", "00000000000000000000000000000000"),
    ] {
        let data = std::fs::read_to_string(format!("/proc/net/{file}")).unwrap();
        for line in data.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if file == "route" && fields[1] == default && fields[7] == default {
                routes.push(format!("{} {} {}", fields[0], fields[2], fields[6]));
            } else if file == "ipv6_route" && fields[0] == default && fields[1] == "00" {
                routes.push(format!("{} {} {}", fields[4], fields[5], fields[9]));
            }
        }
    }
    routes.sort();
    routes
}

#[cfg(target_os = "macos")]
fn default_routes() -> Vec<String> {
    let output = std::process::Command::new("/usr/sbin/netstat")
        .arg("-nr")
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("default "))
        .map(|line| line.split_whitespace().take(4).collect::<Vec<_>>().join(" "))
        .collect()
}

#[cfg(target_os = "macos")]
fn mesh_routes() -> Vec<String> {
    let output = std::process::Command::new("/usr/sbin/netstat")
        .args(["-nr", "-f", "inet"])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("100.") || line.starts_with("100/") || line.starts_with("100 "))
        .map(str::to_owned)
        .collect()
}
