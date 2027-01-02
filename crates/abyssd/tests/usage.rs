//! What a device tells the panel of itself.
use abyss_device::PeerInfo;
use abyss_panel::{Client, Error, HttpPolicy};
use abyss_protocol::{DeviceReport, DeviceReportHost};
use abyssd::computer::{
    hardware::{Machine, android_kind, android_model, mac},
    usage::Usage,
};
use anyhow::Result;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const LAPTOP: &str = "6c1c6f5e-2b55-4f0e-8a86-3d6d5a6f7c10";

fn peer(path: &'static str, sent: usize, received: usize) -> PeerInfo {
    PeerInfo {
        id: LAPTOP.into(),
        switches: 0,
        direct: Default::default(),
        name: "laptop".into(),
        address: Ipv4Addr::new(100, 64, 0, 2),
        path,
        relay: None,
        delay: Duration::ZERO,
        age: None,
        degraded: false,
        traffic: abyss_mesh::Traffic {
            last_handshake: None,
            last_rx: None,
            sent,
            received,
        },
        peer_rx: None,
        paths: Vec::new(),
    }
}

fn phone() -> DeviceReportHost {
    DeviceReportHost {
        kind: "phone".into(),
        os: "Android".into(),
        os_version: "16".into(),
        model: "Pixel 9".into(),
        arch: "arm64".into(),
    }
}

/// The only device in a report: its bytes there, back and over a Relay.
fn said(report: &DeviceReport) -> (u64, u64, u64) {
    assert_eq!(report.peers.len(), 1);
    assert_eq!(report.peers[0].id, LAPTOP);
    (report.peers[0].sent, report.peers[0].received, report.peers[0].relayed)
}

#[test]
fn a_report_has_what_passed_since_the_last_one() -> Result<()> {
    let mut usage = Usage::new(false);
    let first = usage.report(phone).expect("the device says what it is").clone();
    assert!(first.peers.is_empty());
    assert_eq!((first.seq, &*first.host.model), (1, "Pixel 9"));
    first.encode()?;
    usage.done();
    assert!(usage.report(phone).is_none(), "nothing has changed");

    usage.sample(&[peer("relay", 100, 50)]);
    usage.sample(&[peer("direct", 400, 250)]);
    usage.sample(&[peer("direct", 400, 250)]);
    let second = usage.report(phone).unwrap().clone();
    assert_eq!(said(&second), (400, 250, 150));
    assert_eq!((second.seq, &second.boot_id), (2, &first.boot_id));
    assert!(second.from >= first.to && second.to >= second.from);
    second.encode()?;

    // Its answer was lost: it goes again as it was, and the rest waits.
    usage.sample(&[peer("direct", 500, 250)]);
    assert!(usage.report(phone) == Some(&second));
    usage.done();
    assert_eq!(said(usage.report(phone).unwrap()), (100, 0, 0));
    Ok(())
}

#[test]
fn counters_that_start_over_lose_nothing_and_add_nothing() {
    let mut usage = Usage::new(false);
    usage.sample(&[peer("direct", 1000, 1000)]);
    // The peer was replaced within the same tunnel.
    usage.sample(&[peer("direct", 30, 10)]);
    // Another tunnel has passed the old numbers before the next look at it.
    usage.restart();
    usage.sample(&[peer("direct", 2000, 20)]);
    assert_eq!(said(usage.report(phone).unwrap()), (3030, 1030, 0));
}

#[test]
fn an_owner_who_says_nothing_still_says_what_the_device_is() {
    let mut usage = Usage::new(true);
    usage.sample(&[peer("direct", 1000, 1000)]);
    let report = usage.report(phone).unwrap();
    assert!(report.peers.is_empty());
    assert_eq!(report.host.kind, "phone");
    usage.done();
    usage.sample(&[peer("direct", 5000, 1000)]);
    assert!(usage.report(phone).is_none());
}

/// Answers one request after another and returns the bodies.
async fn panel(listener: TcpListener, answers: &[&str]) -> Result<Vec<(String, DeviceReport)>> {
    let mut seen = Vec::new();
    for answer in answers {
        let (mut conn, _) = listener.accept().await?;
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(conn.read_u8().await?);
        }
        let header = String::from_utf8(header)?.to_lowercase();
        let length = header
            .split("content-length: ")
            .nth(1)
            .and_then(|rest| rest.lines().next());
        let mut body = vec![0; length.unwrap().parse()?];
        conn.read_exact(&mut body).await?;
        seen.push((header, DeviceReport::decode(&body)?));
        let answer = format!("HTTP/1.1 {answer}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        conn.write_all(answer.as_bytes()).await?;
    }
    Ok(seen)
}

#[tokio::test]
async fn the_last_report_goes_out_when_there_is_something_to_say() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = Client::configured(
        &format!("http://{}", listener.local_addr()?),
        None,
        HttpPolicy::Loopback,
    )?;
    let mut usage = Usage::new(false);
    // Nobody listens yet, so a request would wait for its answer.
    tokio::time::timeout(Duration::from_millis(200), usage.last(&client, "bearer")).await?;
    usage.sample(&[peer("direct", 10, 20)]);
    let (seen, ()) = tokio::join!(panel(listener, &["204 No Content"]), usage.last(&client, "bearer"));
    let (header, report) = &seen?[0];
    assert!(header.starts_with("post /api/node/v1/devices/report http/1.1\r\n"));
    assert!(header.contains("authorization: bearer bearer\r\n"));
    assert_eq!(said(report), (10, 20, 0));
    // Read from this very machine.
    assert!(!report.host.os.is_empty() && !report.host.arch.is_empty());
    Ok(())
}

#[tokio::test]
async fn the_last_report_follows_one_without_an_answer() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let client = Client::configured(&url, None, HttpPolicy::Loopback)?;
    let mut usage = Usage::new(false);
    usage.sample(&[peer("direct", 10, 0)]);
    usage.report(phone);
    usage.sample(&[peer("direct", 30, 0)]);
    let (seen, ()) = tokio::join!(
        panel(listener, &["204 No Content", "204 No Content"]),
        usage.last(&client, "bearer")
    );
    let seen: Vec<_> = seen?.iter().map(|(_, report)| (report.seq, said(report).0)).collect();
    assert_eq!(seen, [(1, 10), (2, 20)]);
    Ok(())
}

#[tokio::test]
async fn an_older_panel_is_told_apart_from_a_lost_answer() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let client = Client::configured(&url, None, HttpPolicy::Loopback)?;
    let mut usage = Usage::new(false);
    let report = usage.report(phone).unwrap().clone();
    let (seen, result) = tokio::join!(
        panel(listener, &["404 Not Found"]),
        client.device_report("bearer", &report)
    );
    assert_eq!(seen?.len(), 1);
    assert!(matches!(result, Err(Error::Http { status: 404, .. })));
    Ok(())
}

fn machine(chassis: u8, vendor: &str, product: &str, version: &str) -> Machine {
    Machine {
        chassis,
        vendor: vendor.into(),
        product: product.into(),
        version: version.into(),
        hypervisor: false,
    }
}

#[test]
fn smbios_tells_kinds_of_computers_apart() {
    for (machine, kind, model) in [
        (
            machine(10, "LENOVO", "21CBCTO1WW", "ThinkPad X1 Carbon Gen 10"),
            "laptop",
            "ThinkPad X1 Carbon Gen 10",
        ),
        (
            machine(31, "Dell Inc.", "XPS 13 9310 2-in-1\n", ""),
            "laptop",
            "XPS 13 9310 2-in-1",
        ),
        (
            machine(3, "ASUS", "System Product Name", "System Version"),
            "desktop",
            "",
        ),
        (
            machine(23, "Supermicro", "SYS-5019C-MR", "0123456789"),
            "server",
            "SYS-5019C-MR",
        ),
        // Hyper-V says that it is a desktop.
        (
            machine(3, "Microsoft Corporation", "Virtual Machine", "7.0"),
            "virtual",
            "Microsoft Corporation",
        ),
        (
            machine(1, "QEMU", "QEMU Virtual Machine", "virt-8.2"),
            "virtual",
            "QEMU",
        ),
        // A board without SMBIOS.
        (
            machine(0, "", "Raspberry Pi 5 Model B Rev 1.0", ""),
            "",
            "Raspberry Pi 5 Model B Rev 1.0",
        ),
    ] {
        assert_eq!((machine.kind(), &*machine.model()), (kind, model));
    }
    let cloud = Machine {
        hypervisor: true,
        ..machine(1, "Example Cloud", "VM-4-24G", "pc-q35")
    };
    assert_eq!((cloud.kind(), &*cloud.model()), ("virtual", "Example Cloud"));
}

#[test]
fn android_names_its_kind_and_its_maker() {
    assert_eq!(android_kind("nosdcard"), "phone");
    assert_eq!(android_kind(""), "phone");
    assert_eq!(android_kind("tablet,nosdcard"), "tablet");
    assert_eq!(android_kind("nosdcard,tv"), "tv");
    assert_eq!(android_model("Google", "Pixel 9"), "Pixel 9");
    assert_eq!(android_model("samsung", "SM-S921B"), "Samsung SM-S921B");
    assert_eq!(android_model("Nothing", "Nothing Phone (2)"), "Nothing Phone (2)");
    assert_eq!(android_model("", "Phone"), "Phone");
}

#[test]
fn a_mac_gives_its_name_and_not_its_serial_number() {
    let profile = |name: &str, id: &str| {
        serde_json::json!({"SPHardwareDataType":[{
            "machine_name":name,"machine_model":id,"serial_number":"C02SECRET","platform_UUID":"secret"
        }]})
        .to_string()
    };
    let read = |name, id| mac(profile(name, id).as_bytes());
    assert_eq!(read("MacBook Pro", "Mac15,3"), ("laptop", "MacBook Pro".into()));
    assert_eq!(read("Mac mini", "Mac14,3"), ("desktop", "Mac mini".into()));
    assert_eq!(read("Apple Virtual Machine 1", "VirtualMac2,1").0, "virtual");
    assert_eq!(mac(b"no json"), ("", String::new()));
}
