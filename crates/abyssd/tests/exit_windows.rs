#![cfg(windows)]
//! The internet exit and its kill switch with the real service. The test
//! needs a computer of its own, behind the router of `role_router` in
//! `exit.rs`: see docs/exit.md. It cuts the computer off from everything
//! else, so run it in the background and read what it says afterwards.
#[path = "exit/common.rs"]
mod common;

use abyss_core::StateDir;
use abyss_win::net::bind_interface;
use abyssd::settings::default_state;
use anyhow::{Context, Result, ensure};
use common::*;
use route_manager::{Route, RouteManager};
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    process::{Command, Stdio},
    thread::sleep,
    time::Duration,
};
use wfp::{FilterEngineBuilder, FilterEnumerator, Guid, Transaction, delete_filter};

const AGENT: &str = env!("CARGO_BIN_EXE_abyssd");
/// Of the rules in the Windows firewall engine.
const PROVIDER: Guid = Guid::from_u128(0x8c1d_7f5e_3b0a_4d61_a7c2_51e0_9d24_0000);

/// Asks the router, which only an exit or a direct connection reaches.
fn router(order: &str) -> Result<Value> {
    let mut conn = TcpStream::connect_timeout(&SocketAddr::new(ORIGIN.parse()?, 81), PATIENCE)?;
    conn.set_read_timeout(Some(PATIENCE * 2))?;
    conn.write_all(format!("{order}\n").as_bytes())?;
    let mut reply = String::new();
    conn.read_to_string(&mut reply)?;
    Ok(serde_json::from_str(&reply)?)
}

fn leaks() -> Result<u64> {
    router("")?["leaks"].as_u64().context("no counter")
}

/// The DNS queries that the resolver of the local network has seen.
fn asked() -> Result<Vec<u8>> {
    Ok(serde_json::from_value(router("")?["asked"].clone())?)
}

fn exit(args: &[&str]) -> Result<String> {
    cli(&[&["exit"], args].concat())
}

fn running() -> bool {
    exit(&["list", "--json"]).is_ok_and(|text| text.contains("\"running\": true"))
}

fn kill() -> Result<()> {
    let killed = Command::new("taskkill").args(["/f", "/im", "abyssd.exe"]).output()?;
    ensure!(killed.status.success(), "nothing to kill");
    Ok(())
}

/// Rules of the agent in the firewall engine, and its default routes.
fn rules() -> Result<(Vec<u64>, Vec<Route>)> {
    let mut engine = FilterEngineBuilder::default().open()?;
    let look = Transaction::new(&mut engine)?;
    let mut filters: FilterEnumerator<'_> = FilterEnumerator::new(&look)?;
    let mut ids = Vec::new();
    while let Some(filter) = filters.next() {
        let filter = filter?;
        if filter.provider() == Some(PROVIDER) {
            ids.push(filter.id());
        }
    }
    let mut routes = RouteManager::new()?.list()?;
    routes.retain(|route| route.prefix() == 0 && route.if_name().is_some_and(|name| name.contains("Abyss")));
    Ok((ids, routes))
}

fn direct() -> Result<()> {
    ensure!(tcp(&format!("{ORIGIN}:80"))? == HOME, "not a direct connection");
    ensure!(udp(&format!("{ORIGIN}:7"))? == HOME, "not a direct datagram");
    let (filters, routes) = rules()?;
    ensure!(
        filters.is_empty() && routes.is_empty(),
        "left behind: {filters:?} {routes:?}"
    );
    Ok(())
}

/// The card with the address of this computer.
fn card() -> Result<u32> {
    let home: IpAddr = HOME.parse()?;
    let cards = netdev::get_interfaces();
    let card = cards.iter().find(|card| card.ipv4.iter().any(|net| net.addr() == home));
    Ok(card.context("no network card of the test")?.index)
}

/// A program of this computer that insists on its network card.
fn bound(target: &str) -> bool {
    let connect = || -> Result<()> {
        let to: SocketAddr = format!("{target}:80").parse()?;
        let socket = socket2::Socket::new(socket2::Domain::for_address(to), socket2::Type::STREAM, None)?;
        bind_interface(&socket, card()?, to.is_ipv6())?;
        socket.connect_timeout(&to.into(), Duration::from_millis(1500))?;
        socket.set_read_timeout(Some(PATIENCE))?;
        (&socket).read_exact(&mut [0; 4])?;
        Ok(())
    };
    connect().is_ok()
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
    let no_ping = |to: &str| {
        let ping = Command::new("ping").args(["-n", "1", "-w", "1500", to]).output()?;
        ensure!(
            !String::from_utf8_lossy(&ping.stdout).contains("TTL="),
            "a ping reached {to}"
        );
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
        &|| no_bound(&origin),
        &|| no_bound("192.168.1.1"),
        &|| no_ping("192.168.1.1"),
    ])
}

/// What a failed test leaves behind would lock this computer up.
struct Service;

impl Service {
    fn install() -> Result<Self> {
        let state = default_state();
        ensure!(!state.exists(), "{} belongs to another agent", state.display());
        StateDir::open(&state)?;
        enroll(&state)?;
        let service = Self;
        cli(&["service", "install"])?;
        cli(&["service", "start"])?;
        Ok(service)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        for args in [&["service", "stop"][..], &["exit", "recover"], &["service", "remove"]] {
            if let Err(err) = cli(args) {
                eprintln!("{args:?}: {err}");
            }
        }
        let log = std::fs::read_to_string(default_state().join("abyssd.log"));
        eprintln!("--- the service said:\n{}---", log.unwrap_or_default());
        let _ = std::fs::remove_dir_all(default_state());
    }
}

fn import(links: &str) -> Result<()> {
    let mut import = Command::new(AGENT)
        .args(["exit", "import"])
        .stdin(Stdio::piped())
        .spawn()?;
    import.stdin.take().context("stdin")?.write_all(links.as_bytes())?;
    ensure!(import.wait()?.success(), "import failed");
    Ok(())
}

/// Run it, restart the computer, and run it again. Nothing may get out in
/// between, neither before the filtering service starts nor before the agent.
#[test]
#[ignore = "cuts this computer off, see the top of this file"]
fn stays_over_a_restart() -> Result<()> {
    let note = std::env::temp_dir().join("abyss-restart");
    if let Ok(before) = std::fs::read_to_string(&note) {
        let _service = Service;
        std::fs::remove_file(note)?;
        until("the exit works after the restart", 60, running)?;
        through()?;
        let after = leaks()?;
        ensure!(after.to_string() == before, "leaked at the restart: {before}, {after}");
        return Ok(());
    }
    let links = router("")?["links"].as_str().context("links")?.to_owned();
    let service = Service::install()?;
    import(&links)?;
    exit(&["use", "First"])?;
    through()?;
    std::fs::write(note, leaks()?.to_string())?;
    std::mem::forget(service);
    eprintln!("restart this computer now");
    Ok(())
}

#[test]
#[ignore = "cuts this computer off, see the top of this file"]
fn end_to_end() -> Result<()> {
    let links = router("")?["links"].as_str().context("links")?.to_owned();
    let earlier = asked()?.len();
    direct()?;
    let service = Service::install()?;
    ensure!(exit(&["use", "First"]).is_err(), "no exits yet");
    import(&links)?;
    direct()?;

    let mut old = TcpStream::connect((ORIGIN, 80))?;
    sleep(Duration::from_millis(200));
    // The command returns once the exit answers.
    let shown = exit(&["use", "First"])?;
    ensure!(
        shown.contains("via First") && shown.contains("Kill switch  on"),
        "{shown}"
    );
    let before = leaks()?;
    through()?;
    eprintln!("through the exit");
    UdpSocket::bind("0.0.0.0:0")?
        .send_to(b"hello", "100.83.4.17:53")
        .context("Mesh is blocked")?;
    let status = cli(&["status"])?;
    ensure!(status.contains("\n  Internet     via First\n"), "{status}");
    let host = ("origin.test", 80)
        .to_socket_addrs()?
        .map(|a| a.ip().to_string())
        .collect::<Vec<_>>();
    ensure!(
        host.contains(&ORIGIN.to_owned()) && host.contains(&ORIGIN_V6.to_owned()),
        "{host:?}"
    );
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    ensure!(
        ask(&socket, "8.8.8.8:53", &query(5, "a.test"))?.ends_with(&[93, 184, 216, 34]),
        "wrong answer"
    );
    // The agent answers for names of the Mesh, whichever server is asked. The
    // system asks inside of the Mesh.
    let known = ask(&socket, "8.8.8.8:53", &query(8, "desktop.abyss.internal"))?;
    ensure!(known.ends_with(&[100, 83, 4, 17]), "a name of the Mesh went elsewhere");
    let found = ("desktop.abyss.internal", 0).to_socket_addrs()?.next();
    ensure!(found.is_some_and(|a| a.ip().to_string() == "100.83.4.17"), "{found:?}");
    for name in ["panel.exit.test", "relay.exit.test", "web.exit.test"] {
        let packet = query(7, name);
        ask(&socket, "8.8.8.8:53", &packet)?;
        ensure!(contains(&asked()?, &packet[12..]), "{name} went through the exit");
    }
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
    ensure!(leaks()? == before, "leaked with a working exit");
    eprintln!("the rest is blocked");

    // Somebody else removes the rules and the routes.
    let (filters, routes) = rules()?;
    ensure!(!filters.is_empty() && routes.len() == 2, "{filters:?} {routes:?}");
    let mut manager = RouteManager::new()?;
    for route in &routes {
        manager.delete(route)?;
    }
    until("the routes are back", 15, || rules().is_ok_and(|now| now.1.len() == 2))?;
    let mut engine = FilterEngineBuilder::default().open()?;
    let change = Transaction::new(&mut engine)?;
    for id in &filters {
        // Those of the session belong to the agent alone.
        let _ = delete_filter(&change, *id);
    }
    change.commit()?;
    until("the rules are back", 15, || {
        rules().is_ok_and(|now| now.0.len() >= filters.len())
    })?;
    through()?;
    ensure!(!bound(ORIGIN), "a bound socket got through");
    // The engine had no rules for a moment, so others may have got out.
    let before = leaks()?;

    // The exit goes away. A fixed choice waits, automatic mode moves on.
    router("down")?;
    until("the failure is noticed", 40, || !running())?;
    blocked()?;
    eprintln!("{}", exit(&["auto"])?);
    until("the second exit works", 40, running)?;
    through()?;
    ensure!(exit(&["list"])?.contains("\u{25cf}  2  Second"), "wrong exit");
    ensure!(leaks()? == before, "leaked with a failed exit");

    // A crash, after which Windows starts the service again.
    kill()?;
    blocked()?;
    until("the exit works after a crash", 20, running)?;
    through()?;
    ensure!(cli(&["exit", "recover"]).is_err(), "released a running agent");
    ensure!(leaks()? == before, "leaked after a crash");
    cli(&["service", "stop"])?;
    blocked()?;
    cli(&["service", "start"])?;
    until("the exit works after a stop", 10, running)?;
    ensure!(leaks()? == before, "leaked without the agent");
    router("up")?;
    cli(&["service", "stop"])?;
    cli(&["exit", "recover"])?;
    direct()?;

    // A damaged choice still means protection.
    std::fs::write(default_state().join("exit.json"), "{")?;
    cli(&["exit", "protect"])?;
    blocked()?;
    cli(&["service", "start"])?;
    blocked()?;
    eprintln!("{}", exit(&["use", "2"])?);
    until("a new choice works", 10, running)?;
    through()?;
    exit(&["off"])?;
    direct()?;
    cli(&["service", "stop"])?;
    direct()?;
    // The agent asked the local network only for its own servers.
    let asked = &asked()?[earlier..];
    let has = |name: &[u8]| contains(asked, name);
    ensure!(has(b"\x03one\x04exit"), "the exit was not looked up");
    ensure!(
        !has(b"origin") && !has(b"\x01a\x04test"),
        "a name leaked to the local network"
    );
    drop(service);
    Ok(())
}
