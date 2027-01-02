#![cfg(any(target_os = "linux", target_os = "android"))]
mod common;

use abyss_jni::tun::{Config, Destination, Handoff, Pump, Routes};
use abyssd::packets::Route;
use anyhow::Result;
use common::transfer;
use std::{
    fs,
    net::Ipv4Addr,
    os::{fd::AsFd, unix::net::UnixDatagram},
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch},
    time::timeout,
};

const OUR: Ipv4Addr = Ipv4Addr::new(100, 64, 13, 5);
const PEER: Ipv4Addr = Ipv4Addr::new(100, 127, 20, 33);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

fn packet(from: Ipv4Addr, to: Ipv4Addr) -> Vec<u8> {
    let mut data = vec![0; 28];
    data[0] = 0x45;
    data[3] = 28;
    data[9] = 17;
    data[12..16].copy_from_slice(&from.octets());
    data[16..20].copy_from_slice(&to.octets());
    data
}

#[test]
fn transfer_has_one_owner_and_only_one_nonblocking_descriptor() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("private");
    let handoff = Handoff::new(&dir)?;
    assert!(Handoff::new(&dir).is_err());
    let (a, b) = UnixDatagram::pair()?;
    transfer(&dir, &[])?;
    assert!(handoff.accept().is_err());
    transfer(&dir, &[a.as_fd()])?;
    assert!(handoff.accept().is_err());
    a.set_nonblocking(true)?;
    transfer(&dir, &[a.as_fd(), a.as_fd()])?;
    assert!(handoff.accept().is_err());
    transfer(&dir, &[a.as_fd()])?;
    let fd = handoff.accept()?;
    drop(a);
    b.send(&[32])?;
    let mut byte = [0];
    assert_eq!(rustix::io::read(&fd, &mut byte[..])?, 1);
    assert_eq!(byte, [32]);
    assert!(handoff.accept().is_err());
    drop(handoff);
    let path = dir.join("vpn.sock");
    assert!(!path.exists());
    fs::write(&path, "other")?;
    assert!(Handoff::new(&dir).is_err());
    assert_eq!(fs::read(path)?, b"other");
    Ok(())
}

#[test]
fn mesh_never_falls_through_to_an_internet_exit() {
    let both = Config {
        address: Some(OUR),
        internet: true,
    };
    let private = Config {
        internet: false,
        ..both
    };
    let public = Config { address: None, ..both };
    for edge in [Ipv4Addr::new(100, 64, 0, 0), Ipv4Addr::new(100, 127, 255, 255), PEER] {
        assert_eq!(both.route(&packet(OUR, edge)), Some(Destination::Mesh(OUR)));
        assert_eq!(private.route(&packet(OUR, edge)), Some(Destination::Mesh(OUR)));
        assert_eq!(public.route(&packet(public.ipv4(), edge)), None);
    }
    for to in [Ipv4Addr::new(100, 63, 255, 255), Ipv4Addr::new(100, 128, 0, 0), PUBLIC] {
        assert_eq!(both.route(&packet(OUR, to)), Some(Destination::Internet));
        assert_eq!(private.route(&packet(OUR, to)), None);
        assert_eq!(public.route(&packet(public.ipv4(), to)), Some(Destination::Internet));
    }
    let mut v6 = vec![0; 40];
    v6[0] = 0x60;
    v6[8..24].copy_from_slice(&Config::IPV6.octets());
    assert_eq!(both.route(&v6), Some(Destination::Internet));
    assert_eq!(private.route(&v6), None);
    v6[8] = 0;
    assert_eq!(both.route(&v6), None);
    assert_eq!(both.route(&packet(PEER, PUBLIC)), None);
    assert_eq!(both.route(&packet(OUR, PEER)[..19]), None);
    assert_eq!(both.route(&[]), None);
    let mut large = packet(OUR, PEER);
    large.resize(abyss_device::MTU + 1, 0);
    assert_eq!(both.route(&large), None);
}

#[tokio::test]
async fn shared_interface_routes_both_ways_and_rejects_stale_addresses() -> Result<()> {
    let (out, replies) = mpsc::channel(8);
    let (mesh_tx, mut mesh_rx) = mpsc::channel(1);
    let (exit_tx, mut exit_rx) = mpsc::channel(1);
    let (publish, mesh) = watch::channel(Some(Route {
        address: Some(OUR),
        packets: mesh_tx.clone(),
    }));
    let (_internet, exit) = watch::channel(Some(Route {
        address: None,
        packets: exit_tx,
    }));
    let pump = Pump::new(Routes { mesh, exit }, replies);
    let config = Config {
        address: Some(OUR),
        internet: true,
    };
    let (a, b) = UnixDatagram::pair()?;
    a.set_nonblocking(true)?;
    b.set_nonblocking(true)?;
    let phone = tokio::net::UnixDatagram::from_std(b)?;
    pump.attach(config, a.into())?;
    let wait = Duration::from_secs(2);
    let private = packet(OUR, PEER);
    let public = packet(OUR, PUBLIC);
    phone.send(&private).await?;
    assert_eq!(timeout(wait, mesh_rx.recv()).await?, Some(private.clone()));
    phone.send(&public).await?;
    assert_eq!(timeout(wait, exit_rx.recv()).await?, Some(public.clone()));
    assert_eq!(pump.config(), Some(config));
    // A reply addressed to an old tunnel must not reach the phone.
    out.send(packet(PUBLIC, PEER)).await?;
    let answer = packet(PEER, OUR);
    out.send(answer.clone()).await?;
    let mut buf = [0; 40];
    let len = timeout(wait, phone.recv(&mut buf)).await??;
    assert_eq!(&buf[..len], answer);
    publish.send_replace(Some(Route {
        address: Some(PEER),
        packets: mesh_tx,
    }));
    phone.send(&private).await?;
    phone.send(&public).await?;
    assert_eq!(timeout(wait, exit_rx.recv()).await?, Some(public));
    assert!(mesh_rx.try_recv().is_err());
    let (a, b) = UnixDatagram::pair()?;
    a.set_nonblocking(true)?;
    pump.attach(
        Config {
            address: Some(PEER),
            internet: false,
        },
        a.into(),
    )?;
    b.send(&answer)?;
    assert_eq!(timeout(wait, mesh_rx.recv()).await?, Some(answer));
    pump.detach();
    assert!(pump.config().is_none());
    Ok(())
}
