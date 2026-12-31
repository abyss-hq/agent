//! Run in an isolated Linux network namespace with only loopback up.
#![cfg(target_os = "linux")]

use abyss_proxy::{
    Access, Accounts, Carrier, Client, Egress, Listener, Reality, Target, User, decode_key, new_key, public_key,
};
use anyhow::Result;
use hickory_proto::{
    op::{Message, MessageType},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{fs, net::IpAddr, process::Command};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Duration, sleep, timeout},
};
use uuid::Uuid;

async fn answer(server: &UdpSocket, ty: RecordType, data: Option<RData>) -> Result<()> {
    let mut raw = [0; 512];
    let (n, peer) = server.recv_from(&mut raw).await?;
    let mut reply = Message::from_vec(&raw[..n])?;
    let query = reply.queries[0].clone();
    assert_eq!(query.query_type, ty);
    reply.metadata.message_type = MessageType::Response;
    if let Some(data) = data {
        reply.add_answer(Record::from_rdata(query.name, 60, data));
    }
    server.send_to(&reply.to_vec()?, peer).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires unshare -n with only lo up, CAP_NET_ADMIN and two loopback DNS ports"]
async fn auto_and_prefer_query_only_routed_families_then_try_the_next_resolver() -> Result<()> {
    assert_ne!(fs::read_link("/proc/self/ns/net")?, fs::read_link("/proc/1/ns/net")?);
    let devices = fs::read_to_string("/proc/net/dev")?;
    assert_eq!(
        devices
            .lines()
            .filter_map(|s| s.split_once(':').map(|(name, _)| name.trim()))
            .collect::<Vec<_>>(),
        ["lo"]
    );
    let first = UdpSocket::bind("127.0.0.60:53").await?;
    let fallback = UdpSocket::bind("127.0.0.61:53").await?;
    let private = new_key();
    let client = Client {
        server: "127.0.0.1".into(),
        port: 0,
        name: "test.example".into(),
        uuid: Uuid::new_v4(),
        carrier: Carrier::Reality {
            public_key: decode_key(&public_key(private))?,
            short_id: "aa01".into(),
        },
    };
    let reality = Reality {
        names: vec![client.name.clone()],
        private,
        short_ids: vec!["aa01".into()],
        target: "127.0.0.1:1".into(),
        max_time_diff_sec: 120,
    };
    let mut access = Access {
        users: vec![User {
            id: "test".into(),
            uuid: client.uuid,
            password: None,
            expires_at: None,
        }],
        egress: Egress {
            dns: vec!["127.0.0.60".into(), "127.0.0.61".into()],
            allow_private: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let accounts = Accounts::new(access.clone())?;
    let server = Listener::new(reality, accounts.clone())
        .bind("0.0.0.0:0".parse()?)
        .await?;
    let mut client = Client {
        port: server.local_addr().port(),
        ..client
    };
    for (ip, route, ty, data) in [
        (
            "127.0.0.1",
            "192.33.4.12/32",
            RecordType::A,
            RData::A(A("127.0.0.1".parse()?)),
        ),
        (
            "::1",
            "2001:500:2::c/128",
            RecordType::AAAA,
            RData::AAAA(AAAA("::1".parse()?)),
        ),
    ] {
        let family = if ip.parse::<IpAddr>()?.is_ipv6() { "-6" } else { "-4" };
        assert!(
            Command::new("ip")
                .args([family, "route", "add", route, "dev", "lo", "src", ip])
                .status()?
                .success()
        );
        sleep(Duration::from_millis(150)).await;
        client.server = ip.into();
        let origin = TcpListener::bind((ip, 0)).await?;
        for mode in ["auto", "prefer_ipv4", "prefer_ipv6"] {
            access.egress.ip_version = mode.into();
            accounts.replace(access.clone())?;
            timeout(Duration::from_secs(3), async {
                let mut conn = client
                    .connect(Target {
                        host: "both.example.org".into(),
                        port: origin.local_addr()?.port(),
                    })
                    .await?;
                conn.write_all(b"ok").await?;
                conn.flush().await?;
                answer(&first, ty, None).await?;
                answer(&fallback, ty, Some(data.clone())).await?;
                let (mut peer, _) = origin.accept().await?;
                assert_eq!(peer.read_u16().await?, u16::from_be_bytes(*b"ok"));
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        assert!(
            Command::new("ip")
                .args([family, "route", "del", route, "dev", "lo"])
                .status()?
                .success()
        );
    }
    server.shutdown().await;
    Ok(())
}
