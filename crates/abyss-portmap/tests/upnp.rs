#![cfg(target_os = "linux")]

use abyss_portmap::Network;
use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU16,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 103, 1);
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 103, 2);
const V1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const BUSY: &str = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>
    <faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>
    <detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
    <errorCode>729</errorCode><errorDescription>ConflictWithOtherMechanisms</errorDescription>
    </UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;

fn schema(service: &str) -> String {
    let argument = |name| format!("<argument><name>{name}</name><direction>in</direction></argument>");
    let key = ["NewRemoteHost", "NewExternalPort", "NewProtocol"]
        .map(argument)
        .concat();
    let details = [
        "NewInternalPort",
        "NewInternalClient",
        "NewEnabled",
        "NewPortMappingDescription",
        "NewLeaseDuration",
    ]
    .map(argument)
    .concat();
    let any = if service == V2 {
        format!(
            "<action><name>AddAnyPortMapping</name><argumentList>{key}{details}
       <argument><name>NewReservedPort</name><direction>out</direction></argument></argumentList></action>"
        )
    } else {
        String::new()
    };
    format!(
        "<scpd><actionList>
       <action><name>GetExternalIPAddress</name><argumentList>\
       <argument><name>NewExternalIPAddress</name><direction>out</direction></argument></argumentList></action>
       <action><name>AddPortMapping</name><argumentList>{key}{details}</argumentList></action>
       {any}
       <action><name>DeletePortMapping</name><argumentList>{key}</argumentList></action>
       </actionList></scpd>"
    )
}

async fn exchange(
    http: &TcpListener,
    request: &str,
    action: Option<&str>,
    service: &str,
    response: &str,
    lifetime: u32,
) -> io::Result<()> {
    let (mut client, _) = http.accept().await?;
    let mut reader = BufReader::new(&mut client);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    assert_eq!(line.trim_end(), request);
    let mut length = 0;
    let mut soap_action = None;
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await?, 0);
        if line == "\r\n" {
            break;
        }
        let (header, value) = line.split_once(':').unwrap();
        if header.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap();
        } else if header.eq_ignore_ascii_case("soapaction") {
            soap_action = Some(value.trim().to_owned());
        }
    }
    assert_eq!(soap_action, action.map(|name| format!("\"{service}#{name}\"")));
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await?;
    let body = std::str::from_utf8(&body).unwrap();
    if matches!(
        action,
        Some("AddPortMapping" | "AddAnyPortMapping" | "DeletePortMapping")
    ) {
        assert!(body.contains("<NewProtocol>UDP</NewProtocol>"));
        if action != Some("AddAnyPortMapping") {
            let external = if service == V1 || response == BUSY {
                51820
            } else {
                51821
            };
            assert!(body.contains(&format!("<NewExternalPort>{external}</NewExternalPort>")));
        }
    }
    if matches!(action, Some("AddPortMapping" | "AddAnyPortMapping")) {
        assert!(body.contains("<NewInternalClient>192.168.103.2</NewInternalClient>"));
        assert!(body.contains("<NewInternalPort>51820</NewInternalPort>"));
        assert!(body.contains(&format!("<NewLeaseDuration>{lifetime}</NewLeaseDuration>")));
        assert!(body.contains("<NewEnabled>1</NewEnabled>"));
    }

    let status = if response.contains("<s:Fault>") {
        "500 Internal Server Error"
    } else {
        "200 OK"
    };
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
        response.len()
    );
    client.write_all(reply.as_bytes()).await?;
    client.shutdown().await
}

async fn gateway(ssdp: &UdpSocket, http: &TcpListener, service: &str, permanent: bool) -> io::Result<()> {
    let mut buf = [0; 1024];
    let (n, peer) = ssdp.recv_from(&mut buf).await?;
    assert_eq!(peer.ip(), LOCAL);
    assert!(buf[..n].starts_with(b"M-SEARCH * HTTP/1.1\r\n"));
    let location = format!(
        "HTTP/1.1 200 OK\r\nLOCATION: http://{}/root.xml\r\n\r\n",
        http.local_addr()?
    );
    ssdp.send_to(location.as_bytes(), peer).await?;

    let device = format!(
        "<root><device><serviceList><service>
         <serviceType>{service}</serviceType>
         <SCPDURL>/wan.xml</SCPDURL><controlURL>/control</controlURL>
         </service></serviceList></device></root>"
    );
    exchange(http, "GET /root.xml HTTP/1.1", None, service, &device, 0).await?;
    exchange(http, "GET /wan.xml HTTP/1.1", None, service, &schema(service), 0).await?;

    let lifetime = if permanent { 0 } else { 3600 };
    let reply = async |action: &str, data: &str| {
        let response = format!(
            r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
             <u:{action}Response xmlns:u="{service}">{data}</u:{action}Response>
             </s:Body></s:Envelope>"#
        );
        exchange(
            http,
            "POST /control HTTP/1.1",
            Some(action),
            service,
            &response,
            lifetime,
        )
        .await
    };
    let ip = "<NewExternalIPAddress>8.8.8.8</NewExternalIPAddress>";
    reply("GetExternalIPAddress", ip).await?;
    if service == V2 {
        // After a restart a service on the gateway has the old port.
        exchange(
            http,
            "POST /control HTTP/1.1",
            Some("AddPortMapping"),
            service,
            BUSY,
            3600,
        )
        .await?;
    }
    if permanent {
        let fault = BUSY
            .replace("729", "725")
            .replace("ConflictWithOtherMechanisms", "OnlyPermanentLeasesSupported");
        let action = if service == V2 {
            "AddAnyPortMapping"
        } else {
            "AddPortMapping"
        };
        exchange(http, "POST /control HTTP/1.1", Some(action), service, &fault, 3600).await?;
    }
    if service == V2 {
        reply("AddAnyPortMapping", "<NewReservedPort>51821</NewReservedPort>").await?;
    } else {
        reply("AddPortMapping", "").await?;
    }
    reply("GetExternalIPAddress", ip).await?;
    // Renew and delete the actual external port, even after the WAN IP changes.
    reply("AddPortMapping", "").await?;
    reply(
        "GetExternalIPAddress",
        "<NewExternalIPAddress>8.8.4.4</NewExternalIPAddress>",
    )
    .await?;
    reply("DeletePortMapping", "").await
}

#[tokio::test]
#[ignore = "requires an isolated network namespace with a dummy LAN"]
async fn maps_renews_and_releases_upnp_even_on_routers_returning_725() -> io::Result<()> {
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net")?,
        std::fs::read_link("/proc/1/ns/net")?
    );
    let network = Network::current();
    assert_eq!(network.interface, "lan", "{network:?}");
    assert_eq!(network.gateway, Some(ROUTER), "{network:?}");
    assert!(network.addresses.contains(&IpAddr::V4(LOCAL)));
    let router = network.router().expect("directly connected test router");
    for (service, external, permanent) in [
        (V1, 51820, false),
        (V2, 51821, false),
        (V1, 51820, true),
        (V2, 51821, true),
    ] {
        let ssdp = UdpSocket::bind((ROUTER, 1900)).await?;
        let http = TcpListener::bind((ROUTER, 0)).await?;
        let client = async {
            let mut lease = router.map(NonZeroU16::new(51820).unwrap()).await.expect("UPnP lease");
            assert_eq!(lease.endpoint(), (Ipv4Addr::new(8, 8, 8, 8), external).into());
            assert_eq!(lease.renew_after(), Duration::from_secs(1200));
            assert!(lease.renew().await);
            assert_eq!(lease.endpoint(), (Ipv4Addr::new(8, 8, 4, 4), external).into());
            lease.release().await;
            Ok(())
        };
        timeout(Duration::from_secs(20), async {
            tokio::try_join!(gateway(&ssdp, &http, service, permanent), client)
        })
        .await??;
    }
    Ok(())
}
