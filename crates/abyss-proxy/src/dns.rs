//! Queries go only to resolvers explicitly configured by the operator.
//! The OS resolver is used to bootstrap a DoH hostname.
use crate::{Egress, Target};
use anyhow::{Result, anyhow, bail, ensure};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use meow_dns::DnsClient;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, time::timeout};

const PATIENCE: Duration = Duration::from_secs(3);

// Both families and later lookups reuse one connection per resolver.
static DOH: LazyLock<reqwest::Result<reqwest::Client>> = LazyLock::new(|| {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // Notice a pooled connection that died silently.
        .http2_keep_alive_interval(Duration::from_secs(10))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .http2_keep_alive_while_idle(true)
        .build()
});

pub async fn udp_socket(addr: SocketAddr) -> Result<UdpSocket> {
    let socket = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    socket.connect(addr).await?;
    Ok(socket)
}

async fn query(server: &str, name: &Name, ty: RecordType) -> Result<Vec<IpAddr>> {
    let question = Query::query(name.clone(), ty);
    let answer = if let Ok(ip) = server.parse::<IpAddr>() {
        // Ignores foreign replies and repeats a truncated one over TCP.
        let client = DnsClient::udp(SocketAddr::new(ip, 53)).with_timeout(PATIENCE);
        client.query_name(name, ty).await?
    } else {
        doh(server, &question).await?
    };
    ensure!(answer.response_code == ResponseCode::NoError, "DNS lookup failed");
    Ok(answer_ips(&answer, &question))
}

async fn doh(server: &str, question: &Query) -> Result<Message> {
    let mut msg = Message::query();
    msg.metadata.recursion_desired = true;
    msg.add_query(question.clone());
    let mut url = reqwest::Url::parse(server)?;
    ensure!(url.scheme() == "https", "invalid DNS server");
    if url.path() == "/" {
        url.set_path("/dns-query");
    }
    let client = DOH.as_ref().map_err(|_| anyhow!("DoH client is unavailable"))?;
    let mut response = client
        .post(url)
        .header("accept", "application/dns-message")
        .header("content-type", "application/dns-message")
        .body(msg.to_vec()?)
        .send()
        .await?;
    ensure!(response.status().is_success(), "DoH request failed");
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(buf.len() + chunk.len() <= 65535, "DNS answer too large");
        buf.extend_from_slice(&chunk);
    }
    let answer = Message::from_vec(&buf)?;
    ensure!(
        answer.message_type == MessageType::Response
            && !answer.truncation
            && answer.id == msg.id
            && answer.queries == msg.queries,
        "invalid DNS reply"
    );
    Ok(answer)
}

fn answer_ips(answer: &Message, question: &Query) -> Vec<IpAddr> {
    let mut owner = &question.name;
    for _ in 0..16 {
        let alias = answer.answers.iter().find_map(|r| match &r.data {
            RData::CNAME(cname) if r.name == *owner && r.dns_class == question.query_class => Some(&cname.0),
            _ => None,
        });
        if let Some(next) = alias {
            owner = next
        } else {
            break;
        }
    }
    answer
        .answers
        .iter()
        .filter(|r| r.name == *owner && r.record_type() == question.query_type && r.dns_class == question.query_class)
        .filter_map(|r| r.data.ip_addr())
        .collect()
}

fn dns_name(host: &str) -> Result<Name> {
    // Wire-format names always include the root. Hickory also compares this
    // flag when matching the echoed question and the owner of each answer.
    let mut name = Name::from_ascii(host)?;
    name.set_fqdn(true);
    Ok(name)
}

async fn answers(server: &str, name: &Name, kind: RecordType, enabled: bool) -> Vec<IpAddr> {
    if !enabled {
        return Vec::new();
    }
    timeout(PATIENCE, query(server, name, kind))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

#[derive(Clone, Copy)]
pub(crate) struct Families {
    pub v4: bool,
    pub v6: bool,
}

// Like Xray's UseSystem, ask the kernel which families have a route to
// C-root. UDP connect selects a route locally and transmits no packets.
fn routed_families() -> Families {
    static CACHE: Mutex<Option<(Instant, Families)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap();
    if let Some((at, routes)) = *cache
        && at.elapsed() < Duration::from_millis(100)
    {
        return routes;
    }
    let reachable = |local: &str, remote: &str| {
        std::net::UdpSocket::bind(local)
            .and_then(|socket| socket.connect(remote))
            .is_ok()
    };
    let routes = Families {
        v4: reachable("0.0.0.0:0", "192.33.4.12:53"),
        v6: reachable("[::]:0", "[2001:500:2::c]:53"),
    };
    *cache = Some((Instant::now(), routes));
    routes
}

pub(crate) fn families(policy: &Egress) -> Result<Families> {
    let both = Families { v4: true, v6: true };
    match policy.ip_version.as_str() {
        "ipv4" => Ok(Families { v4: true, v6: false }),
        "ipv6" => Ok(Families { v4: false, v6: true }),
        "" | "auto" if policy.dns.is_empty() => Ok(both),
        _ => {
            let routes = routed_families();
            if routes.v4 || routes.v6 {
                Ok(routes)
            } else if policy.allow_private {
                // A loopback-only lab can run a private DNS server with
                // local destinations of both families and no uplink.
                Ok(both)
            } else {
                bail!("no IP route for DNS lookup")
            }
        }
    }
}

pub(crate) async fn resolve(servers: &[String], target: &Target, families: Families) -> Result<Vec<SocketAddr>> {
    let name = dns_name(&target.host)?;
    for server in servers {
        // A lost AAAA reply must not discard a valid A reply. Strict
        // configurations query only their own family, including on retries.
        let (v4, v6) = tokio::join!(
            answers(server, &name, RecordType::A, families.v4),
            answers(server, &name, RecordType::AAAA, families.v6)
        );
        let mut addrs = Vec::with_capacity(v4.len() + v6.len());
        let mut four = v4.into_iter();
        let mut six = v6.into_iter();
        // Alternate the families for automatic TCP dialing. Prefer IPv6
        // on custom resolvers, as in the agent's Happy Eyeballs policy.
        while four.len() + six.len() > 0 {
            for ip in [six.next(), four.next()].into_iter().flatten() {
                addrs.push(SocketAddr::new(ip, target.port));
            }
        }
        if !addrs.is_empty() {
            return Ok(addrs);
        }
    }
    bail!("no DNS result")
}
