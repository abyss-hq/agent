use crate::{access::Lease, udp};
use abyss_wire::vless::{ACCEPTED, Request};
use anyhow::{Result, bail, ensure};
use sni_sniff::Sniff;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional_with_sizes},
    net::TcpStream,
    time::timeout,
};
use tokio_util::io::InspectWriter;

use crate::Site;

// Same budget as the reference dispatcher's initial protocol inspection.
// TCP servers that greet the client first must not wait indefinitely.
pub(crate) const INSPECTION_TIMEOUT: Duration = Duration::from_millis(200);

#[derive(Default, Clone, PartialEq, Eq)]
pub struct Egress {
    pub allow_private: bool,
    pub own: Vec<IpAddr>,
    pub block_mail: bool,
    pub block_torrents: bool,
    pub ip_version: String,
    pub sites: Vec<Site>,
    pub dns: Vec<String>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Egress {
    /// The panel applies site rules to new flows only. All other outbound
    /// policy changes still require existing sessions to reconnect.
    pub(crate) fn preserves_flows(&self, next: &Self) -> bool {
        let Self {
            allow_private,
            own,
            block_mail,
            block_torrents,
            ip_version,
            dns,
            sites: _,
        } = self;
        *allow_private == next.allow_private
            && *own == next.own
            && *block_mail == next.block_mail
            && *block_torrents == next.block_torrents
            && *ip_version == next.ip_version
            && *dns == next.dns
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            matches!(
                self.ip_version.as_str(),
                "" | "auto" | "prefer_ipv4" | "prefer_ipv6" | "ipv4" | "ipv6"
            ),
            "invalid IP version"
        );
        ensure!(self.sites.len() <= 64, "too many site rules");
        for resolver in &self.dns {
            ensure!(
                resolver.parse::<IpAddr>().is_ok()
                    || reqwest::Url::parse(resolver).is_ok_and(|url| {
                        url.scheme() == "https"
                            && url.has_host()
                            && url.username().is_empty()
                            && url.password().is_none()
                    }),
                "invalid DNS resolver"
            );
        }
        Ok(())
    }

    pub fn machine() -> Result<Self> {
        Ok(Self {
            own: getifaddrs::getifaddrs()?.filter_map(|i| i.address.ip_addr()).collect(),
            ..Default::default()
        })
    }
    pub fn refuses(&self, id: &str, host: &str) -> bool {
        let name = host.strip_suffix('.').unwrap_or(host);
        if name.is_empty() || name.len() > 253 {
            return false;
        }
        let name = name.to_ascii_lowercase();
        for rule in &self.sites {
            if rule.applies(id, &name) {
                return rule.refuse;
            }
        }
        false
    }

    /// Only IP destinations need a hostname from the first bytes. Never
    /// inspect DNS requests or hold up a device with no refusals.
    pub(crate) fn inspect_name(&self, device: &str, dst: &Target) -> bool {
        dst.port != 53
            && dst.host.parse::<IpAddr>().is_ok()
            && self
                .sites
                .iter()
                .any(|rule| rule.refuse && rule.devices.as_ref().is_none_or(|ids| ids.contains(device)))
    }

    pub(crate) async fn addresses(&self, device: &str, dst: &Target, tcp: bool) -> Result<Vec<SocketAddr>> {
        ensure!(
            dst.port != 0 && !(tcp && dst.port == 25 && self.block_mail),
            "port denied"
        );
        ensure!(!self.refuses(device, &dst.host), "site denied");
        let mut out: Vec<_> = if let Ok(ip) = dst.host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, dst.port)]
        } else {
            ensure!(meow_common::is_valid_host(&dst.host), "invalid host");
            let families = crate::dns::families(self)?;
            let mut result = if self.dns.is_empty() {
                tokio::net::lookup_host((dst.host.as_str(), dst.port))
                    .await?
                    .filter(|address| if address.is_ipv4() { families.v4 } else { families.v6 })
                    .collect::<Vec<_>>()
            } else {
                crate::dns::resolve(&self.dns, dst, families).await?
            };
            match self.ip_version.as_str() {
                "" | "auto" => {}
                "prefer_ipv4" => result.sort_by_key(|a| a.is_ipv6()),
                "prefer_ipv6" => result.sort_by_key(|a| a.is_ipv4()),
                "ipv4" | "ipv6" => {}
                _ => bail!("invalid IP version"),
            }
            result
        };
        out.retain(|addr| abyss_core::egress::destination_allowed(addr.ip(), &self.own, self.allow_private));
        ensure!(!out.is_empty(), "no permitted address");
        Ok(out)
    }
}

/// Answer a request without a flow and carry it until access ends.
pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut io: S,
    lease: &Arc<Lease>,
    request: Request,
    pool: &crate::resume::Pool,
) -> Result<()> {
    io.write_all(&ACCEPTED).await?;
    let service = async {
        match request {
            Request::Tcp(host, port) => tcp(io, lease, Target { host, port }).await,
            Request::Udp(host, port) => udp::plain(io, lease, Target { host, port }).await,
            Request::Xudp => udp::xudp(io, lease, pool).await,
        }
    };
    tokio::select! {biased; _=lease.revoked()=>Ok(()),res=service=>res}
}

pub(crate) async fn tcp<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut stream: S,
    lease: &Lease,
    target: Target,
) -> Result<()> {
    let policy = lease.egress()?;
    // Keep the copy buffers out of the async state machine. Multiplexed
    // transports can poll several of these futures from one worker stack.
    let mut initial = Vec::new();
    let mut n = 0;
    let inspect = policy.inspect_name(&lease.route.device, &target);
    if policy.block_torrents || inspect {
        let mut name = None;
        initial.resize(16384, 0);
        let _ = timeout(INSPECTION_TIMEOUT, async {
            while n < initial.len() {
                let read = stream.read(&mut initial[n..]).await?;
                if read == 0 {
                    break;
                }
                n += read;
                if initial[0] == 19 && policy.block_torrents {
                    if n >= 20 {
                        break;
                    }
                } else if !inspect {
                    break;
                } else {
                    // A ClientHello can span several TLS records.
                    match sni_sniff::stream(&initial[..n]) {
                        Sniff::Done(hello) => {
                            name = hello.name;
                            break;
                        }
                        Sniff::NotIt => break,
                        Sniff::NeedMore => {}
                    }
                }
            }
            Ok::<_, std::io::Error>(())
        })
        .await
        .ok()
        .transpose()?;
        if policy.block_torrents {
            ensure!(!initial[..n].starts_with(b"\x13BitTorrent protocol"), "protocol denied");
        }
        if let Some(name) = name {
            ensure!(!policy.refuses(&lease.route.device, &name), "site denied");
        }
    }
    let origin = timeout(Duration::from_secs(12), async {
        let addresses = policy.addresses(&lease.route.device, &target, true).await?;
        let concurrent = matches!(policy.ip_version.as_str(), "" | "auto") && addresses.len() > 1;
        if concurrent {
            Ok(abyss_core::egress::connect(&addresses).await?)
        } else {
            Ok::<_, anyhow::Error>(TcpStream::connect(&addresses[..]).await?)
        }
    })
    .await??;
    origin.set_nodelay(true)?;
    drop(policy);
    // Count each successful write, even if a revocation interrupts the
    // remainder of the copy or the next flush.
    let mut client = InspectWriter::new(stream, |chunk| lease.meter.add_down(chunk.len()));
    let mut origin = InspectWriter::new(origin, |chunk| lease.meter.add_up(chunk.len()));
    origin.write_all(&initial[..n]).await?;
    drop(initial);
    copy_bidirectional_with_sizes(&mut client, &mut origin, 32768, 32768).await?;
    Ok(())
}
