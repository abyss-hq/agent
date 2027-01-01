//! The kernel answers which way a packet of the agent itself would go. This
//! respects policy rules, by which most VPNs choose what they carry and our
//! own exit leaves the agent out.
use super::{HALVES, Tunnel};
use anyhow::{Context, Result, bail};
use netlink_packet_core::{Emitable, NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage as Message,
    link::{InfoKind, LinkAttribute, LinkInfo, LinkMessage},
    route::{RouteAddress, RouteAttribute, RouteMessage},
    rule::{RuleAttribute, RuleMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use std::{net::IpAddr, num::NonZeroU32, sync::LazyLock};

/// Before Linux 5.7 a socket needs CAP_NET_RAW to name its interface, which
/// the service does not have. Mesh then follows the routes, as without a VPN.
static BINDS: LazyLock<bool> = LazyLock::new(|| {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .is_ok_and(|socket| abyss_core::uplink::through(&socket, NonZeroU32::MIN, false).is_ok())
});

pub(crate) struct Routes(Socket);

impl Routes {
    pub fn read() -> Result<Self> {
        let socket = Socket::new(NETLINK_ROUTE)?;
        // The kernel answers before the request returns.
        socket.set_non_blocking(true)?;
        Ok(Self(socket))
    }

    fn ask(&self, message: Message, flags: u16) -> Result<Vec<Message>> {
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        let (mut request, mut found) = (Vec::new(), Vec::new());
        NetlinkMessage::new(header, NetlinkPayload::from(message)).emit(&mut request)?;
        self.0.send_to(&request, &SocketAddr::new(0, 0), 0)?;
        let mut buffer = vec![0; 1 << 16];
        loop {
            let (size, _) = self.0.recv_from(&mut buffer.as_mut_slice(), 0)?;
            let mut rest = buffer.get(..size).context("cut off answer")?;
            while !rest.is_empty() {
                let answer = NetlinkMessage::<Message>::deserialize(rest)?;
                // Each one starts at a multiple of four.
                let length = (answer.header.length as usize).next_multiple_of(4);
                rest = rest.get(length..).unwrap_or_default();
                match answer.payload {
                    NetlinkPayload::InnerMessage(message) => found.push(message),
                    NetlinkPayload::Done(_) => return Ok(found),
                    _ => bail!("no answer"),
                }
            }
            if flags & NLM_F_DUMP == 0 {
                return Ok(found);
            }
        }
    }

    /// The interface that a packet with this mark leaves through.
    fn route(&self, ip: IpAddr, mark: Option<u32>) -> Result<u32> {
        let mut request = RouteMessage::default();
        let (family, to) = match ip {
            IpAddr::V4(ip) => (AddressFamily::Inet, RouteAddress::Inet(ip)),
            IpAddr::V6(ip) => (AddressFamily::Inet6, RouteAddress::Inet6(ip)),
        };
        request.header.address_family = family;
        request.header.destination_prefix_length = if ip.is_ipv4() { 32 } else { 128 };
        request.attributes.push(RouteAttribute::Destination(to));
        request.attributes.extend(mark.map(RouteAttribute::Mark));
        for answer in self.ask(Message::GetRoute(request), 0)? {
            if let Message::NewRoute(route) = answer {
                let mut attributes = route.attributes.iter();
                return attributes
                    .find_map(|attribute| match attribute {
                        RouteAttribute::Oif(index) => Some(*index),
                        _ => None,
                    })
                    .context("no interface");
            }
        }
        bail!("no route")
    }

    /// Its name, if this is the interface of a VPN.
    fn vpn(&self, index: u32) -> Result<Option<String>> {
        let mut request = LinkMessage::default();
        request.header.index = index;
        let (mut name, mut vpn) = (None, false);
        for answer in self.ask(Message::GetLink(request), 0)? {
            let Message::NewLink(link) = answer else { continue };
            for attribute in link.attributes {
                match attribute {
                    LinkAttribute::IfName(text) => name = Some(text),
                    LinkAttribute::LinkInfo(infos) => vpn = infos.iter().any(tunnels),
                    _ => {}
                }
            }
        }
        // Ours appear here only if the agent has no user of its own.
        Ok(name.filter(|name| vpn && !name.starts_with("abyss")))
    }

    pub fn tunnel(&self, ip: IpAddr) -> Option<Tunnel> {
        if !*BINDS {
            return None;
        }
        let index = self.route(ip, None).ok()?;
        let name = self.vpn(index).ok()??;
        Some(Tunnel {
            name,
            index: NonZeroU32::new(index)?,
        })
    }

    /// The mark of the packets that a VPN lets past itself, if it uses one.
    pub fn mark(&self, vpn: &Tunnel) -> Option<u32> {
        let mut request = RuleMessage::default();
        request.header.family = AddressFamily::Inet;
        let rules = self.ask(Message::GetRule(request), NLM_F_DUMP).ok()?;
        let marks = rules.into_iter().filter_map(|answer| {
            let Message::NewRule(rule) = answer else { return None };
            rule.attributes.into_iter().find_map(|attribute| match attribute {
                RuleAttribute::FwMark(mark) if mark != 0 => Some(mark),
                _ => None,
            })
        });
        let past = |mark: &u32| {
            let index = self.route(HALVES[0].into(), Some(*mark));
            index.is_ok_and(|index| index != vpn.index.get())
        };
        marks.into_iter().find(past)
    }
}

/// PPP is missing on purpose: an ordinary connection to a provider can use it.
fn tunnels(info: &LinkInfo) -> bool {
    match info {
        LinkInfo::Kind(InfoKind::Other(kind)) => ["amneziawg", "ovpn-dco", "ovpn-dco-v2"].contains(&kind.as_str()),
        LinkInfo::Kind(kind) => matches!(
            kind,
            InfoKind::Tun | InfoKind::Wireguard | InfoKind::Ovpn | InfoKind::Xfrm | InfoKind::Vti
        ),
        _ => false,
    }
}
