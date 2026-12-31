//! Host-independent Mesh data plane. A peer owns one AWG session shared by
//! all its paths. The owner serializes requests, including duplicate replies
//! arriving over different lanes.
#![forbid(unsafe_code)]
pub mod acl;
pub mod paths;

use abyss_wire::{
    Key, MAX_PAYLOAD,
    probe::{Keys, Window},
};
use acl::{Filter, Rule};
use anyhow::{Result, anyhow, ensure};
use awgtun::{
    amnezia::Amnezia3Config,
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

pub const MTU: usize = 1280;
/// WireGuard issues a fresh initiation after this interval.
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, PartialEq, Eq)]
pub struct AwgConfig(Amnezia3Config);
impl AwgConfig {
    /// Validated UAPI settings, using only fields carried by a signed Mesh map.
    pub fn parse(settings: &str) -> Result<Self> {
        let mut c = Amnezia3Config::parse(settings).map_err(|_| anyhow!("invalid AmneziaWG parameters"))?;
        c.mtu = MTU as u32;
        ensure!(
            c.header_protection_key.is_some() && !c.random_trailers && c.content_padding_addition.is_none(),
            "invalid Mesh header settings"
        );
        let padding = c.paddings;
        ensure!(
            [padding.s1, padding.s2, padding.s3, padding.s4]
                .iter()
                .all(|s| (12..=64).contains(s)),
            "invalid Mesh packet prefix"
        );
        let sizes = [148 + padding.s1, 92 + padding.s2, 64 + padding.s3];
        for (i, s) in sizes.iter().enumerate() {
            ensure!(
                !sizes[..i].contains(s) && !s.checked_sub(padding.s4 + 32).is_some_and(|n| n % 16 == 0),
                "ambiguous Mesh packet sizes"
            );
        }
        ensure!(
            c.junk.count <= 10
                && c.junk.max_size <= MTU as u16
                && c.init_packets.active_chains().all(|i| i.encoded_len_for_init() <= MTU),
            "invalid Mesh preamble length"
        );
        Ok(Self(c))
    }
    pub fn s4(&self) -> usize {
        self.0.paddings.s4.into()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Output {
    /// Preamble traffic must never go to a relay.
    Preamble(Vec<u8>),
    Network(Vec<u8>),
    Tunnel(Vec<u8>),
}

#[derive(Clone, Copy, Debug)]
pub struct Traffic {
    pub last_handshake: Option<Duration>,
    pub last_rx: Option<Duration>,
    pub sent: usize,
    pub received: usize,
}

pub struct Peer {
    ipv4: Ipv4Addr,
    tunnel: Tunn,
    last_rx: Option<Instant>,
    sent: usize,
    received: usize,
    last_tx: Option<Instant>,
    session_hint: Option<(Instant, paths::Path)>,
    last_init: Option<Instant>,
    /// When to repeat our own unanswered initiation.
    retry: Option<Instant>,
    init_len: usize,
    response_len: usize,
    cookie_len: usize,
    data_prefix: usize,
    filter: Filter,
    pub probes: Keys,
    pub replay: Window,
    pub paths: paths::Paths,
}
impl Peer {
    pub fn new(
        private: Key,
        local: Ipv4Addr,
        remote: Key,
        ipv4: Ipv4Addr,
        config: &AwgConfig,
        rules: Vec<Rule>,
    ) -> Result<Self> {
        Self::with_pools(private, local, remote, ipv4, config, rules, acl::Pools::default())
    }
    pub fn with_pools(
        private: Key,
        local: Ipv4Addr,
        remote: Key,
        ipv4: Ipv4Addr,
        config: &AwgConfig,
        rules: Vec<Rule>,
        pools: acl::Pools,
    ) -> Result<Self> {
        ensure!(local != ipv4, "Mesh peer has local address");
        let probes = Keys::new(private, remote)?;
        let index = rand::random::<u32>() >> 8;
        let tunnel = Tunn::new_with_amnezia3(
            StaticSecret::from(private),
            PublicKey::from(remote),
            None,
            None,
            index,
            None,
            config.0.clone(),
        )
        .map_err(|_| anyhow!("cannot initialize AWG peer"))?;
        Ok(Self {
            ipv4,
            tunnel,
            last_rx: None,
            sent: 0,
            received: 0,
            last_tx: None,
            session_hint: None,
            last_init: None,
            retry: None,
            init_len: usize::from(config.0.paddings.s1) + 148,
            response_len: usize::from(config.0.paddings.s2) + 92,
            cookie_len: usize::from(config.0.paddings.s3) + 64,
            data_prefix: config.s4(),
            filter: Filter::with_pools(local, ipv4, rules, pools),
            probes,
            replay: Window::default(),
            paths: paths::Paths::default(),
        })
    }
    pub fn traffic(&self, now: Instant) -> Traffic {
        Traffic {
            last_handshake: self.tunnel.time_since_last_handshake(),
            sent: self.sent,
            received: self.received,
            last_rx: self.rx_age(now),
        }
    }
    pub fn rx_age(&self, now: Instant) -> Option<Duration> {
        self.last_rx.map(|at| now.saturating_duration_since(at))
    }
    pub fn ipv4(&self) -> Ipv4Addr {
        self.ipv4
    }
    pub fn may_disclose_address(&self, now: Instant) -> bool {
        self.filter.accepts_any()
            || self
                .last_tx
                .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(60))
    }
    pub fn filter_stats(&self) -> acl::FilterStats {
        self.filter.stats()
    }
    pub fn set_rules(&mut self, rules: Vec<Rule>) {
        self.filter.set(rules);
    }
    /// Rebind the overlay after the device retires the old address's flow
    /// table. Neither endpoint's transport keys nor its public paths change.
    pub fn set_addresses(&mut self, local: Ipv4Addr, remote: Ipv4Addr) {
        self.ipv4 = remote;
        self.filter.set_addresses(local, remote);
        self.last_tx = None;
    }
    fn network(&mut self, packet: &[u8], now: Instant, out: &mut Vec<Output>) {
        // Count the whole batch that the peer sends, including the preamble
        // that a Relay can later strip.
        while let Some(extra) = self.tunnel.poll_outgoing_packet() {
            self.sent = self.sent.saturating_add(extra.len());
            out.push(Output::Preamble(extra));
        }
        if packet.len() != self.cookie_len {
            self.sent = self.sent.saturating_add(packet.len());
        }
        if packet.len() == self.init_len {
            let jitter = Duration::from_millis(rand::random_range(0..334));
            self.retry = Some(now + REKEY_TIMEOUT + jitter);
        }
        out.push(Output::Network(packet.to_vec()));
    }
    fn received(&mut self, now: Instant, bytes: usize) {
        self.last_rx = Some(now);
        self.received = self.received.saturating_add(bytes);
    }
    pub fn send(&mut self, packet: &[u8], now: Instant) -> Vec<Output> {
        if packet.len() > MTU || !self.filter.outgoing(packet, now) {
            return vec![];
        }
        self.last_tx = Some(now);
        self.paths.data(now);
        // awgtun takes the plaintext exactly as supplied. v1 AWG data
        // packets are padded to the next 16-byte boundary before sealing.
        let mut data = [0; MTU];
        data[..packet.len()].copy_from_slice(packet);
        let mut buf = [0; MAX_PAYLOAD];
        let mut out = vec![];
        if let TunnResult::WriteToNetwork(b) = self
            .tunnel
            .encapsulate(&data[..packet.len().next_multiple_of(16)], &mut buf)
        {
            self.network(b, now, &mut out);
        }
        out
    }
    /// Only an unanswered local initiation can be retried on another lane.
    pub fn awaiting_handshake(&self) -> bool {
        self.retry.is_some()
    }
    pub fn receive(&mut self, src: Option<IpAddr>, packet: &[u8], now: Instant) -> Vec<Output> {
        if packet.is_empty() || packet.len() > MAX_PAYLOAD {
            return vec![];
        }
        let mut out = vec![];
        let mut buf = [0; MAX_PAYLOAD];
        if packet.len() == self.init_len {
            self.last_init = Some(now);
        }
        let mut input = packet;
        loop {
            match self.tunnel.decapsulate(src, input, &mut buf) {
                TunnResult::WriteToNetwork(data) => {
                    // A verified handshake counts as a receive even on a
                    // one-way flow. Exclude cookies and queue drains.
                    if input.len() == self.init_len && data.len() == self.response_len {
                        self.received(now, 148);
                    } else if input.len() == self.response_len && data.len() == self.data_prefix + 32 {
                        self.retry = None;
                        self.received(now, 92);
                    }
                    self.network(data, now, &mut out);
                    // Flush the queue of protected packets after the
                    // handshake. No packet is replayed to another peer.
                    input = &[];
                }
                TunnResult::WriteToTunnelV4(data, source) => {
                    self.retry = None;
                    self.received(now, input.len().saturating_sub(self.data_prefix));
                    if data.len() <= MTU && source == self.ipv4 && self.filter.incoming(data, now) {
                        self.paths.data(now);
                        out.push(Output::Tunnel(data.to_vec()));
                    }
                    break;
                }
                // The receive counter includes authenticated keepalives
                // and the 32-byte WireGuard overhead, excluding the AWG prefix.
                TunnResult::Done | TunnResult::WriteToTunnelV6(..)
                    if input.len() >= self.data_prefix + 32 && input.len() != self.cookie_len =>
                {
                    self.retry = None;
                    self.received(now, input.len() - self.data_prefix);
                    break;
                }
                // AWG errors, malformed traffic and unassigned families
                // must not become errors for the whole network.
                _ => break,
            }
        }
        out
    }
    /// A peer may still be using a session from before a restart here.
    /// On UDP wait for a verified round trip before acting on this hint.
    pub fn session_hint(&mut self, path: paths::Path, now: Instant) {
        if self.session_hint.is_none()
            && (matches!(path, paths::Path::Relay(_)) || self.paths.answered(path))
            && self.tunnel.time_since_last_handshake().is_none()
        {
            self.session_hint = Some((now, path));
        }
    }
    pub fn tick(&mut self, now: Instant) -> Vec<Output> {
        let mut buf = [0; MAX_PAYLOAD];
        let mut out = vec![];
        match self.tunnel.update_timers(&mut buf) {
            TunnResult::WriteToNetwork(data) => self.network(data, now, &mut out),
            // It gave up. Only new traffic starts another attempt.
            TunnResult::Err(_) => self.retry = None,
            _ => {}
        }
        // awgtun repeats its initiation, but forgets it once it has answered
        // one of the other side. If both answers of a crossed handshake are
        // lost, nobody would try again.
        if out.is_empty() && self.retry.is_some_and(|at| now >= at) {
            self.retry = None;
            if let TunnResult::WriteToNetwork(data) = self.tunnel.format_handshake_initiation(&mut buf, false) {
                self.network(data, now, &mut out);
            }
        }
        // Give the other side a chance to initiate. Simultaneous handshakes
        // can otherwise leave both peers waiting for the next rekey timeout.
        if let Some((at, path)) = self.session_hint
            && now.saturating_duration_since(at) >= Duration::from_millis(100)
        {
            self.session_hint = None;
            if out.is_empty()
                && self.tunnel.time_since_last_handshake().is_none()
                && self
                    .last_init
                    .is_none_or(|t| now.saturating_duration_since(t) >= REKEY_TIMEOUT)
                && let TunnResult::WriteToNetwork(data) = self.tunnel.format_handshake_initiation(&mut buf, false)
            {
                self.paths.select_for_greeting(path, now);
                self.network(data, now, &mut out);
            }
        }
        out
    }
}
