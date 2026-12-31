//! Binary protocol shared by Abyss devices and relays (wire v1).
#![forbid(unsafe_code)]
use rand::{Rng, TryRngCore, rngs::OsRng};
use std::{
    io::{self, ErrorKind::InvalidData},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

pub mod link;
pub mod probe;
pub mod queue;
pub mod stream;
pub mod vless;

pub type Key = [u8; 32];
pub const MAX_PAYLOAD: usize = 2048;
pub const MAX_FRAME_LEN: usize = MAX_PAYLOAD + 35;
pub const PRIMARY: u8 = 1;

pub fn public_key(private: Key) -> Key {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private)).to_bytes()
}

fn malformed() -> io::Error {
    io::Error::new(InvalidData, "invalid Abyss wire message")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Hello(Vec<u8>),
    Welcome(Vec<u8>),
    Send {
        flags: u8,
        lane: u8,
        key: Key,
        payload: Vec<u8>,
    },
    Recv {
        lane: u8,
        key: Key,
        payload: Vec<u8>,
    },
    Ping(u64),
    Pong(u64),
    Close(u8),
    Pad(Vec<u8>),
    PeerGone(Key),
}

impl Frame {
    /// Return exactly one length-prefixed frame.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut b = vec![0, 0];
        match self {
            Self::Hello(p) | Self::Welcome(p) | Self::Pad(p) => {
                let kind = match self {
                    Self::Hello(_) if (128..=768).contains(&p.len()) => 1,
                    Self::Welcome(_) if (64..=768).contains(&p.len()) => 2,
                    Self::Pad(_) if p.len() < MAX_FRAME_LEN => 8,
                    _ => return Err(malformed()),
                };
                b.push(kind);
                b.extend(p);
            }
            Self::Send { lane, key, payload, .. } | Self::Recv { lane, key, payload } => {
                if !(1..=MAX_PAYLOAD).contains(&payload.len()) {
                    return Err(malformed());
                }
                let (kind, flags) = if let Self::Send { flags, .. } = self {
                    (3, *flags)
                } else {
                    (4, 0)
                };
                b.extend_from_slice(&[kind, flags, *lane]);
                b.extend(key);
                b.extend(payload);
            }
            Self::Ping(t) | Self::Pong(t) => {
                b.push(if matches!(self, Self::Ping(_)) { 5 } else { 6 });
                b.extend(t.to_be_bytes());
            }
            Self::Close(code) => b.extend_from_slice(&[7, *code]),
            Self::PeerGone(key) => {
                b.push(9);
                b.extend(key);
            }
        }
        let len = (b.len() - 2) as u16;
        b[..2].copy_from_slice(&len.to_be_bytes());
        Ok(b)
    }

    pub fn decode(b: &[u8]) -> io::Result<Self> {
        if !(3..=MAX_FRAME_LEN + 2).contains(&b.len()) || usize::from(u16::from_be_bytes([b[0], b[1]])) != b.len() - 2 {
            return Err(malformed());
        }
        let body = &b[3..];
        Ok(match b[2] {
            1 if (128..=768).contains(&body.len()) => Self::Hello(body.to_vec()),
            2 if (64..=768).contains(&body.len()) => Self::Welcome(body.to_vec()),
            kind @ (3 | 4) if body.len() >= 35 => {
                let lane = body[1];
                let key = body[2..34].try_into().unwrap();
                let payload = body[34..].to_vec();
                if kind == 3 {
                    Self::Send {
                        flags: body[0],
                        lane,
                        key,
                        payload,
                    }
                } else if body[0] == 0 {
                    Self::Recv { lane, key, payload }
                } else {
                    return Err(malformed());
                }
            }
            kind @ (5 | 6) if body.len() >= 8 => {
                let token = u64::from_be_bytes(body[..8].try_into().unwrap());
                if kind == 5 {
                    Self::Ping(token)
                } else {
                    Self::Pong(token)
                }
            }
            7 if !body.is_empty() => Self::Close(body[0]),
            8 => Self::Pad(body.to_vec()),
            9 if body.len() >= 32 => Self::PeerGone(body[..32].try_into().unwrap()),
            _ => return Err(malformed()),
        })
    }
}

fn put_addr(addr: SocketAddr) -> [u8; 19] {
    let mut b = [0; 19];
    match addr.ip() {
        IpAddr::V4(ip) => {
            b[0] = 4;
            b[1..5].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            b[0] = 6;
            b[1..17].copy_from_slice(&ip.octets());
        }
    }
    b[17..].copy_from_slice(&addr.port().to_be_bytes());
    b
}

fn get_addr(b: &[u8]) -> Option<SocketAddr> {
    let ip = match *b.first()? {
        4 if b.get(5..17)? == [0; 12] => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&b[1..5]).ok()?)),
        6 => {
            let addr = Ipv6Addr::from(<[u8; 16]>::try_from(b.get(1..17)?).ok()?);
            if addr.to_ipv4_mapped().is_some() {
                return None;
            }
            IpAddr::V6(addr)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_be_bytes(b.get(17..19)?.try_into().ok()?)))
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Control {
    Watch {
        req: u32,
    },
    Seen {
        req: u32,
        port: u8,
        addr: SocketAddr,
        seq: u32,
    },
}

impl Control {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(61);
        b.push(1);
        match self {
            Self::Watch { req } => {
                b.push(8);
                b.extend(req.to_be_bytes());
            }
            Self::Seen { req, port, addr, seq } => {
                b.push(9);
                b.extend(req.to_be_bytes());
                b.push(*port);
                b.extend(put_addr(*addr));
                b.extend(seq.to_be_bytes());
            }
        }
        let start = b.len();
        b.resize(start + OsRng.unwrap_err().random_range(0..32), 0);
        OsRng.unwrap_err().fill(&mut b[start..]);
        b
    }
    pub fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() < 6 || b[0] != 1 {
            return Err(malformed());
        }
        let req = u32::from_be_bytes(b[2..6].try_into().unwrap());
        match b[1] {
            8 => Ok(Self::Watch { req }),
            9 if b.len() >= 30 => Ok(Self::Seen {
                req,
                port: b[6],
                addr: get_addr(&b[7..26]).ok_or_else(malformed)?,
                seq: u32::from_be_bytes(b[26..30].try_into().unwrap()),
            }),
            _ => Err(malformed()),
        }
    }
}
