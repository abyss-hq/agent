//! Abyss Exit node and Relay transports. All listeners run in this process.
#![forbid(unsafe_code)]
mod access;
mod client;
mod dns;
mod egress;
mod exits;
pub use abyss_protocol::Traffic;
pub use access::{Access, Accounts, Entry, Route, User};
pub use client::{Carrier, Client};
pub use egress::{Egress, Target};
pub use meow_common::ProxyPacketConn;
mod sites;
use anyhow::{Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
pub use sites::{DomainList, Site};
use x25519_dalek::{PublicKey, StaticSecret};

pub fn new_key() -> [u8; 32] {
    StaticSecret::random().to_bytes()
}
pub fn public_key(private: [u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(PublicKey::from(&StaticSecret::from(private)).as_bytes())
}
/// Accept the usual encodings of an X25519 key. Never include
/// the input or decoder error (which can quote a byte) in diagnostics.
pub fn decode_key(s: &str) -> Result<[u8; 32]> {
    let encoded = s.trim();
    let mut key = [0; 32];
    let valid = match encoded.len() {
        43 => URL_SAFE_NO_PAD.decode_slice(encoded, &mut key).ok() == Some(key.len()),
        44 => STANDARD.decode_slice(encoded, &mut key).ok() == Some(key.len()),
        64 => hex::decode_to_slice(encoded, &mut key).is_ok(),
        _ => false,
    };
    ensure!(valid, "expected 32-byte key");
    Ok(key)
}
fn decode_short(s: &str) -> Result<[u8; 8]> {
    ensure!(s.len() <= 16 && s.len().is_multiple_of(2), "invalid short id length");
    let mut out = [0; 8];
    hex::decode_to_slice(s, &mut out[..s.len() / 2])?;
    Ok(out)
}
mod resume;
mod server;
mod udp;
pub use server::{EdgeHandler, Listener, Reality, RelayHandler, Server, Stream};
mod http2;
mod websocket;
pub use http2::Transport;

mod hysteria;
pub use hysteria::Hysteria;
