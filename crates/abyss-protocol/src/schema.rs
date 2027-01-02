use jsonschema::{Resource, Validator};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::OnceLock};
use uuid::Uuid;

use crate::*;

/// These errors can reach logs. Never include a value, a map, a link or credentials.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Error {
    #[error("malformed node API JSON")]
    Json,
    #[error("invalid {0} document")]
    Schema(&'static str),
    #[error("inconsistent {0}")]
    Invalid(&'static str),
    #[error("the map signature is invalid")]
    Signature,
    #[error("the map is for a different network")]
    Network,
    #[error("the map is for a different device")]
    Device,
    #[error("the map was issued too far ahead of the local clock")]
    Ahead,
    #[error("the map is older than the map in force")]
    Older,
    #[error("the map has expired")]
    Expired,
    #[error("the map is valid for more than 30 days")]
    TooLong,
}

fn host_port(s: &str) -> bool {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return addr.port() != 0;
    }
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    valid_dns_name(host) && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Lowercase host names accepted by the Node API's DnsName schema.
pub fn valid_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.starts_with(|c: char| c.is_ascii_lowercase()))
        && host.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn uuid(s: &str) -> bool {
    let Ok(id) = Uuid::parse_str(s) else {
        return false;
    };
    s.len() == 36
        && (id.is_nil()
            || id.is_max()
            || (id.get_variant() == uuid::Variant::RFC4122 && (1..=8).contains(&id.get_version_num())))
}

macro_rules! documents {
    ($($file:literal),+) => {
        [$(($file, include_str!(concat!("../../../protocol/v1/", $file, ".schema.json")))),+]
    }
}

fn compile(schema: &str, definition: &str) -> Validator {
    // No network or filesystem resolver. Only bundled, compile-time documents
    // can be referenced here. The URI is the base for their relative $refs.
    const BASE: &str = "https://protocol.invalid/v1/";
    let mut options = jsonschema::options()
        .should_validate_formats(true)
        .with_format("host-port", host_port)
        .with_format("uuid", uuid);
    for (name, source) in documents!("common", "config", "device", "map", "report", "enroll", "links") {
        options = options.with_resource(
            format!("{BASE}{name}.schema.json"),
            Resource::from_contents(serde_json::from_str(source).expect("bundled schema JSON")),
        );
    }
    options
        .build(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": format!("{BASE}{schema}.schema.json#/$defs/{definition}")
        }))
        .expect("bundled API definitions must compile")
}

macro_rules! document {
    ($ty:ident, $schema:literal, $def:literal $(, $check:ident)?) => {
        impl $ty {
            fn validator() -> &'static Validator {
                static VALIDATOR: OnceLock<Validator> = OnceLock::new();
                VALIDATOR.get_or_init(|| compile($schema, $def))
            }

            pub(crate) fn from_value(doc: Value) -> Result<Self, Error> {
                if !Self::validator().is_valid(&doc) {
                    return Err(Error::Schema($def));
                }
                let out: Self = serde_json::from_value(doc).map_err(|_| Error::Schema($def))?;
                $(out.$check()?;)?
                Ok(out)
            }

            /// Check the original document, including the presence of required nullable keys.
            pub fn decode(raw: &[u8]) -> Result<Self, Error> {
                let doc = match $schema {
                    "map" => crate::map_json::parse(raw)?,
                    _ => serde_json::from_slice(raw).map_err(|_| Error::Json)?,
                };
                Self::from_value(doc)
            }

            pub fn validate(&self) -> Result<(), Error> {
                let doc = serde_json::to_value(self).map_err(|_| Error::Json)?;
                if !Self::validator().is_valid(&doc) {
                    return Err(Error::Schema($def));
                }
                $(self.$check()?;)?
                Ok(())
            }

            pub fn encode(&self) -> Result<Vec<u8>, Error> {
                self.validate()?;
                serde_json::to_vec(self).map_err(|_| Error::Json)
            }
        }
    };
}

document!(Snapshot, "config", "NodeConfigSnapshot", check_consistency);
document!(Report, "report", "NodeReport");
document!(EnrollRequest, "enroll", "NodeEnrollRequest");
document!(EnrollResponse, "enroll", "NodeEnrollResponse");
document!(DeviceCodeRequest, "enroll", "NodeDeviceCodeRequest");
document!(DeviceCodeResponse, "enroll", "NodeDeviceCodeResponse");
document!(DeviceTokenRequest, "enroll", "NodeDeviceTokenRequest");
document!(DeviceTokenResponse, "enroll", "NodeDeviceTokenResponse");
document!(NodeDeviceError, "enroll", "NodeDeviceError");
document!(DeviceMeshRequest, "device", "DeviceMeshRequest");
document!(DeviceJoinCodeRequest, "device", "DeviceJoinCodeRequest");
document!(DeviceJoinCode, "device", "DeviceJoinCode");
document!(DeviceEnrollRequest, "device", "DeviceEnrollRequest");
document!(DeviceEnrolled, "device", "DeviceEnrolled");
document!(DeviceCallRequest, "device", "DeviceCallRequest");
document!(DeviceChallengeRequest, "device", "DeviceChallengeRequest");
document!(DeviceCalls, "device", "DeviceCalls");
document!(DeviceReport, "device", "DeviceReport");
document!(DeviceMapAnswer, "map", "DeviceMapAnswer");
document!(DeviceMap, "map", "DeviceMap");
document!(DeviceGone, "map", "DeviceGone");
document!(DeviceMapPeer, "map", "DeviceMapPeer");
document!(DeviceMapRelay, "map", "DeviceMapRelay");
document!(LinkRequest, "links", "LinkRequest");
document!(LinkAnswer, "links", "LinkAnswer");

pub(crate) fn valid_rule(text: &str) -> bool {
    static RULE: OnceLock<Validator> = OnceLock::new();
    let rule = RULE.get_or_init(|| compile("common", "PortRule"));
    if !rule.is_valid(&Value::String(text.into())) {
        return false;
    }
    let ports = text.split_once(':').map_or(text, |(_, ports)| ports);
    if ports == "*" {
        return true;
    }
    let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
    matches!((first.parse::<u16>(), last.parse::<u16>()), (Ok(lo), Ok(hi)) if lo <= hi)
}
