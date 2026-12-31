//! Node API v1. The JSON schemas, OpenAPI document and wire examples are
//! shipped in protocol/v1. Decode untrusted data through the checked methods.
#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::ser::{Serialize, SerializeMap, Serializer};

fn is_zero(value: &u64) -> bool {
    *value == 0
}
fn is_false(value: &bool) -> bool {
    !*value
}

include!(concat!(env!("OUT_DIR"), "/types.rs"));

// A rule with no remaining names still needs one list key on disk. Omitting
// an explicitly empty devices list would widen the rule to every device.
impl Serialize for SiteRule {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("to", &self.to)?;
        if !self.names.is_empty() || self.exact.is_empty() && self.lists.is_empty() {
            m.serialize_entry("names", &self.names)?;
        }
        if !self.exact.is_empty() {
            m.serialize_entry("exact", &self.exact)?;
        }
        if !self.lists.is_empty() {
            m.serialize_entry("lists", &self.lists)?;
        }
        if let Some(devices) = &self.devices {
            m.serialize_entry("devices", devices)?;
        }
        m.end()
    }
}

impl std::ops::AddAssign for Traffic {
    fn add_assign(&mut self, other: Self) {
        self.up += other.up;
        self.down += other.down;
    }
}

impl SnapshotNode {
    pub fn primary_forward(&self) -> Option<&Forward> {
        self.forward.as_ref().and_then(Option::as_ref)
    }

    pub fn roles(&self) -> &[String] {
        if self.role.is_empty() {
            &self.roles
        } else {
            std::slice::from_ref(&self.role)
        }
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles().iter().any(|item| item == role)
    }
}

impl Snapshot {
    pub fn users_in_force(&self) -> &[User] {
        if self.protected_users.is_empty() {
            &self.users
        } else {
            &self.protected_users
        }
    }
}

/// A key or token in base64url without padding, as in every v1 document.
pub fn bytes32(s: &str) -> Result<[u8; 32], Error> {
    let bytes = URL_SAFE_NO_PAD.decode(s).ok();
    bytes.and_then(|v| v.try_into().ok()).ok_or(Error::Schema("Bytes32"))
}

pub mod links;
mod schema;
mod snapshot;
pub use schema::{Error, valid_dns_name};

mod map_json;
mod maps;
pub use maps::{MapIdentity, MapOmissions, VerifiedMap};
