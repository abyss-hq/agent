//! Hosts files and the domain-only subset of ad blocker lists. Exceptions
//! apply only to the list that contains them, never to other network rules.
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

fn matches(name: &str, exact: &HashSet<String>, names: &HashSet<String>) -> bool {
    exact.contains(name)
        || std::iter::successors(Some(name), |part| part.split_once('.').map(|(_, tail)| tail))
            .any(|part| names.contains(part))
}

#[derive(Default, Clone, PartialEq, Eq)]
pub struct Site {
    pub refuse: bool,
    pub names: HashSet<String>,
    pub exact: HashSet<String>,
    pub devices: Option<HashSet<String>>,
    pub lists: Vec<Arc<DomainList>>,
}
impl Site {
    pub(crate) fn applies(&self, device: &str, name: &str) -> bool {
        self.devices.as_ref().is_none_or(|set| set.contains(device))
            && (matches(name, &self.exact, &self.names) || self.lists.iter().any(|l| l.matches(name)))
    }
}

// Keep each downloaded name once. A suffix entry subsumes its exact
// spelling, which matters when checking whether a new list shrank.
#[derive(Default, PartialEq, Eq)]
struct Domains(HashMap<String, bool>);
impl Domains {
    fn insert(&mut self, raw: &str, tree: bool) {
        let name = raw.to_ascii_lowercase();
        if abyss_protocol::valid_dns_name(&name) {
            *self.0.entry(name).or_default() |= tree;
        }
    }

    fn matches(&self, name: &str) -> bool {
        std::iter::successors(Some(name), |part| part.split_once('.').map(|(_, tail)| tail))
            .enumerate()
            .any(|(i, part)| self.0.get(part).is_some_and(|tree| i == 0 || *tree))
    }
}

#[derive(Default, PartialEq, Eq)]
pub struct DomainList {
    names: Domains,
    except: Domains,
}
impl DomainList {
    pub const MAX_BYTES: usize = 32 << 20;

    /// Validate a downloaded replacement before committing it to the cache.
    /// Error codes match Node API v1 BlockListProblem.
    pub fn parse_update(raw: &[u8], previous_names: u64) -> Result<Self, &'static str> {
        if raw.len() > Self::MAX_BYTES {
            return Err("too_large");
        }
        let list = Self::parse(&String::from_utf8_lossy(raw));
        if list.is_empty() {
            return Err("empty");
        }
        if 2 * (list.len() as u64) < previous_names {
            return Err("shrunk");
        }
        Ok(list)
    }

    pub fn parse(text: &str) -> Self {
        let mut out = Self::default();
        for raw in text.lines().map(str::trim) {
            if raw.starts_with(['!', '#', '[']) || raw.is_empty() {
                continue;
            }
            let (rule, exception) = raw.strip_prefix("@@").map_or((raw, false), |s| (s, true));
            if let Some(rule) = rule.strip_prefix('|') {
                let (name, tree) = rule.strip_prefix('|').map_or((rule, false), |s| (s, true));
                let name = name.strip_suffix('|').unwrap_or(name);
                let dest = if exception { &mut out.except } else { &mut out.names };
                dest.insert(name.strip_suffix('^').unwrap_or(name), tree);
                continue;
            }
            // Only a separate field starts a hosts comment. A literal ##
            // inside a rule denotes a cosmetic filter, never a site block.
            let mut fields = raw.split_whitespace().take_while(|x| !x.starts_with('#'));
            let Some(first) = fields.next() else { continue };
            if let Ok(ip) = first.parse::<IpAddr>() {
                if ip.is_loopback() || ip.is_unspecified() {
                    for host in fields {
                        out.names.insert(host, false);
                    }
                }
            } else if fields.next().is_none() {
                out.names.insert(first, false);
            }
        }
        out
    }
    pub fn len(&self) -> usize {
        self.names.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.names.0.is_empty()
    }
    fn matches(&self, name: &str) -> bool {
        self.names.matches(name) && !self.except.matches(name)
    }
}
