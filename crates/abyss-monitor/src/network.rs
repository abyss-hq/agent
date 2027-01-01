//! Bytes on the way out of the machine. Tunnels, bridges and virtual pairs
//! carry the same bytes a second time and are left out.
use std::{collections::HashMap, fs};
use sysinfo::Networks;

pub(crate) struct Interfaces {
    networks: Option<Networks>,
    counted: Counters,
}

impl Interfaces {
    pub(crate) fn new() -> Self {
        let mut interfaces = Self {
            networks: Networks::new().ok(),
            counted: Counters::default(),
        };
        interfaces.passed();
        interfaces
    }

    /// Received and sent since the last call. None without an interface that
    /// leads outside.
    pub(crate) fn passed(&mut self) -> Option<(u64, u64)> {
        let networks = self.networks.as_mut()?;
        networks.refresh(true);
        let all = || {
            networks
                .iter()
                .filter_map(|(name, data)| Some((name.to_str()?, data.total_received(), data.total_transmitted())))
        };
        let mut outside: Vec<_> = all().filter(|(name, ..)| physical(name)).collect();
        if outside.is_empty() {
            let routes = fs::read_to_string("/proc/net/route").unwrap_or_default();
            let name = default_interface(&routes)?;
            outside = all().filter(|(other, ..)| *other == name).collect();
        }
        (!outside.is_empty()).then(|| self.counted.advance(outside))
    }
}

/// On Linux a device stands behind an interface. On a Mac Ethernet and Wi-Fi
/// are `en0`, `en1` and so on. Windows knows its hardware.
fn physical(name: &str) -> bool {
    if cfg!(target_os = "macos") {
        return name.starts_with("en");
    }
    #[cfg(windows)]
    return abyss_win::net::index(name).is_ok_and(abyss_win::net::is_physical);
    #[cfg(not(windows))]
    std::path::Path::new("/sys/class/net")
        .join(name)
        .join("device")
        .exists()
}

/// The interface of the default route in `/proc/net/route`. In a container no
/// interface has a device, and this one leads to the host.
pub fn default_interface(routes: &str) -> Option<&str> {
    routes.lines().skip(1).find_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let (name, destination, mask) = (fields.next()?, fields.next()?, fields.nth(5)?);
        (destination == "00000000" && mask == "00000000").then_some(name)
    })
}

/// The totals of each interface at the last look.
#[derive(Default)]
pub struct Counters(HashMap<String, (u64, u64)>);

impl Counters {
    /// The bytes since the last look at `(name, received, sent)`. A new
    /// interface counts from now on, for nobody knows when its bytes went. One
    /// that starts over at zero counts with what it has since then.
    pub fn advance<'a>(&mut self, totals: impl IntoIterator<Item = (&'a str, u64, u64)>) -> (u64, u64) {
        let now: HashMap<_, _> = totals
            .into_iter()
            .map(|(name, received, sent)| (name.to_owned(), (received, sent)))
            .collect();
        let since = |new: u64, old: u64| new.checked_sub(old).unwrap_or(new);
        let passed = now
            .iter()
            .filter_map(|(name, new)| Some((new, self.0.get(name)?)))
            .fold((0u64, 0u64), |sum, (new, old)| {
                (
                    sum.0.saturating_add(since(new.0, old.0)),
                    sum.1.saturating_add(since(new.1, old.1)),
                )
            });
        self.0 = now;
        passed
    }
}
