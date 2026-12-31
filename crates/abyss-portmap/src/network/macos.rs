//! Read-only SystemConfiguration subscription. Keep the CF objects and the
//! run loop on the same thread. The last receiver dropping ends the loop.
use super::{Network, publish};
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType, ToVoid},
    dictionary::CFDictionary,
    runloop::CFRunLoop,
    string::CFString,
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, UdpSocket},
    os::fd::AsRawFd,
    time::Duration,
};
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext};
use tokio::sync::watch;

const V4: &str = "State:/Network/Global/IPv4";
const V6: &str = "State:/Network/Global/IPv6";

/// macOS can detach an address while the card itself is still running.
/// netdev does not expose the detached bit or a failed flags query.
pub fn usable_ipv6(interface: &str, address: Ipv6Addr) -> bool {
    if interface.is_empty() || interface.len() >= libc::IFNAMSIZ || interface.as_bytes().contains(&0) {
        return false;
    }
    let Ok(socket) = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) else {
        return false;
    };
    // SAFETY: the kernel's in6_ifreq is plain C data. Both the interface
    // name and the unused bytes of the address must be zero-padded.
    let mut req: libc::in6_ifreq = unsafe { std::mem::zeroed() };
    for (out, byte) in req.ifr_name.iter_mut().zip(interface.bytes()) {
        *out = byte as libc::c_char;
    }
    req.ifr_ifru.ifru_addr.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
    req.ifr_ifru.ifru_addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    req.ifr_ifru.ifru_addr.sin6_addr.s6_addr = address.octets();
    const UNUSABLE: libc::c_int =
        libc::IN6_IFF_TENTATIVE | libc::IN6_IFF_DUPLICATED | libc::IN6_IFF_DETACHED | libc::IN6_IFF_DEPRECATED;
    // SAFETY: this read-only ioctl takes an in6_ifreq for a live IPv6 fd.
    // Only success changes the active union field from address to flags.
    unsafe {
        libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFAFLAG_IN6, &mut req) == 0
            && req.ifr_ifru.ifru_flags6 & UNUSABLE == 0
    }
}

pub(super) struct Primary {
    pub interface: String,
    pub router: Option<Ipv4Addr>,
    pub ipv6: Option<String>,
}

fn string(dict: &CFDictionary, key: &str) -> Option<String> {
    let key = CFString::new(key);
    let item = dict.find(key.to_void())?;
    // SAFETY: the store returns a CFPropertyList, whose dictionary values are
    // CF objects. The dictionary is alive until wrap_under_get_rule retains
    // the value. Check its dynamic type before reading a string.
    let value = unsafe { CFType::wrap_under_get_rule(*item) };
    value.downcast_into::<CFString>().map(|v| v.to_string())
}

pub(super) fn primary() -> Option<Primary> {
    let store = SCDynamicStoreBuilder::new("Abyss network snapshot").build()?;
    let v4 = store.get(V4).and_then(|p| p.downcast_into::<CFDictionary>());
    let ipv6 = store
        .get(V6)
        .and_then(|p| p.downcast_into::<CFDictionary>())
        .and_then(|v| string(&v, "PrimaryInterface"));
    let interface = v4
        .as_ref()
        .and_then(|v| string(v, "PrimaryInterface"))
        .or_else(|| ipv6.clone())?;
    let router = v4
        .as_ref()
        .and_then(|v| string(v, "Router"))
        .and_then(|r| r.parse().ok());
    Some(Primary {
        interface,
        router,
        ipv6,
    })
}

fn changed(_: SCDynamicStore, _: CFArray<CFString>, tx: &mut watch::Sender<Network>) {
    publish(tx, Network::current());
}

pub(super) fn subscribe(tx: watch::Sender<Network>) {
    let _ = std::thread::Builder::new().name("abyss-network".into()).spawn(move || {
        let handler = SCDynamicStoreCallBackContext {
            callout: changed,
            info: tx.clone(),
        };
        let Some(store) = SCDynamicStoreBuilder::new("Abyss Mesh network")
            .callback_context(handler)
            .build()
        else {
            return;
        };
        let keys = CFArray::from_CFTypes(&[CFString::from(V4), CFString::from(V6)]);
        let patterns = CFArray::from_CFTypes(&[CFString::from("State:/Network/Interface/[^/]+/IPv[46]")]);
        if !store.set_notification_keys(&keys, &patterns) {
            return;
        }
        let Some(source) = store.create_run_loop_source() else {
            return;
        };
        let runloop = CFRunLoop::get_current();
        let mode = CFString::from("AbyssMeshNetworkChanges");
        runloop.add_source(&source, mode.as_concrete_TypeRef());
        publish(&tx, Network::current());
        while !tx.is_closed() {
            CFRunLoop::run_in_mode(mode.as_concrete_TypeRef(), Duration::from_secs(1), true);
        }
        runloop.remove_source(&source, mode.as_concrete_TypeRef());
    });
}
