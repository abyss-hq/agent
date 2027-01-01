//! Sockets and interfaces. Routes and addresses have safe crates.
use std::{io, os::windows::io::AsRawSocket, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::ERROR_SUCCESS,
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToIndex, GetIfEntry2,
            GetIpInterfaceEntry, IF_TYPE_PROP_VIRTUAL, IF_TYPE_TUNNEL, InitializeIpInterfaceEntry, MIB_IF_ROW2,
            MIB_IPINTERFACE_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SIO_UDP_CONNRESET, SOCKET,
        WSAGetLastError, WSAIoctl, setsockopt,
    },
};

/// An error code that windows-sys lacks: an expired TTL, like an unreachable port.
const SIO_UDP_NETRESET: u32 = 0x9800_000F;

fn check(code: i32) -> io::Result<()> {
    if code != 0 {
        // SAFETY: reads the last error of this thread.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

/// Send through this interface whatever the routes say. Replies to a packet
/// that came in elsewhere are not affected by a connection's own address.
pub fn bind_interface(socket: &impl AsRawSocket, index: u32, ipv6: bool) -> io::Result<()> {
    // Only the older option expects the index in network byte order.
    let (level, name, value) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    };
    // SAFETY: the caller keeps the socket open, and the value has the size that the call is told.
    check(unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            name,
            (&raw const value).cast(),
            size_of_val(&value) as i32,
        )
    })
}

/// By default one peer that is gone makes the next `recv` on a shared UDP
/// socket fail.
pub fn ignore_unreachable(socket: &impl AsRawSocket) -> io::Result<()> {
    for code in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
        let off = 0_u32;
        let mut size = 0;
        // SAFETY: the caller keeps the socket open, and the value has the size that the call is told.
        check(unsafe {
            WSAIoctl(
                socket.as_raw_socket() as SOCKET,
                code,
                (&raw const off).cast(),
                size_of_val(&off) as u32,
                null_mut(),
                0,
                &mut size,
                null_mut(),
                None,
            )
        })?;
    }
    Ok(())
}

/// The system adds this to the metric of each route through the interface.
/// There is none for an interface without a connection.
pub fn metric(index: u32, ipv6: bool) -> Option<u32> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: the row is valid for both calls.
    let code = unsafe {
        InitializeIpInterfaceEntry(&mut row);
        row.Family = if ipv6 { AF_INET6 } else { AF_INET };
        row.InterfaceIndex = index;
        GetIpInterfaceEntry(&mut row)
    };
    (code == ERROR_SUCCESS && row.Connected).then_some(row.Metric)
}

fn interface(index: u32) -> Option<MIB_IF_ROW2> {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: the row is valid for the call.
    (unsafe { GetIfEntry2(&mut row) } == ERROR_SUCCESS).then_some(row)
}

/// Whether the interface belongs to hardware that a cable or a radio connects.
pub fn is_physical(index: u32) -> bool {
    /// The third bit of the flags.
    const CONNECTOR_PRESENT: u8 = 1 << 2;
    interface(index).is_some_and(|row| row.InterfaceAndOperStatusFlags._bitfield & CONNECTOR_PRESENT != 0)
}

/// The name of the interface, if it belongs to a VPN. PPP does not count: an
/// ordinary connection to a provider can use it.
pub fn tunnel(index: u32) -> Option<String> {
    let row = interface(index)?;
    let text = |text: &[u16]| String::from_utf16_lossy(text.split(|unit| *unit == 0).next().unwrap_or_default());
    // An older driver of OpenVPN and others calls itself a network card.
    let vpn = matches!(row.Type, IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL) || text(&row.Description).starts_with("TAP-");
    vpn.then(|| text(&row.Alias))
}

/// The index of the interface that people see under this name.
pub fn index(name: &str) -> io::Result<u32> {
    let (text, mut luid, mut index) = (crate::wide(name), NET_LUID_LH::default(), 0);
    // SAFETY: the name ends with a zero, and both results are valid for the calls.
    let code = unsafe {
        match ConvertInterfaceAliasToLuid(text.as_ptr(), &mut luid) {
            ERROR_SUCCESS => ConvertInterfaceLuidToIndex(&luid, &mut index),
            code => code,
        }
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(index)
}

/// The identity of an interface for firewall rules. An index can be reused.
pub fn luid(index: u32) -> io::Result<u64> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: the result is valid for the call, and all members of the union have its size.
    unsafe {
        let code = ConvertInterfaceIndexToLuid(index, &mut luid);
        if code != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(luid.Value)
    }
}
