//! Exact interface and gateway hosts only. Never exempt the entire attached subnet.
use guard_core::Network;
use std::{collections::BTreeSet, io, mem::size_of, net::IpAddr, ptr};
use windows_sys::Win32::{
    Foundation::ERROR_BUFFER_OVERFLOW,
    NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    },
    Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS},
};

// SAFETY: address must come from a live GetAdaptersAddresses buffer.
unsafe fn host(address: SOCKET_ADDRESS) -> Option<Network> {
    let p = address.lpSockaddr;
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    if p.is_null() || len < size_of::<u16>() {
        return None;
    }
    let ip = unsafe {
        match p.cast::<u16>().read_unaligned() {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                let raw = p.cast::<SOCKADDR_IN>().read_unaligned();
                IpAddr::V4(raw.sin_addr.S_un.S_addr.to_ne_bytes().into())
            }
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                let raw = p.cast::<SOCKADDR_IN6>().read_unaligned();
                IpAddr::V6(raw.sin6_addr.u.Byte.into())
            }
            _ => return None,
        }
    };
    (!ip.is_unspecified() && !ip.is_loopback()).then(|| Network::from_ip(ip))
}

pub fn discover() -> io::Result<BTreeSet<Network>> {
    let mut bytes = 15_360u32;
    for _ in 0..3 {
        if bytes == 0 || bytes > 16 * 1024 * 1024 {
            break;
        }
        let mut buffer = vec![0u64; (bytes as usize).div_ceil(8)];
        let mut adapter = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: u64 storage provides Windows 8-byte alignment, lives throughout
        // traversal and has at least the advertised size. Only traverse on success.
        unsafe {
            match GetAdaptersAddresses(
                0,
                GAA_FLAG_INCLUDE_GATEWAYS,
                ptr::null(),
                adapter,
                &mut bytes,
            ) {
                ERROR_BUFFER_OVERFLOW => continue,
                0 => (),
                err => return Err(io::Error::from_raw_os_error(err as i32)),
            }
            let mut hosts = BTreeSet::new();
            while let Some(a) = adapter.as_ref() {
                let mut unicast = a.FirstUnicastAddress;
                while let Some(addr) = unicast.as_ref() {
                    hosts.extend(host(addr.Address));
                    unicast = addr.Next;
                }
                let mut gateway = a.FirstGatewayAddress;
                while let Some(addr) = gateway.as_ref() {
                    hosts.extend(host(addr.Address));
                    gateway = addr.Next;
                }
                adapter = a.Next;
            }
            return Ok(hosts);
        }
    }
    Err(io::Error::other(
        "adapter list changed or exceeded size limit",
    ))
}

#[test]
fn adapter_enumeration_returns_only_hosts() {
    assert!(discover().unwrap().iter().all(Network::is_host));
}
