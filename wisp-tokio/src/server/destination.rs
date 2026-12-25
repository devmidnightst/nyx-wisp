//! Resolving CONNECT destinations, and refusing the ones that would let a client reach the
//! server's own machine or private network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::sync::OwnedSemaphorePermit;
use wisp_core::CloseReason;

/// Resolves `hostname` and returns the addresses a stream may connect to.
///
/// The filter runs on the resolved addresses, and callers connect to exactly those, so a public
/// hostname that points at a private address does not get around it.
pub(super) async fn resolve(
    hostname: String,
    port: u16,
    allow_private: bool,
    permit: &Arc<OwnedSemaphorePermit>,
) -> Result<Vec<SocketAddr>, CloseReason> {
    let mut addrs: Vec<SocketAddr> = match hostname.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => {
            // a lookup runs on the blocking pool and cannot be cancelled. holding the permit until
            // it is really over keeps a client from piling up lookups by closing streams early
            let permit = permit.clone();
            let lookup = tokio::spawn(async move {
                let result = tokio::net::lookup_host((hostname.as_str(), port)).await.map(Vec::from_iter);
                drop(permit);
                result
            });
            match lookup.await {
                Ok(Ok(addrs)) => addrs,
                _ => return Err(CloseReason::HostUnreachable),
            }
        }
    };
    if addrs.is_empty() {
        return Err(CloseReason::HostUnreachable);
    }
    if !allow_private {
        addrs.retain(|addr| is_public(addr.ip()));
        if addrs.is_empty() {
            return Err(CloseReason::Blocked);
        }
    }
    Ok(addrs)
}

/// Whether `ip` is an ordinary public unicast address, as opposed to loopback, private, link-local
/// (which includes cloud metadata services), multicast or otherwise reserved.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [224..=255, ..]
    )
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        is_public_v4(Ipv4Addr::new(a, b, c, d))
    };
    match s {
        // addresses that end up at an ipv4 host are as public as that host:
        // ipv4-mapped, NAT64 and 6to4
        [0, 0, 0, 0, 0, 0xffff, high, low] | [0x64, 0xff9b, 0, 0, 0, 0, high, low] => embedded(high, low),
        [0x2002, high, low, ..] => embedded(high, low),
        // Teredo and other protocol assignments, then the documentation ranges
        [0x2001, 0..=0x1ff, ..] | [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => false,
        // 2000::/3 is the only range global unicast addresses are assigned from
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses_are_allowed() {
        for ip in [
            "1.1.1.1",
            "93.184.216.34",
            "100.63.255.255",
            "172.32.0.1",
            "192.0.1.1",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip} should be allowed");
        }
    }

    #[test]
    fn private_and_reserved_addresses_are_not() {
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2001::1",
            "2001:db8::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} should be blocked");
        }
    }
}
