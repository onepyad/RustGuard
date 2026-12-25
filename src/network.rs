use std::net::IpAddr;
use std::str::FromStr;

/// Treat IPv4 and its IPv4-mapped IPv6 representation as one source.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

/// A host or CIDR range. Native IPv6 ranges never match IPv4 sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Network {
    base: IpAddr,
    prefix: u8,
}

impl Network {
    /// Fleet-wide denies must never cover local, special, or excessively broad ranges.
    pub fn unsafe_for_global_deny(self) -> bool {
        static BLOCKED_RANGES: std::sync::LazyLock<Vec<Network>> = std::sync::LazyLock::new(|| {
            [
                "0.0.0.0/8",
                "10.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "224.0.0.0/3",
                "::/128",
                "::1/128",
                "fc00::/7",
                "fe80::/10",
                "ff00::/8",
            ]
            .into_iter()
            .map(|s| s.parse::<Network>().expect("valid static CIDR"))
            .collect()
        });
        if self.is_ipv4() {
            if self.prefix() < 8 {
                return true;
            }
        } else if self.prefix() < 16 {
            return true;
        }
        BLOCKED_RANGES.iter().any(|blocked| self.overlaps(blocked))
    }

    pub fn from_ip(ip: IpAddr) -> Self {
        let base = normalize(ip);
        let prefix = if base.is_ipv4() { 32 } else { 128 };
        Self { base, prefix }
    }

    pub fn base(&self) -> IpAddr {
        self.base
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_ipv4(&self) -> bool {
        self.base.is_ipv4()
    }

    pub fn is_host(&self) -> bool {
        self.prefix == if self.base.is_ipv4() { 32 } else { 128 }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, normalize(ip)) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= u32::from(self.prefix)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= u32::from(self.prefix)
            }
            _ => false,
        }
    }

    /// Return the disjoint prefixes of this network outside a trusted subnetwork.
    /// The number of fragments is bounded by the address width.
    pub fn without(self, exception: Network) -> Vec<Self> {
        if !self.overlaps(&exception) {
            return vec![self];
        }
        if exception.prefix <= self.prefix {
            return vec![];
        }
        let mut out = Vec::with_capacity((exception.prefix - self.prefix) as usize);
        for prefix in self.prefix + 1..=exception.prefix {
            let base = match exception.base {
                IpAddr::V4(ip) => IpAddr::V4(
                    ((u32::from(ip) & (u32::MAX << (32 - prefix))) ^ (1u32 << (32 - prefix)))
                        .into(),
                ),
                IpAddr::V6(ip) => IpAddr::V6(
                    ((u128::from(ip) & (u128::MAX << (128 - prefix))) ^ (1u128 << (128 - prefix)))
                        .into(),
                ),
            };
            out.push(Self { base, prefix });
        }
        out
    }

    /// Returns `true` if `self` and `other` share at least one IP address.
    pub fn overlaps(&self, other: &Network) -> bool {
        self.contains(other.base) || other.contains(self.base)
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.base)?;
        if self.prefix != if self.base.is_ipv4() { 32 } else { 128 } {
            write!(f, "/{}", self.prefix)?;
        }
        Ok(())
    }
}

impl FromStr for Network {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (host, bits) = match value.split_once('/') {
            Some((host, bits)) => (host, Some(bits)),
            None => (value, None),
        };
        let ip = host.parse::<IpAddr>().map_err(|_| "invalid IP address")?;
        let width = if ip.is_ipv4() { 32 } else { 128 };
        let mut prefix = match bits {
            None => width,
            Some(s) if s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse::<u8>().map_err(|_| "invalid prefix length")?
            }
            _ => return Err("invalid prefix length"),
        };
        if prefix > width {
            return Err("prefix exceeds address width");
        }
        let addr = normalize(ip);
        if ip.is_ipv6() && addr.is_ipv4() {
            prefix = prefix
                .checked_sub(96)
                .ok_or("mapped prefix shorter than /96")?;
        }
        // Clear host bits so equivalent ranges compare equal, including /0.
        let base = match addr {
            IpAddr::V4(v4) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V4((u32::from(v4) & mask).into())
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V6((u128::from(v6) & mask).into())
            }
        };
        Ok(Self { base, prefix })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(input: &str) -> Network {
        input.parse().unwrap()
    }

    fn ip(input: &str) -> IpAddr {
        input.parse().unwrap()
    }

    #[test]
    fn zero_prefixes_keep_families_separate() {
        assert!(net("0.0.0.0/0").contains(ip("255.255.255.255")));
        assert!(!net("0.0.0.0/0").contains(ip("::1")));
        assert!(net("::/0").contains(ip("ffff::1")));
        assert!(!net("::/0").contains(ip("::ffff:192.0.2.1")));
    }

    #[test]
    fn hosts_and_subnet_boundaries() {
        assert_eq!(net("::1"), net("::1/128"));
        assert!(!net("::1").contains(ip("::")));
        assert_eq!(net("192.0.2.1"), net("192.0.2.1/32"));
        assert!(!net("192.0.2.1").contains(ip("192.0.2.2")));
        let range = net("2001:db8::3/127");
        assert!(range.contains(ip("2001:db8::2")));
        assert!(!range.contains(ip("2001:db8::4")));
    }

    #[test]
    fn mapped_sources_and_ranges() {
        let range = net("::ffff:192.0.2.33/120");
        assert_eq!(range, net("192.0.2.0/24"));
        assert!(range.contains(ip("192.0.2.255")));
        assert!(range.contains(ip("::ffff:192.0.2.255")));
        assert!(!range.contains(ip("192.0.3.0")));
        assert_eq!(net("::ffff:192.0.2.33"), net("192.0.2.33"));
        assert_eq!(net("::ffff:0:0/96"), net("0.0.0.0/0"));
    }

    #[test]
    fn invalid_ranges() {
        for value in [
            "",
            "192.0.2.256",
            "192.0.2.1/33",
            "::/129",
            "::/256",
            "::/",
            "::/+8",
            "::/1/1",
            "::ffff:0:0/95",
        ] {
            assert!(value.parse::<Network>().is_err(), "{value}");
        }
    }
}

#[test]
fn exception_does_not_exempt_neighbours() {
    for (cidr, host, neighbour, size) in [
        ("203.0.113.0/24", "203.0.113.42", "203.0.113.43", 8),
        ("2001:db8::/64", "2001:db8::1", "2001:db8::2", 64),
    ] {
        let prefix: Network = cidr.parse().unwrap();
        let host = host.parse().unwrap();
        let parts = prefix.without(Network::from_ip(host));
        assert_eq!(parts.len(), size);
        assert!(
            parts
                .iter()
                .all(|n| !n.contains(host) && prefix.contains(n.base()))
        );
        assert_eq!(
            parts
                .iter()
                .filter(|n| n.contains(neighbour.parse().unwrap()))
                .count(),
            1
        );
    }
}
