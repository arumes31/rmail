//! Relay Access Control List (ACL) subnets and IP matching.
//!
//! Controls which IP addresses are trusted to relay mail without credentials
//! or submit mail on submission ports.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpNetwork {
    V4 { addr: Ipv4Addr, prefix_len: u8 },
    V6 { addr: Ipv6Addr, prefix_len: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayAclError {
    InvalidFormat(String),
    InvalidIp(String),
    InvalidPrefix(u8),
}

impl fmt::Display for RelayAclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat(s) => write!(f, "invalid CIDR network format: '{s}'"),
            Self::InvalidIp(s) => write!(f, "invalid IP address: '{s}'"),
            Self::InvalidPrefix(len) => write!(f, "invalid CIDR prefix length: {len}"),
        }
    }
}

impl std::error::Error for RelayAclError {}

impl IpNetwork {
    pub fn new_v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, RelayAclError> {
        if prefix_len > 32 {
            return Err(RelayAclError::InvalidPrefix(prefix_len));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            !0u32 << (32 - prefix_len)
        };
        let masked = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self::V4 {
            addr: masked,
            prefix_len,
        })
    }

    pub fn new_v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, RelayAclError> {
        if prefix_len > 128 {
            return Err(RelayAclError::InvalidPrefix(prefix_len));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            !0u128 << (128 - prefix_len)
        };
        let masked = Ipv6Addr::from(u128::from(addr) & mask);
        Ok(Self::V6 {
            addr: masked,
            prefix_len,
        })
    }

    pub fn parse(s: &str) -> Result<Self, RelayAclError> {
        let s = s.trim();
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let prefix_len: u8 = prefix_str
                .parse()
                .map_err(|_| RelayAclError::InvalidFormat(s.to_string()))?;
            if let Ok(ipv4) = ip_str.parse::<Ipv4Addr>() {
                Self::new_v4(ipv4, prefix_len)
            } else if let Ok(ipv6) = ip_str.parse::<Ipv6Addr>() {
                Self::new_v6(ipv6, prefix_len)
            } else {
                Err(RelayAclError::InvalidIp(ip_str.to_string()))
            }
        } else if let Ok(ipv4) = s.parse::<Ipv4Addr>() {
            Self::new_v4(ipv4, 32)
        } else if let Ok(ipv6) = s.parse::<Ipv6Addr>() {
            Self::new_v6(ipv6, 128)
        } else {
            Err(RelayAclError::InvalidFormat(s.to_string()))
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { addr, prefix_len }, IpAddr::V4(target)) => {
                let mask = if *prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - *prefix_len)
                };
                (u32::from(target) & mask) == u32::from(*addr)
            }
            (Self::V6 { addr, prefix_len }, IpAddr::V6(target)) => {
                let mask = if *prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - *prefix_len)
                };
                (u128::from(target) & mask) == u128::from(*addr)
            }
            _ => false,
        }
    }

    pub fn addr(&self) -> IpAddr {
        match self {
            Self::V4 { addr, .. } => IpAddr::V4(*addr),
            Self::V6 { addr, .. } => IpAddr::V6(*addr),
        }
    }

    pub fn prefix_len(&self) -> u8 {
        match self {
            Self::V4 { prefix_len, .. } | Self::V6 { prefix_len, .. } => *prefix_len,
        }
    }
}

impl FromStr for IpNetwork {
    type Err = RelayAclError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayAcl {
    networks: Vec<IpNetwork>,
}

impl RelayAcl {
    pub fn new(networks: Vec<IpNetwork>) -> Self {
        Self { networks }
    }

    pub fn loopback_only() -> Self {
        Self {
            networks: vec![
                IpNetwork::new_v4(Ipv4Addr::LOCALHOST, 32).expect("valid v4 localhost"),
                IpNetwork::new_v6(Ipv6Addr::LOCALHOST, 128).expect("valid v6 localhost"),
            ],
        }
    }

    pub fn parse(s: &str) -> Result<Self, RelayAclError> {
        let mut networks = Vec::new();
        for item in s.split([',', ';', ' ', '\t', '\n', '\r']) {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            networks.push(IpNetwork::parse(item)?);
        }
        Ok(Self { networks })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // A dual-stack `[::]` listener reports IPv4 peers as `::ffff:a.b.c.d`.
        let canonical = ip.to_canonical();
        self.networks
            .iter()
            .any(|net| net.contains(ip) || net.contains(canonical))
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    pub fn networks(&self) -> &[IpNetwork] {
        &self.networks
    }
}

impl FromStr for RelayAcl {
    type Err = RelayAclError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loopback_only() {
        let acl = RelayAcl::loopback_only();
        assert!(acl.contains(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(acl.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!acl.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!acl.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn test_parse_cidrs() {
        let acl = RelayAcl::parse("10.0.0.0/8, 172.16.0.0/12; 192.168.0.0/16 2001:db8::/32")
            .expect("parse valid cidrs");
        assert_eq!(acl.networks().len(), 4);
        assert!(acl.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(acl.contains(IpAddr::V4(Ipv4Addr::new(172, 20, 0, 1))));
        assert!(acl.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 100, 2))));
        assert!(!acl.contains(IpAddr::V4(Ipv4Addr::new(172, 32, 0, 1))));
        assert!(!acl.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

        let v6: IpAddr = "2001:db8:1234::1".parse().unwrap();
        assert!(acl.contains(v6));
        let v6_outside: IpAddr = "2001:db9::1".parse().unwrap();
        assert!(!acl.contains(v6_outside));
    }

    #[test]
    fn test_exact_single_ips() {
        let acl = RelayAcl::parse("1.2.3.4, ::1").expect("parse ips");
        assert!(acl.contains(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(!acl.contains(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5))));
        assert!(acl.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn ipv4_mapped_peer_matches_ipv4_network() {
        let acl = RelayAcl::parse("10.0.0.0/8").unwrap();
        assert!(acl.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!acl.contains("::ffff:11.1.2.3".parse().unwrap()));
        assert!(RelayAcl::loopback_only().contains("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn test_zero_prefix() {
        let v4_all = IpNetwork::parse("0.0.0.0/0").unwrap();
        assert!(v4_all.contains(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(v4_all.contains(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))));
        assert!(!v4_all.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn test_invalid_prefix() {
        assert!(IpNetwork::parse("10.0.0.0/33").is_err());
        assert!(IpNetwork::parse("::1/129").is_err());
        assert!(IpNetwork::parse("not-an-ip").is_err());
    }
}
