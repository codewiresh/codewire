//! Dynamic tailnet route and DNS table published by managed `tailscaled`
//! for transparent `cwegress0` interception (`own-tailnet-transparent` in
//! `docs/journeys/own-tailnet.md`, #5741).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::OnceLock;

use serde::Deserialize;
use tokio::sync::watch;

/// Canonical Tailscale CGNAT range (`100.64.0.0/10`).
pub const TAILSCALE_CGNAT: Ipv4Cidr = Ipv4Cidr {
    network: Ipv4Addr::new(100, 64, 0, 0),
    prefix_len: 10,
};

/// Ranges that transparent tailnet interception must NEVER claim even if a
/// peer advertises an overly broad subnet route (`0.0.0.0/0`, loopback,
/// cloud metadata/link-local, `cwegress0`'s `/24`, unspecified, multicast).
const FORBIDDEN_INTERCEPT_RANGES: [Ipv4Cidr; 6] = [
    Ipv4Cidr {
        network: Ipv4Addr::new(0, 0, 0, 0),
        prefix_len: 8,
    },
    Ipv4Cidr {
        network: Ipv4Addr::new(127, 0, 0, 0),
        prefix_len: 8,
    },
    Ipv4Cidr {
        network: Ipv4Addr::new(169, 254, 0, 0),
        prefix_len: 16,
    },
    Ipv4Cidr {
        network: Ipv4Addr::new(192, 0, 2, 0),
        prefix_len: 24,
    },
    Ipv4Cidr {
        network: Ipv4Addr::new(224, 0, 0, 0),
        prefix_len: 4,
    },
    Ipv4Cidr {
        network: Ipv4Addr::new(240, 0, 0, 0),
        prefix_len: 4,
    },
];

static ROUTE_TABLE_TX: OnceLock<watch::Sender<TailscaleRouteTable>> = OnceLock::new();

fn route_table_tx() -> &'static watch::Sender<TailscaleRouteTable> {
    ROUTE_TABLE_TX.get_or_init(|| {
        let (tx, _rx) = watch::channel(TailscaleRouteTable::default());
        tx
    })
}

/// Subscribe to the managed Tailscale transparent route table.
pub fn route_table_receiver() -> watch::Receiver<TailscaleRouteTable> {
    route_table_tx().subscribe()
}

/// Publish an updated transparent route table (or an inactive default on disconnect).
pub(super) fn publish_route_table(table: TailscaleRouteTable) {
    route_table_tx().send_if_modified(|current| {
        if *current == table {
            false
        } else {
            *current = table;
            true
        }
    });
}

/// An IPv4 CIDR block with canonical masked network address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    pub network: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    /// Parse an IPv4 CIDR string (`a.b.c.d/p`).
    pub fn parse(raw: &str) -> Option<Self> {
        let (ip_str, prefix_str) = raw.trim().split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let prefix_len: u8 = prefix_str.parse().ok()?;
        if prefix_len > 32 {
            return None;
        }
        let mask = prefix_mask(prefix_len);
        Some(Self {
            network: Ipv4Addr::from(u32::from(ip) & mask),
            prefix_len,
        })
    }

    /// Construct a host `/32` CIDR.
    pub const fn host(ip: Ipv4Addr) -> Self {
        Self {
            network: ip,
            prefix_len: 32,
        }
    }

    /// Whether `ip` falls inside this CIDR.
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.prefix_len);
        (u32::from(ip) & mask) == (u32::from(self.network) & mask)
    }

    /// Whether `self` overlaps `other` on at least one IPv4 address.
    pub fn overlaps(self, other: Self) -> bool {
        let (start_a, end_a) = self.range();
        let (start_b, end_b) = other.range();
        start_a <= end_b && start_b <= end_a
    }

    fn range(self) -> (u32, u32) {
        let mask = prefix_mask(self.prefix_len);
        let start = u32::from(self.network) & mask;
        let end = start | !mask;
        (start, end)
    }

    /// Whether this CIDR is safe to intercept locally for transparent Tailscale
    /// routing: rejects default routes (`prefix_len == 0`) and any range that
    /// overlaps loopback, link-local/metadata, `cwegress0`, or multicast.
    pub fn is_admitted_tailnet_route(self) -> bool {
        if self.prefix_len == 0 {
            return false;
        }
        !FORBIDDEN_INTERCEPT_RANGES
            .iter()
            .any(|forbidden| self.overlaps(*forbidden))
    }
}

fn prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        let shift = 32_u32.saturating_sub(u32::from(prefix_len));
        u32::MAX.checked_shl(shift).unwrap_or(0)
    }
}

/// Snapshot of active tailnet routes and DNS mappings for transparent `cwegress0`
/// interception. Inactive when managed Tailscale is disconnected or stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleRouteTable {
    pub active: bool,
    pub socket_path: PathBuf,
    pub socks5_addr: SocketAddr,
    /// Exact lowercase FQDN (no trailing dot) -> IPv4 answers from peers & extra records.
    pub dns_records: HashMap<String, Vec<Ipv4Addr>>,
    /// Lowercase tailnet DNS suffixes (no leading/trailing dot) for dynamic `tailscale dns query`.
    pub dns_suffixes: Vec<String>,
    /// Admitted IPv4 CIDRs intercepted for transparent TCP -> SOCKS5 forwarding.
    pub cidrs: Vec<Ipv4Cidr>,
}

impl Default for TailscaleRouteTable {
    fn default() -> Self {
        Self {
            active: false,
            socket_path: PathBuf::new(),
            socks5_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 1055)),
            dns_records: HashMap::new(),
            dns_suffixes: Vec::new(),
            cidrs: Vec::new(),
        }
    }
}

impl TailscaleRouteTable {
    /// Whether `ip` belongs to an active tailnet CIDR and is not forbidden.
    pub fn matches_ipv4(&self, ip: Ipv4Addr) -> bool {
        if !self.active || !Ipv4Cidr::host(ip).is_admitted_tailnet_route() {
            return false;
        }
        self.cidrs.iter().any(|cidr| cidr.contains(ip))
    }

    /// Look up cached IPv4 answers for a canonical DNS name (case-insensitive,
    /// optional trailing dot).
    pub fn lookup_cached_dns(&self, qname: &str) -> Option<&[Ipv4Addr]> {
        if !self.active {
            return None;
        }
        let normalized = normalize_dns_name(qname);
        if normalized.is_empty() {
            return None;
        }
        self.dns_records.get(&normalized).map(Vec::as_slice)
    }

    /// Whether `qname` falls under an active tailnet DNS suffix (MagicDNS,
    /// search domain, or Split DNS domain).
    pub fn matches_dns_suffix(&self, qname: &str) -> bool {
        if !self.active {
            return false;
        }
        let normalized = normalize_dns_name(qname);
        if normalized.is_empty() {
            return false;
        }
        self.dns_suffixes.iter().any(|suffix| {
            normalized == *suffix
                || normalized
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    }

    /// Build a route table from `tailscale status --json` and optional
    /// `tailscale debug netmap` output. Returns `None` unless `BackendState`
    /// is `"Running"`.
    pub fn from_status_and_netmap(
        socket_path: PathBuf,
        socks5_addr: SocketAddr,
        accept_routes: bool,
        status_json: &str,
        netmap_json: Option<&str>,
    ) -> Option<Self> {
        let status: RawRouteStatus = serde_json::from_str(status_json).ok()?;
        if status.backend_state != "Running" {
            return None;
        }

        let mut dns_records: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
        let mut suffix_set: HashSet<String> = HashSet::new();
        let mut cidr_set: HashSet<Ipv4Cidr> = HashSet::new();
        cidr_set.insert(TAILSCALE_CGNAT);

        if let Some(tailnet) = status.current_tailnet
            && let Some(suffix) = tailnet.magic_dns_suffix
        {
            let norm = normalize_dns_name(&suffix);
            if !norm.is_empty() {
                suffix_set.insert(norm);
            }
        }

        if let Some(self_node) = status.self_node {
            insert_peer_dns(&mut dns_records, &self_node);
        }
        for peer in status.peers.unwrap_or_default().into_values() {
            insert_peer_dns(&mut dns_records, &peer);
            if accept_routes {
                for raw_cidr in peer.primary_routes.unwrap_or_default() {
                    if let Some(cidr) = Ipv4Cidr::parse(&raw_cidr)
                        && cidr.is_admitted_tailnet_route()
                    {
                        cidr_set.insert(cidr);
                    }
                }
            }
        }

        if let Some(raw_netmap) = netmap_json
            && let Ok(netmap) = serde_json::from_str::<RawNetmap>(raw_netmap)
            && let Some(dns_config) = netmap.dns_config
        {
            for domain in dns_config.domains.unwrap_or_default() {
                let norm = normalize_dns_name(&domain);
                if !norm.is_empty() {
                    suffix_set.insert(norm);
                }
            }
            for domain in dns_config.routes.unwrap_or_default().into_keys() {
                let norm = normalize_dns_name(&domain);
                if !norm.is_empty() {
                    suffix_set.insert(norm);
                }
            }
            for record in dns_config.extra_records.unwrap_or_default() {
                // Only admit A records or untyped IPv4 records (Headscale #6167).
                let is_a_or_untyped = record
                    .record_type
                    .as_deref()
                    .is_none_or(|ty| ty.is_empty() || ty.eq_ignore_ascii_case("A"));
                if !is_a_or_untyped {
                    continue;
                }
                let name = normalize_dns_name(record.name.as_deref().unwrap_or(""));
                let Ok(ip) = record
                    .value
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .parse::<Ipv4Addr>()
                else {
                    continue;
                };
                if name.is_empty() || !Ipv4Cidr::host(ip).is_admitted_tailnet_route() {
                    continue;
                }
                let entry = dns_records.entry(name).or_default();
                if !entry.contains(&ip) {
                    entry.push(ip);
                }
                if accept_routes {
                    cidr_set.insert(Ipv4Cidr::host(ip));
                }
            }
        }

        let mut dns_suffixes: Vec<String> = suffix_set.into_iter().collect();
        dns_suffixes.sort();
        let mut cidrs: Vec<Ipv4Cidr> = cidr_set.into_iter().collect();
        cidrs.sort_by_key(|c| (u32::from(c.network), c.prefix_len));

        Some(Self {
            active: true,
            socket_path,
            socks5_addr,
            dns_records,
            dns_suffixes,
            cidrs,
        })
    }
}

fn normalize_dns_name(raw: &str) -> String {
    raw.trim().trim_matches('.').to_ascii_lowercase()
}

fn insert_peer_dns(records: &mut HashMap<String, Vec<Ipv4Addr>>, peer: &RawPeerStatus) {
    let name = normalize_dns_name(peer.dns_name.as_deref().unwrap_or(""));
    if name.is_empty() {
        return;
    }
    let ipv4s: Vec<Ipv4Addr> = peer
        .tailscale_ips
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|raw| raw.trim().parse::<IpAddr>().ok())
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) if Ipv4Cidr::host(v4).is_admitted_tailnet_route() => Some(v4),
            _ => None,
        })
        .collect();
    if ipv4s.is_empty() {
        return;
    }
    let entry = records.entry(name).or_default();
    for ip in ipv4s {
        if !entry.contains(&ip) {
            entry.push(ip);
        }
    }
}

#[derive(Deserialize)]
struct RawRouteStatus {
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "CurrentTailnet", default)]
    current_tailnet: Option<RawTailnetInfo>,
    #[serde(rename = "Self", default)]
    self_node: Option<RawPeerStatus>,
    #[serde(rename = "Peer", default)]
    peers: Option<HashMap<String, RawPeerStatus>>,
}

#[derive(Deserialize)]
struct RawTailnetInfo {
    #[serde(rename = "MagicDNSSuffix", default)]
    magic_dns_suffix: Option<String>,
}

#[derive(Deserialize)]
struct RawPeerStatus {
    #[serde(rename = "DNSName", default)]
    dns_name: Option<String>,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Option<Vec<String>>,
    #[serde(rename = "PrimaryRoutes", default)]
    primary_routes: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawNetmap {
    #[serde(rename = "DNS", default)]
    dns_config: Option<RawNetmapDns>,
}

#[derive(Deserialize)]
struct RawNetmapDns {
    #[serde(rename = "Domains", default)]
    domains: Option<Vec<String>>,
    #[serde(rename = "Routes", default)]
    routes: Option<HashMap<String, serde_json::Value>>,
    #[serde(rename = "ExtraRecords", default)]
    extra_records: Option<Vec<RawExtraRecord>>,
}

#[derive(Deserialize)]
struct RawExtraRecord {
    #[serde(rename = "Name", default)]
    name: Option<String>,
    #[serde(rename = "Type", default)]
    record_type: Option<String>,
    #[serde(rename = "Value", default)]
    value: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_ranges_and_default_routes_are_never_admitted() {
        for rejected in [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "0.0.0.0/8",
            "127.0.0.1/32",
            "127.0.0.0/8",
            "127.0.0.0/7",
            "169.254.169.254/32",
            "169.254.0.0/16",
            "169.254.0.0/8",
            "192.0.2.1/32",
            "192.0.2.0/24",
            "192.0.2.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
        ] {
            let cidr = Ipv4Cidr::parse(rejected).expect("valid CIDR syntax");
            assert!(
                !cidr.is_admitted_tailnet_route(),
                "must reject forbidden route {rejected}"
            );
        }

        for admitted in [
            "100.64.0.0/10",
            "100.64.0.25/32",
            "10.47.0.10/32",
            "10.20.0.0/16",
            "172.16.0.0/12",
            "192.168.1.0/24",
        ] {
            let cidr = Ipv4Cidr::parse(admitted).expect("valid CIDR syntax");
            assert!(
                cidr.is_admitted_tailnet_route(),
                "must admit tailnet route {admitted}"
            );
        }
    }

    #[test]
    fn builds_route_table_from_status_and_netmap_extra_records() {
        let status = r#"{
            "BackendState": "Running",
            "CurrentTailnet": {"MagicDNSSuffix": "tail.example.test"},
            "Self": {"DNSName": "sandbox.tail.example.test.", "TailscaleIPs": ["100.64.0.25", "fd7a::1"]},
            "Peer": {
                "nodekey:1": {
                    "DNSName": "router.tail.example.test.",
                    "TailscaleIPs": ["100.64.0.10"],
                    "PrimaryRoutes": ["10.47.0.10/32", "0.0.0.0/0", "169.254.169.254/32"]
                }
            }
        }"#;
        let netmap = r#"{
            "DNS": {
                "Domains": ["tail.example.test"],
                "Routes": {"internal.corp": []},
                "ExtraRecords": [
                    {"Name": "registry.example.test", "Value": "10.47.0.10"},
                    {"Name": "bad-meta.example.test", "Value": "169.254.169.254"}
                ]
            }
        }"#;

        let table = TailscaleRouteTable::from_status_and_netmap(
            PathBuf::from("/dev/shm/cw-tailscale/tailscaled.sock"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1055)),
            true,
            status,
            Some(netmap),
        )
        .expect("running status produces route table");

        assert!(table.active);
        assert!(table.matches_ipv4(Ipv4Addr::new(100, 64, 0, 10)));
        assert!(table.matches_ipv4(Ipv4Addr::new(10, 47, 0, 10)));
        assert!(!table.matches_ipv4(Ipv4Addr::new(169, 254, 169, 254)));
        assert!(!table.matches_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!table.matches_ipv4(Ipv4Addr::new(192, 0, 2, 1)));

        assert_eq!(
            table.lookup_cached_dns("REGISTRY.EXAMPLE.TEST."),
            Some(&[Ipv4Addr::new(10, 47, 0, 10)][..])
        );
        assert_eq!(
            table.lookup_cached_dns("router.tail.example.test"),
            Some(&[Ipv4Addr::new(100, 64, 0, 10)][..])
        );
        assert!(table.lookup_cached_dns("bad-meta.example.test").is_none());
        assert!(table.matches_dns_suffix("db.tail.example.test."));
        assert!(table.matches_dns_suffix("api.internal.corp"));
        assert!(!table.matches_dns_suffix("example.com"));
    }

    #[test]
    fn accept_routes_false_excludes_peer_subnet_routes() {
        let status = r#"{
            "BackendState": "Running",
            "Peer": {
                "nodekey:1": {
                    "DNSName": "router.tail.example.test.",
                    "TailscaleIPs": ["100.64.0.10"],
                    "PrimaryRoutes": ["10.47.0.10/32"]
                }
            }
        }"#;

        let table = TailscaleRouteTable::from_status_and_netmap(
            PathBuf::from("/dev/shm/cw-tailscale/tailscaled.sock"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1055)),
            false,
            status,
            None,
        )
        .expect("route table");

        assert!(table.matches_ipv4(Ipv4Addr::new(100, 64, 0, 10)));
        assert!(!table.matches_ipv4(Ipv4Addr::new(10, 47, 0, 10)));
    }
}
