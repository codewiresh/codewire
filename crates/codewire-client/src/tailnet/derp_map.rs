use std::net::SocketAddr;

use anyhow::Context;
use codewire_tailnet::derp_transport::{DerpTarget, DerpTransport};
use serde_json::Value;
use tokio::net::lookup_host;
use url::Url;

pub(super) fn derp_target_from_platform_url(url: &Url) -> DerpTarget {
    let host = url.host_str().unwrap_or("localhost").to_string();
    let port = url.port().unwrap_or(match url.scheme() {
        "http" | "ws" => 80,
        _ => 443,
    });
    let transport = match url.scheme() {
        "http" | "ws" => DerpTransport::Plain,
        _ => DerpTransport::Tls {
            skip_verify: port != 443,
        },
    };
    DerpTarget {
        host,
        port,
        transport,
    }
}

/// A STUN server named by a coordinator DERP map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunServer {
    pub host: String,
    pub port: u16,
}

/// The first DERP relay node of a coordinator DERP map, in region order.
pub fn derp_target_from_map(map: Option<&Value>) -> Option<DerpTarget> {
    find_derp_target(map, |_| true)
}

/// The DERP map's node named `host`, for a hosted egress daemon, which dials
/// only the deployment's own relay (#4000; `designs/hosted-egress.md`, "The
/// daemon's platform path"). Every other node is skipped, never looked up.
pub fn derp_target_for_host(map: Option<&Value>, host: &str) -> Option<DerpTarget> {
    find_derp_target(map, |target| target.host == host)
}

/// The first DERP node, in region order, that `accept` takes. STUN-only and
/// blank-named nodes are skipped; a region without nodes, or a node without
/// a hostname, reached before one is taken ends the search with none.
fn find_derp_target(
    map: Option<&Value>,
    accept: impl Fn(&DerpTarget) -> bool,
) -> Option<DerpTarget> {
    let regions = map?.get("Regions")?.as_object()?;
    let mut region_keys = regions.keys().collect::<Vec<_>>();
    region_keys.sort();
    for key in region_keys {
        let nodes = regions.get(key)?.get("Nodes")?.as_array()?;
        for node in nodes {
            if node
                .get("STUNOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                continue;
            }
            let host = node.get("HostName")?.as_str()?.trim();
            if host.is_empty() {
                continue;
            }
            let port = node
                .get("DERPPort")
                .and_then(Value::as_u64)
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0)
                .unwrap_or(443);
            let insecure = node
                .get("InsecureForTests")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let target = DerpTarget {
                host: host.to_string(),
                port,
                transport: DerpTransport::Tls {
                    skip_verify: insecure || port != 443,
                },
            };
            if accept(&target) {
                return Some(target);
            }
        }
    }
    None
}

/// The STUN-only nodes of a coordinator DERP map, without duplicates.
pub fn stun_servers_from_map(map: Option<&Value>) -> Vec<StunServer> {
    let Some(regions) = map
        .and_then(|map| map.get("Regions"))
        .and_then(Value::as_object)
    else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for region in regions.values() {
        let Some(nodes) = region.get("Nodes").and_then(Value::as_array) else {
            continue;
        };
        for node in nodes {
            if !node
                .get("STUNOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                continue;
            }
            let Some(host) = node.get("HostName").and_then(Value::as_str) else {
                continue;
            };
            let host = host.trim();
            if host.is_empty() {
                continue;
            }
            let Some(port) = node
                .get("STUNPort")
                .and_then(Value::as_i64)
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0)
            else {
                continue;
            };
            let server = StunServer {
                host: host.to_string(),
                port,
            };
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }
    servers
}

/// Resolve STUN servers to their socket addresses, without duplicates.
pub async fn resolve_stun_servers(servers: Vec<StunServer>) -> anyhow::Result<Vec<SocketAddr>> {
    if servers.is_empty() {
        return Ok(Vec::new());
    }
    let mut set = tokio::task::JoinSet::new();
    for (idx, server) in servers.into_iter().enumerate() {
        set.spawn(async move {
            let addrs: Vec<SocketAddr> = lookup_host((server.host.as_str(), server.port))
                .await
                .with_context(|| format!("resolve STUN host {}:{}", server.host, server.port))?
                .collect();
            Ok::<_, anyhow::Error>((idx, addrs))
        });
    }
    let mut ordered: Vec<Option<Vec<SocketAddr>>> = Vec::new();
    while let Some(result) = set.join_next().await {
        let (idx, addrs) = result.context("join STUN DNS lookup")??;
        if ordered.len() <= idx {
            ordered.resize_with(idx + 1, || None);
        }
        ordered[idx] = Some(addrs);
    }
    let mut resolved = Vec::new();
    for addrs in ordered.into_iter().flatten() {
        for addr in addrs {
            if !resolved.contains(&addr) {
                resolved.push(addr);
            }
        }
    }
    Ok(resolved)
}
