//! Direct UDP endpoint parsing helper shared between `cw-metal-worker` and orchestration.

use std::net::SocketAddr;

use anyhow::{Context as _, anyhow};

/// Validates a worker-reported `direct_udp_endpoint` string (`ip:port` with a
/// non-zero port and non-unspecified unicast IP).
pub fn parse_direct_udp_endpoint(raw: &str) -> anyhow::Result<SocketAddr> {
    let addr: SocketAddr = raw
        .trim()
        .parse()
        .with_context(|| format!("invalid direct_udp_endpoint {raw:?}"))?;
    if addr.port() == 0 {
        return Err(anyhow!("direct_udp_endpoint port must be non-zero"));
    }
    if addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err(anyhow!(
            "direct_udp_endpoint IP must be a routable unicast address, got {}",
            addr.ip()
        ));
    }
    Ok(addr)
}
