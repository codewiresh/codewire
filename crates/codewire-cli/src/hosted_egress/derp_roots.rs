//! The deployment's extra roots for a broker-mode daemon's DERP relay
//! (#4000): the bundle the coordinator's client also trusts, read through
//! `codewire_tls`'s shared checked reader (#5039, #5061, #5523).

use std::path::Path;

use anyhow::Context as _;
use codewire_tailnet::platform_dial::PlatformRoots;

/// The extra roots for a broker-mode daemon that is not a measured
/// workspace: none when the bundle is not mounted. Outside broker mode, and
/// for a measured workspace, which trusts the WebPKI roots only, none.
pub(crate) fn derp_extra_roots(
    broker: bool,
    measured: bool,
    mount: &Path,
    file: &str,
) -> anyhow::Result<PlatformRoots> {
    if !broker || measured {
        return Ok(Vec::new());
    }
    Ok(codewire_tls::read_mounted_optional_roots_sync(mount, file)
        .with_context(|| format!("read extra roots {file} from {}", mount.display()))?
        .unwrap_or_default())
}

#[cfg(test)]
mod tests;
