//! `cw __gvisor-egress-tunnel`: pinned native sidecar (`CAP_NET_ADMIN` only)
//! for `gvisor` Sandboxes (#6935).
//!
//! Unlike Kata's init-container model (`cw __hosted-egress-tun`), gVisor does
//! not implement `TUNSETOWNER` (`ENOTTY`) or policy routing tables
//! (`EOPNOTSUPP`). This sidecar opens gVisor's native `/dev/net/tun` directly,
//! installs dual-default routing in the main table (`cwegress0` first, `eth0`
//! second), dials node-local `cw-egress` bound to `eth0`'s IPv4 address,
//! publishes the session's interception CA into `/codewire/run/egress-trust/`,
//! writes `/codewire/run/egress-trust/ready` once the first self-check passes,
//! and pumps L3 packets for the Pod's lifetime. The `workspace` container runs
//! rootless (`drop: ["ALL"]`) and never mounts the egress JWT token.

use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, anyhow};
use codewire_daemon_proto::{
    CLUSTER_DNS_IP_ENV, EGRESS_STREAM_ADDR_ENV, EGRESS_TOKEN_PATH, HOSTED_EGRESS_TRUST_READY_PATH,
    WORKSPACE_POD_UID_ENV,
};
use codewire_network_session::EgressTrust;
use codewire_network_session::guest::PROBE_TIMEOUT;
use codewire_network_session::guest::hosted::{
    EgressEvents, HostedEgressConfig, PodConnector, RoundEnd, run,
};
use codewire_network_session::hosted::{HOSTED_TUN_NAME, routing};
use tokio::io::unix::AsyncFd;
use uuid::Uuid;

use super::{LoggedEvents, RoundLog, after_routing, install_trust, pod_probes};

pub const COMMAND_NAME: &str = "__gvisor-egress-tunnel";

/// Run `cw __gvisor-egress-tunnel` from its full argument list (program name first).
pub async fn run_from<I, T>(args: I) -> anyhow::Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    validate_args(args)?;
    let stream_addr = parse_stream_addr(std::env::var(EGRESS_STREAM_ADDR_ENV).ok())?;
    let pod_uid = parse_pod_uid(std::env::var(WORKSPACE_POD_UID_ENV).ok())?;
    let cluster_dns = parse_cluster_dns(std::env::var(CLUSTER_DNS_IP_ENV).ok());
    if cluster_dns.is_none() {
        tracing::error!(
            "{CLUSTER_DNS_IP_ENV} is missing or not an IPv4 address; the egress self-check fails closed"
        );
    }

    // Remove any stale readiness marker from a prior sidecar incarnation in the
    // shared memory emptyDir so startupProbe cannot pass before routing and
    // self-check succeed again.
    clear_ready_marker(Path::new(HOSTED_EGRESS_TRUST_READY_PATH))?;

    let tun = codewire_vmm_guest_probe::tun::open(HOSTED_TUN_NAME)
        .map_err(|error| anyhow!("open the gVisor egress TUN {HOSTED_TUN_NAME}: {error}"))?;
    routing::gvisor::configure()
        .map_err(|error| anyhow!("configure gVisor dual-default egress routing: {error}"))?;

    #[allow(deprecated)]
    // RUSTSEC-2026-0386: an owned `OwnedFd` is outside `AsyncFd::new`'s unsound case, as for the guest's TUN.
    let tun: Arc<AsyncFd<OwnedFd>> =
        Arc::new(AsyncFd::new(tun).context("register the gVisor egress TUN")?);
    let config = HostedEgressConfig::HOSTED;
    let connector = PodConnector::new(
        stream_addr,
        EGRESS_TOKEN_PATH.into(),
        pod_uid,
        config.self_check_bound + PROBE_TIMEOUT,
    );
    let routing_log = Mutex::new(RoundLog::default());
    let mut events = SidecarEvents {
        logged: LoggedEvents::new(None),
        ready_path: HOSTED_EGRESS_TRUST_READY_PATH.into(),
        ready_written: false,
    };
    run(
        &config,
        &connector,
        || {
            after_routing(
                routing::gvisor::verify,
                &routing_log,
                pod_probes(cluster_dns),
            )
        },
        tun,
        &mut events,
    )
    .await;
}

/// Accept only `cw __gvisor-egress-tunnel` with no extra arguments so the
/// admission policy pins the sidecar's exact command.
fn validate_args<I, T>(args: I) -> anyhow::Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    match args.as_slice() {
        [_, command] if command == COMMAND_NAME => Ok(()),
        _ => anyhow::bail!("usage: cw {COMMAND_NAME}"),
    }
}

fn parse_stream_addr(raw: Option<String>) -> anyhow::Result<SocketAddrV4> {
    let raw = raw
        .ok_or_else(|| anyhow!("missing required environment variable {EGRESS_STREAM_ADDR_ENV}"))?;
    let addr: SocketAddrV4 = raw.trim().parse().with_context(|| {
        format!("invalid {EGRESS_STREAM_ADDR_ENV}: expected an IPv4 socket address")
    })?;
    anyhow::ensure!(
        addr.port() != 0,
        "invalid {EGRESS_STREAM_ADDR_ENV}: port must be nonzero"
    );
    Ok(addr)
}

fn parse_pod_uid(raw: Option<String>) -> anyhow::Result<Uuid> {
    let raw = raw
        .ok_or_else(|| anyhow!("missing required environment variable {WORKSPACE_POD_UID_ENV}"))?;
    raw.trim()
        .parse()
        .with_context(|| format!("invalid {WORKSPACE_POD_UID_ENV}: expected a UUID"))
}

fn parse_cluster_dns(raw: Option<String>) -> Option<Ipv4Addr> {
    raw.and_then(|value| value.trim().parse().ok())
}

struct SidecarEvents {
    logged: LoggedEvents,
    ready_path: std::path::PathBuf,
    ready_written: bool,
}

impl EgressEvents for SidecarEvents {
    fn egress_trust(&mut self, trust: &EgressTrust) {
        self.logged.egress_trust(trust);
        let mut unused_interception = None;
        if let Err(error) = install_trust(trust, &mut unused_interception) {
            tracing::error!(%error, "gVisor egress sidecar failed to install trust roots");
            std::process::exit(1);
        }
    }

    fn ready(&mut self) {
        self.logged.ready();
        if !self.ready_written {
            if let Err(error) = write_ready_marker(&self.ready_path) {
                tracing::error!(%error, path = %self.ready_path.display(), "write gVisor egress ready marker");
                std::process::exit(1);
            }
            self.ready_written = true;
            tracing::info!(
                path = %self.ready_path.display(),
                "gVisor egress sidecar ready"
            );
        }
    }

    fn round_ended(&mut self, end: &RoundEnd) {
        self.logged.round_ended(end);
    }
}

fn clear_ready_marker(path: &Path) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove stale {}", path.display())),
    }
}

fn write_ready_marker(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    std::fs::write(path, b"ready\n").with_context(|| format!("write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_exact_sidecar_command() {
        assert!(validate_args(["cw", COMMAND_NAME]).is_ok());
        for bad in [
            &["cw"][..],
            &["cw", "__other"],
            &["cw", COMMAND_NAME, "--extra"],
            &["cw", COMMAND_NAME, ""],
        ] {
            assert!(validate_args(bad.iter().copied()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parses_required_env_inputs() {
        assert_eq!(
            parse_stream_addr(Some("10.96.0.10:8089".into())).unwrap(),
            SocketAddrV4::new(Ipv4Addr::new(10, 96, 0, 10), 8089)
        );
        assert!(parse_stream_addr(None).is_err());
        assert!(parse_stream_addr(Some("10.96.0.10:0".into())).is_err());
        assert!(parse_pod_uid(Some("11111111-2222-3333-4444-555555555555".into())).is_ok());
        assert!(parse_pod_uid(Some("not-a-uuid".into())).is_err());
        assert_eq!(
            parse_cluster_dns(Some("10.96.0.10".into())),
            Some(Ipv4Addr::new(10, 96, 0, 10))
        );
        assert_eq!(parse_cluster_dns(Some("not-an-ip".into())), None);
    }

    #[test]
    fn clears_stale_ready_marker_and_ignores_missing() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        assert!(clear_ready_marker(&ready).is_ok());
        write_ready_marker(&ready).unwrap();
        assert!(ready.is_file());
        clear_ready_marker(&ready).unwrap();
        assert!(!ready.exists());
    }
}
