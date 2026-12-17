//! What orchestration asks a driver to run, as intent (#3628 PR 8b).
//!
//! An environment's rendering is its intent here plus the driver's own
//! deployment configuration. Orchestration states the image, isolation,
//! shape and the environment's identity; how a driver turns that into
//! objects, and every deployment-wide setting it renders with, stays inside
//! the driver.

pub use crate::sandbox::warm_pool::WorkspaceShape;

/// The isolation an environment runs with, from its row. A driver that can't
/// provide one refuses it, naming that isolation as the reason (design §4.5),
/// rather than running it with less.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Isolation {
    Standard,
    Confidential,
    Gvisor,
}

impl Isolation {
    /// The isolation an environment row's tier names.
    pub fn of_tier(tier: &str) -> anyhow::Result<Self> {
        match tier {
            "standard" => Ok(Self::Standard),
            "confidential" => Ok(Self::Confidential),
            "gvisor" => Ok(Self::Gvisor),
            other => anyhow::bail!("unsupported environment isolation tier {other:?}"),
        }
    }
}

/// Who the runtime is for, and the authority it is rendered under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderingIdentity {
    pub environment_id: String,
    pub organization_id: String,
    /// Captured existing environment operation authority, not a new generation.
    pub operation_generation: i64,
    /// Shared metadata-only selection captured for this operation, never values.
    pub projection_selection_sha256: Option<[u8; 32]>,
    /// The same selection's digest under each earlier shipped version of the
    /// reserved names, newest first. A Pod bound under one of them keeps it
    /// until its next start (#6005).
    pub earlier_projection_selection_sha256: Vec<[u8; 32]>,
    /// Exact clients selected by the captured immutable profile revision.
    pub managed_credential_clients: codewire_access::ManagedCredentialClients,
    /// The hosted snapshot or checkpoint a new workspace volume restores from.
    pub source_snapshot_id: Option<String>,
    /// Which CSI capture family [`Self::source_snapshot_id`] belongs to
    /// (`cw-snap-` for snapshots, `cw-ckpt-` for checkpoints, `cw-fork-` for
    /// live forks, #6819). Defaults to [`crate::runtime::CaptureKind::Snapshot`].
    pub source_capture_kind: Option<crate::runtime::CaptureKind>,
    /// Positive Cloud Hypervisor restore generation (`CODEWIRE_VM_RESTORE_GENERATION`)
    /// for a newly created `standard` fork whose source snapshot carries a
    /// compatible live checkpoint (#7242); `None` for cold boots.
    pub vm_restore_generation: Option<u64>,
    /// A confidential environment's storage manifest; empty otherwise.
    pub confidential_storage_manifest_uri: String,
}

/// One environment's runtime, as orchestration wants it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderingIntent {
    pub image: String,
    /// The preset's template base, which names the environment's template.
    pub template_base: String,
    pub isolation: Isolation,
    /// The environment's CPU is its own, never shared.
    pub dedicated_cpu: bool,
    /// A systemd workspace, as its create recorded it
    /// (docs/dev/SYSTEMD-WORKSPACE.md).
    pub systemd_workspace: bool,
    /// The profile its create recorded (`environments.runtime_profile`),
    /// which it renders on from then on, whatever the deployment's default.
    pub runtime_profile: String,
    /// Workspace PVC layout recorded at creation (`environments.storage_layout`;
    /// defaults to `Filesystem` for pre-existing environments; #8023).
    pub standard_storage_layout: crate::sandbox::template::StandardStorageLayout,
    /// Its organization's systemd opt-in, which a systemd workspace needs
    /// on `commodity` only.
    pub systemd_opted_in: bool,
    /// Whether this create targets a `preload: "browser"` warm pool (#7566).
    pub prewarm_browser: bool,
    pub shape: WorkspaceShape,
    pub identity: RenderingIdentity,
}

/// Outcome of the synchronous pre-bind access check on a fresh direct warm
/// create before committing the workspace binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreBindAccess {
    /// No deferred direct-UDP Service creation is needed post-`running`.
    Complete,
    /// Broker-mode `standard` direct-UDP LoadBalancer (`cw-tailnet-udp-<env>`)
    /// creation is deferred asynchronously post-`running`; `HostTailnetGuard`
    /// refreshes empty endpoints automatically on its bounded backoff.
    DirectUdpDeferred,
}

/// Outcome of the synchronous post-bind access check on a fresh direct warm
/// create before transitioning to `running`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PostBindAccess {
    /// All required per-environment access objects are already present.
    Complete,
    /// Cluster-owned `cw-direct-warm-claimed` already enforces network policy;
    /// `cw-daemon-<env>` Service creation is deferred asynchronously after
    /// `running`.
    DaemonServiceDeferred,
}

/// Action for a deferred post-`running` Service task (`cw-daemon-<env>` or
/// `cw-tailnet-udp-<env>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeferredDaemonServiceOp {
    Ensure,
    Delete,
}
