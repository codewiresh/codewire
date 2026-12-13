//! Start-stage timing shared by the create and start activities: the
//! metadata carried by `environment_logs` stage rows and the bounded labels
//! of their Prometheus observations.

use std::time::Duration;

use k8s_openapi::jiff::Timestamp;

use super::create::pool_route::{ColdReason, Route};
use super::create::{SandboxWorkerCfg, runtime_profile_for_isolation_tier};
use crate::sandbox::client::PodStartTimeline;
use crate::start_metrics::{self, CreateMilestone, StartPath, StartProfile, StartStage};

/// User-facing reason a cold create did not claim a warm-pool sandbox (#6291).
/// Written to `environment_logs` pod-stage metadata as `"cold_reason"`; the
/// CLI maps these closed tokens to plain-English explanations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ColdStartReason {
    /// Warm pools are enabled and this image is kept warm, but no ready
    /// sandbox of this size was available (size not pooled, pool empty or
    /// exhausted, or rotating).
    NoReadySandbox,
    /// The environment's image is not kept in a warm pool.
    ImageNotWarm,
    /// Warm pools are not configured or have zero active members.
    WarmPoolDisabled,
    /// The environment starts from a hosted snapshot or ephemeral fork.
    SourceSnapshot,
    /// Confidential environments are never pooled.
    ConfidentialTier,
}

impl ColdStartReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoReadySandbox => "no_ready_sandbox",
            Self::ImageNotWarm => "image_not_warm",
            Self::WarmPoolDisabled => "warm_pool_disabled",
            Self::SourceSnapshot => "source_snapshot",
            Self::ConfidentialTier => "confidential_tier",
        }
    }
}

/// Whether this worker configuration enables at least one warm pool with a
/// positive member target.
pub(super) fn warm_pools_enabled(cfg: &SandboxWorkerCfg) -> bool {
    matches!(
        cfg.configured_warm_pools(),
        Ok(Some(resolved)) if resolved.pools.iter().any(|entry| entry.configured.members > 0)
    )
}

/// Maps a create's warm-pool routing decision to the closed `"cold_reason"`
/// token written on cold pod-stage rows.
pub(super) fn cold_start_reason_for_route(
    cfg: &SandboxWorkerCfg,
    route: &Route,
    direct_pool_missed: bool,
) -> Option<ColdStartReason> {
    if direct_pool_missed {
        return Some(ColdStartReason::NoReadySandbox);
    }
    if !warm_pools_enabled(cfg) {
        return Some(ColdStartReason::WarmPoolDisabled);
    }
    match route {
        // A pool Claim that still landed cold because the controller had no
        // ready member to adopt.
        Route::Pool { .. } => Some(ColdStartReason::NoReadySandbox),
        Route::Cold(ColdReason::Unconfigured) => Some(ColdStartReason::WarmPoolDisabled),
        Route::Cold(ColdReason::Image) => Some(ColdStartReason::ImageNotWarm),
        Route::Cold(
            ColdReason::Shape
            | ColdReason::Revision
            | ColdReason::StaleMembers
            | ColdReason::Unavailable
            | ColdReason::Reclaimed,
        ) => Some(ColdStartReason::NoReadySandbox),
        Route::Cold(ColdReason::SourceSnapshot) => Some(ColdStartReason::SourceSnapshot),
        Route::Cold(ColdReason::Tier) => Some(ColdStartReason::ConfidentialTier),
        Route::Cold(
            ColdReason::DedicatedCpu
            | ColdReason::Identity
            | ColdReason::Rendering
            | ColdReason::Controller,
        ) => None,
    }
}

/// Builds metadata carrying `start_path` (and `cold_reason` on cold starts)
/// so clients know immediately when a create misses the warm pool.
pub(super) fn start_path_meta(
    path: StartPath,
    cold_reason: Option<ColdStartReason>,
) -> serde_json::Value {
    let mut metadata = serde_json::json!({
        "start_path": path.as_str(),
    });
    if path == StartPath::Cold
        && let Some(reason) = cold_reason
        && let Some(object) = metadata.as_object_mut()
    {
        object.insert("cold_reason".to_owned(), reason.as_str().into());
    }
    metadata
}

/// Builds `create_claim` completion metadata with `duration_ms`, `start_path`,
/// and (on cold creates) `cold_reason`.
pub(super) fn claim_start_meta(
    elapsed: Duration,
    path: StartPath,
    cold_reason: Option<ColdStartReason>,
) -> serde_json::Value {
    let mut metadata = start_path_meta(path, cold_reason);
    if let Some(object) = metadata.as_object_mut() {
        object.insert("duration_ms".to_owned(), duration_ms(elapsed).into());
    }
    metadata
}

/// Builds live `wait_for_ready` progress metadata for a cold-create milestone
/// observed while waiting for the Pod to become ready.
pub(super) fn cold_progress_meta(
    stage: &str,
    elapsed: Duration,
    cold_reason: Option<ColdStartReason>,
) -> serde_json::Value {
    let mut metadata = start_path_meta(StartPath::Cold, cold_reason);
    if let Some(object) = metadata.as_object_mut() {
        object.insert("stage".to_owned(), stage.into());
        object.insert("duration_ms".to_owned(), duration_ms(elapsed).into());
    }
    metadata
}

/// Resolves the cold-start reason at `mark_running`: uses the reason captured
/// during `create_claim`, or falls back to `WarmPoolDisabled` when warm pools
/// are off and `create_claim` ran in an earlier activity attempt.
pub(super) fn resolve_cold_start_reason(
    cfg: &SandboxWorkerCfg,
    path: StartPath,
    captured: Option<ColdStartReason>,
) -> Option<ColdStartReason> {
    if path != StartPath::Cold {
        return None;
    }
    captured.or_else(|| (!warm_pools_enabled(cfg)).then_some(ColdStartReason::WarmPoolDisabled))
}

/// One workspace Pod start stage between two consecutive Kubernetes marks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PodStageTiming {
    pub stage: StartStage,
    pub duration: Duration,
    /// The Kubernetes mark that ended this stage.
    pub completed_at: Timestamp,
    pub since_pod_created: Duration,
}

impl PodStageTiming {
    /// `pod_uid` identifies the Pod incarnation, so its marks are recorded
    /// once however many times create reaches it.
    /// The row's metadata. `start_path` tells a reader whether this Pod
    /// booted for the create (cold, resume) or earlier as a warm pool member,
    /// whose start is not part of the create's time. `cold_reason` is emitted
    /// only on cold starts when known.
    pub fn metadata(
        &self,
        pod_uid: &str,
        path: StartPath,
        cold_reason: Option<ColdStartReason>,
    ) -> serde_json::Value {
        let mut metadata = serde_json::json!({
            "duration_ms": duration_ms(self.duration),
            "at": self.completed_at.to_string(),
            "since_pod_created_ms": duration_ms(self.since_pod_created),
            "pod_uid": pod_uid,
            "start_path": path.as_str(),
        });
        if path == StartPath::Cold
            && let Some(reason) = cold_reason
            && let Some(object) = metadata.as_object_mut()
        {
            object.insert("cold_reason".to_owned(), reason.as_str().into());
        }
        metadata
    }
}

/// The `environment_logs` phases that carry Pod start marks.
pub(super) const POD_STAGE_PHASES: [&str; 10] = [
    StartStage::PodScheduled.as_str(),
    StartStage::PodInitialized.as_str(),
    StartStage::PodRunning.as_str(),
    StartStage::PodContainersReady.as_str(),
    StartStage::PodCreated.as_str(),
    StartStage::PodVolumeProvisioned.as_str(),
    StartStage::PodVolumeBound.as_str(),
    StartStage::PodSandboxReady.as_str(),
    StartStage::PodWorkspaceStarted.as_str(),
    StartStage::PodDindStarted.as_str(),
];

/// Pod start stages, in the order their rows are written: each condition
/// stage before the finer stages that split it. A stage is
/// reported only when both of its bounding marks are known, so a missing
/// mark never folds two stages into one name. Marks have one-second
/// resolution; an inverted pair (for example a later readiness flap) clamps
/// to zero.
///
/// The four condition stages (`pod_scheduled` through
/// `pod_containers_ready`) partition the Pod's start. The finer stages split
/// them where the time goes (Program #2238, "Measure first"):
///
/// - `pod_created` precedes the Pod: Claim created to Pod created, on a cold
///   start only, since a warm member's or a resumed Pod's Claim predates it.
/// - `pod_volume_provisioned` + `pod_volume_bound` = `pod_scheduled`, split
///   at the workspace volume's creation, when that volume was provisioned for
///   this Pod.
/// - `pod_sandbox_ready`, then one stage per container in start order
///   (`pod_workspace_started`, `pod_dind_started`), run from scheduled to
///   every container running: `pod_initialized` + `pod_running` on a Pod
///   without init containers. The first container stage starts at the later
///   of the sandbox and init completion, and container stages need every
///   container on its first start.
pub(super) fn pod_stage_timings(
    timeline: &PodStartTimeline,
    path: StartPath,
) -> Vec<PodStageTiming> {
    let Some(created_at) = timeline.created_at else {
        return Vec::new();
    };
    let claim_created_at = timeline
        .claim_created_at
        .filter(|claimed| path == StartPath::Cold && *claimed <= created_at);
    let volume_created_at = timeline
        .volume_created_at
        .filter(|provisioned| *provisioned >= created_at);
    // Each condition stage is written before the finer stages that split
    // it, so a reader can show the parts under their whole.
    let mut stages = vec![
        (StartStage::PodCreated, claim_created_at, Some(created_at)),
        (
            StartStage::PodScheduled,
            timeline.created_at,
            timeline.scheduled_at,
        ),
        (
            StartStage::PodVolumeProvisioned,
            Some(created_at),
            volume_created_at,
        ),
        (
            StartStage::PodVolumeBound,
            volume_created_at,
            timeline.scheduled_at,
        ),
        (
            StartStage::PodInitialized,
            timeline.scheduled_at,
            timeline.initialized_at,
        ),
        (
            StartStage::PodRunning,
            timeline.initialized_at,
            timeline.running_at,
        ),
        (
            StartStage::PodSandboxReady,
            timeline.scheduled_at,
            timeline.ready_to_start_containers_at,
        ),
    ];
    stages.extend(container_stages(timeline));
    stages.push((
        StartStage::PodContainersReady,
        timeline.running_at,
        timeline.containers_ready_at,
    ));
    stages
        .into_iter()
        .filter_map(|(stage, from, to)| {
            let (from, to) = (from?, to?);
            Some(PodStageTiming {
                stage,
                duration: elapsed(from, to),
                completed_at: to,
                since_pod_created: elapsed(created_at, to),
            })
        })
        .collect()
}

type StageMarks = (StartStage, Option<Timestamp>, Option<Timestamp>);

/// The kubelet starts a Pod's containers one after another, so each
/// container's stage runs from the previous start (the first from the later
/// of sandbox ready and init completion) to its own first start.
fn container_stages(timeline: &PodStartTimeline) -> Vec<StageMarks> {
    let (Some(_), Some(sandbox), Some(initialized)) = (
        timeline.running_at,
        timeline.ready_to_start_containers_at,
        timeline.initialized_at,
    ) else {
        return Vec::new();
    };
    let mut started: Vec<_> = [
        (
            StartStage::PodWorkspaceStarted,
            timeline.workspace_started_at,
        ),
        (StartStage::PodDindStarted, timeline.dind_started_at),
    ]
    .into_iter()
    .filter_map(|(stage, at)| Some((stage, at?)))
    .collect();
    // Stable: a same-second tie keeps the rendered container order.
    started.sort_by_key(|(_, at)| *at);
    let mut previous = sandbox.max(initialized);
    started
        .into_iter()
        .map(|(stage, at)| {
            let from = previous;
            previous = at;
            (stage, Some(from), Some(at))
        })
        .collect()
}

/// The runtime profile label for an environment's isolation tier and recorded
/// runtime profile, resolved as the driver renders it (#5602, #6333).
pub(super) fn start_profile(
    cfg: &SandboxWorkerCfg,
    env: &super::env_data::EnvironmentRow,
) -> StartProfile {
    start_profile_for(cfg, &env.isolation_tier, &env.runtime_profile)
}

fn start_profile_for(
    cfg: &SandboxWorkerCfg,
    isolation_tier: &str,
    recorded_profile: &str,
) -> StartProfile {
    match runtime_profile_for_isolation_tier(isolation_tier) {
        Ok(Some(profile)) => StartProfile::from_runtime_profile(profile),
        Ok(None) if !recorded_profile.trim().is_empty() => {
            StartProfile::from_runtime_profile(recorded_profile)
        }
        Ok(None) => StartProfile::from_runtime_profile(&cfg.runtime_profile),
        Err(_) => StartProfile::Other,
    }
}

/// The path a newly recorded workspace binding is observed under, or `None`
/// when the binding is not part of a start: a running environment's replaced
/// Pod or a resize. A bind while `starting` is a resume, including a retried
/// start's, whose resumed Sandbox the binding check reports as cold because
/// an environment bound it before.
pub(super) fn bind_stage_path(state: &str, recorded: StartPath) -> Option<StartPath> {
    matches!(state, "creating" | "starting").then(|| StartPath::for_state(state, recorded))
}

/// How long ago the API accepted this environment's create, by the database
/// clock. `environments.created_at` is the `now()` of the API transaction
/// that inserted the row, so both instants come from one clock and no worker
/// clock skew enters. The column has no time zone: Postgres reads it back in
/// the session time zone it was written in, which no session here changes.
///
/// `None` on a failed read or a missing row. Timing is observational, so it
/// never fails the create.
pub(super) async fn since_accepted<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    environment_id: &str,
) -> Option<Duration> {
    let read = sqlx::query_scalar::<_, Option<f64>>(
        "SELECT EXTRACT(EPOCH FROM (clock_timestamp() - created_at))::float8
           FROM environments WHERE id = $1",
    )
    .bind(environment_id)
    .fetch_optional(executor)
    .await;
    match read {
        Ok(seconds) => seconds
            .flatten()
            .and_then(|seconds| Duration::try_from_secs_f64(seconds.max(0.0)).ok()),
        Err(error) => {
            tracing::warn!(
                environment_id,
                error = %error,
                "create: skip a milestone time after a failed accepted-time read"
            );
            None
        }
    }
}

/// The path a create milestone is observed under, or `None` when the
/// environment is not being created: a resume (`starting`) or a running
/// environment's replaced Pod.
pub(super) fn create_milestone_path(state: &str, path: StartPath) -> Option<StartPath> {
    matches!(state, "pending" | "creating").then_some(path)
}

/// `metadata` with the milestone's `since_accepted_ms`, when it was read.
pub(super) fn with_since_accepted(
    metadata: Option<serde_json::Value>,
    since_accepted: Option<Duration>,
) -> Option<serde_json::Value> {
    let Some(since_accepted) = since_accepted else {
        return metadata;
    };
    let mut metadata = metadata.unwrap_or_else(|| serde_json::json!({}));
    if let Some(object) = metadata.as_object_mut() {
        object.insert(
            "since_accepted_ms".to_owned(),
            duration_ms(since_accepted).into(),
        );
    }
    Some(metadata)
}

/// Observe a create milestone after its durable row committed, and emit it
/// as a tracing event, which the opt-in `otel` export carries with its span.
pub(super) fn record_create_milestone(
    environment_id: &str,
    milestone: CreateMilestone,
    path: StartPath,
    profile: StartProfile,
    since_accepted: Duration,
) {
    start_metrics::observe_create_milestone(milestone, path, profile, since_accepted);
    tracing::info!(
        environment_id,
        milestone = milestone.as_str(),
        path = path.as_str(),
        profile = profile.as_str(),
        since_accepted_ms = duration_ms(since_accepted),
        "environment create milestone"
    );
}

pub(super) fn duration_ms(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn elapsed(from: Timestamp, to: Timestamp) -> Duration {
    let millis = to
        .as_millisecond()
        .saturating_sub(from.as_millisecond())
        .max(0);
    Duration::from_millis(millis.unsigned_abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> Option<Timestamp> {
        Some(Timestamp::from_second(1_790_000_000 + seconds).unwrap())
    }

    #[test]
    fn pod_stages_are_consecutive_increments_from_kubernetes_marks() {
        let timeline = PodStartTimeline {
            created_at: at(0),
            scheduled_at: at(3),
            initialized_at: at(36),
            running_at: at(38),
            containers_ready_at: at(40),
            ..Default::default()
        };
        let stages = pod_stage_timings(&timeline, StartPath::Cold);
        let summary: Vec<_> = stages
            .iter()
            .map(|stage| {
                (
                    stage.stage.as_str(),
                    stage.duration.as_secs(),
                    stage.since_pod_created.as_secs(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("pod_scheduled", 3, 3),
                ("pod_initialized", 33, 36),
                ("pod_running", 2, 38),
                ("pod_containers_ready", 2, 40),
            ]
        );
        assert_eq!(
            stages[1].metadata("pod-uid-1", StartPath::Cold, None),
            serde_json::json!({
                "duration_ms": 33_000,
                "at": at(36).unwrap().to_string(),
                "since_pod_created_ms": 36_000,
                "pod_uid": "pod-uid-1",
                "start_path": "cold",
            })
        );
        // A warm member's rows say so, so a reader does not count its boot
        // in the create that claimed it.
        assert_eq!(
            stages[1].metadata("pod-uid-1", StartPath::Warm, None)["start_path"],
            "warm"
        );
    }

    #[test]
    fn a_missing_mark_drops_both_adjacent_stages_instead_of_merging_them() {
        let timeline = PodStartTimeline {
            created_at: at(0),
            scheduled_at: at(3),
            initialized_at: at(36),
            // A restarted container leaves the running mark unknown.
            running_at: None,
            containers_ready_at: at(40),
            ..Default::default()
        };
        let stages: Vec<_> = pod_stage_timings(&timeline, StartPath::Cold)
            .into_iter()
            .map(|stage| stage.stage)
            .collect();
        assert_eq!(
            stages,
            [StartStage::PodScheduled, StartStage::PodInitialized]
        );
        assert!(pod_stage_timings(&PodStartTimeline::default(), StartPath::Cold).is_empty());
    }

    #[test]
    fn inverted_marks_clamp_to_zero() {
        let timeline = PodStartTimeline {
            created_at: at(0),
            scheduled_at: at(1),
            initialized_at: at(5),
            running_at: at(9),
            // A readiness flap can leave ContainersReady's latest transition
            // earlier than a later mark only after clock skew; never negative.
            containers_ready_at: at(8),
            ..Default::default()
        };
        let ready = pod_stage_timings(&timeline, StartPath::Cold)
            .into_iter()
            .find(|stage| stage.stage == StartStage::PodContainersReady)
            .unwrap();
        assert_eq!(ready.duration, Duration::ZERO);
    }

    /// A cold commodity start as Dev reports it: no init containers, so
    /// `Initialized` follows kubelet admission and precedes the sandbox.
    fn cold_commodity_pod() -> PodStartTimeline {
        PodStartTimeline {
            claim_created_at: at(-1),
            created_at: at(0),
            volume_created_at: at(3),
            scheduled_at: at(4),
            initialized_at: at(4),
            ready_to_start_containers_at: at(7),
            workspace_started_at: at(8),
            dind_started_at: at(9),
            running_at: at(9),
            containers_ready_at: at(12),
        }
    }

    fn durations(stages: &[PodStageTiming]) -> Vec<(&'static str, u64)> {
        stages
            .iter()
            .map(|stage| (stage.stage.as_str(), stage.duration.as_secs()))
            .collect()
    }

    #[test]
    fn finer_stages_split_scheduling_and_container_start_where_the_time_goes() {
        let stages = pod_stage_timings(&cold_commodity_pod(), StartPath::Cold);
        assert_eq!(
            durations(&stages),
            [
                ("pod_created", 1),
                ("pod_scheduled", 4),
                ("pod_volume_provisioned", 3),
                ("pod_volume_bound", 1),
                ("pod_initialized", 0),
                ("pod_running", 5),
                ("pod_sandbox_ready", 3),
                ("pod_workspace_started", 1),
                ("pod_dind_started", 1),
                ("pod_containers_ready", 3),
            ]
        );
        let total = |names: &[&str]| -> u64 {
            durations(&stages)
                .iter()
                .filter(|(name, _)| names.contains(name))
                .map(|(_, seconds)| seconds)
                .sum()
        };
        assert_eq!(
            total(&["pod_volume_provisioned", "pod_volume_bound"]),
            total(&["pod_scheduled"])
        );
        assert_eq!(
            total(&[
                "pod_sandbox_ready",
                "pod_workspace_started",
                "pod_dind_started"
            ]),
            total(&["pod_initialized", "pod_running"])
        );
        // Every row is a Pod row: its phase starts with `pod_` and it carries
        // the Pod UID.
        for stage in &stages {
            assert!(POD_STAGE_PHASES.contains(&stage.stage.as_str()));
            assert!(stage.stage.as_str().starts_with("pod_"));
            assert_eq!(
                stage.metadata("uid", StartPath::Cold, None)["pod_uid"],
                "uid"
            );
        }
        let created = &stages[0];
        assert_eq!(created.completed_at, at(0).unwrap());
        assert_eq!(created.since_pod_created, Duration::ZERO);
    }

    #[test]
    fn claim_and_volume_stages_need_marks_from_this_start() {
        // A warm member and a resumed Pod were created under an older Claim.
        for path in [StartPath::Warm, StartPath::Resume] {
            let stages = pod_stage_timings(&cold_commodity_pod(), path);
            assert!(
                stages
                    .iter()
                    .all(|stage| stage.stage != StartStage::PodCreated),
                "{path:?}"
            );
        }
        // A pool member created before the Claim is no controller latency.
        let early_member = PodStartTimeline {
            claim_created_at: at(2),
            ..cold_commodity_pod()
        };
        assert!(
            pod_stage_timings(&early_member, StartPath::Cold)
                .iter()
                .all(|stage| stage.stage != StartStage::PodCreated)
        );
        // A resumed Pod mounts a volume provisioned for an earlier Pod, and
        // an ephemeral or unread volume has no mark: neither volume stage.
        for volume_created_at in [at(-600), None] {
            let timeline = PodStartTimeline {
                volume_created_at,
                ..cold_commodity_pod()
            };
            let names: Vec<_> = pod_stage_timings(&timeline, StartPath::Resume)
                .into_iter()
                .map(|stage| stage.stage)
                .collect();
            assert!(!names.contains(&StartStage::PodVolumeProvisioned));
            assert!(!names.contains(&StartStage::PodVolumeBound));
            assert!(names.contains(&StartStage::PodScheduled));
        }
    }

    #[test]
    fn container_stages_follow_start_order_after_the_sandbox_and_init() {
        // Confidential: an init container runs inside the sandbox, so the
        // first container stage starts at init completion.
        let confidential = PodStartTimeline {
            ready_to_start_containers_at: at(6),
            initialized_at: at(20),
            workspace_started_at: at(22),
            dind_started_at: at(25),
            running_at: at(25),
            ..cold_commodity_pod()
        };
        let stages = durations(&pod_stage_timings(&confidential, StartPath::Cold));
        assert!(stages.contains(&("pod_sandbox_ready", 2)), "{stages:?}");
        assert!(stages.contains(&("pod_workspace_started", 2)), "{stages:?}");
        assert!(stages.contains(&("pod_dind_started", 3)), "{stages:?}");

        // A workspace-only Pod has one container stage.
        let workspace_only = PodStartTimeline {
            dind_started_at: None,
            running_at: at(8),
            ..cold_commodity_pod()
        };
        let stages = durations(&pod_stage_timings(&workspace_only, StartPath::Cold));
        assert!(stages.contains(&("pod_workspace_started", 1)), "{stages:?}");
        assert!(!stages.iter().any(|(name, _)| *name == "pod_dind_started"));

        // A restarted container leaves the Pod's running mark unknown: no
        // container stage, rather than one that absorbs another's time.
        let restarted = PodStartTimeline {
            workspace_started_at: None,
            running_at: None,
            ..cold_commodity_pod()
        };
        let stages = durations(&pod_stage_timings(&restarted, StartPath::Cold));
        assert!(
            !stages
                .iter()
                .any(|(name, _)| matches!(*name, "pod_workspace_started" | "pod_dind_started")),
            "{stages:?}"
        );
        assert!(stages.contains(&("pod_sandbox_ready", 3)), "{stages:?}");
    }

    #[test]
    fn a_bind_while_starting_is_a_resume_not_a_cold_create() {
        // A retried start's bind: the resumed Sandbox was bound before, so
        // the binding check reports it cold.
        assert_eq!(
            bind_stage_path("starting", StartPath::Cold),
            Some(StartPath::Resume)
        );
        assert_eq!(
            bind_stage_path("starting", StartPath::Warm),
            Some(StartPath::Resume)
        );
        assert_eq!(
            bind_stage_path("creating", StartPath::Cold),
            Some(StartPath::Cold)
        );
        assert_eq!(
            bind_stage_path("creating", StartPath::Warm),
            Some(StartPath::Warm)
        );
        for outside_a_start in ["running", "resizing", "pending", "stopped"] {
            assert_eq!(bind_stage_path(outside_a_start, StartPath::Cold), None);
        }
    }

    #[test]
    fn profile_follows_the_isolation_tier_and_recorded_profile_before_the_process_default() {
        let cfg = SandboxWorkerCfg {
            runtime_profile: "commodity".into(),
            ..Default::default()
        };
        assert_eq!(
            start_profile_for(&cfg, "standard", ""),
            StartProfile::Commodity
        );
        assert_eq!(
            start_profile_for(&cfg, "standard", "standard"),
            StartProfile::Standard
        );
        assert_eq!(
            start_profile_for(&cfg, "standard", "commodity"),
            StartProfile::Commodity
        );
        assert_eq!(
            start_profile_for(&cfg, "confidential", "standard"),
            StartProfile::Confidential
        );
        assert_eq!(
            start_profile_for(&cfg, "unsupported", "standard"),
            StartProfile::Other
        );
    }

    #[test]
    fn only_a_create_records_milestones() {
        for path in [StartPath::Cold, StartPath::Warm] {
            assert_eq!(create_milestone_path("pending", path), Some(path));
            assert_eq!(create_milestone_path("creating", path), Some(path));
            assert_eq!(create_milestone_path("starting", path), None);
            assert_eq!(create_milestone_path("running", path), None);
        }
    }

    #[test]
    fn since_accepted_joins_the_row_metadata_only_when_read() {
        let metadata = Some(serde_json::json!({ "duration_ms": 7 }));
        assert_eq!(with_since_accepted(metadata.clone(), None), metadata);
        assert_eq!(
            with_since_accepted(metadata, Some(Duration::from_micros(41_600))),
            Some(serde_json::json!({ "duration_ms": 7, "since_accepted_ms": 41 }))
        );
        assert_eq!(
            with_since_accepted(None, Some(Duration::from_millis(9))),
            Some(serde_json::json!({ "since_accepted_ms": 9 }))
        );
    }

    #[test]
    fn cold_reason_metadata_is_recorded_only_on_cold_starts() {
        let stages = pod_stage_timings(&cold_commodity_pod(), StartPath::Cold);
        let stage = &stages[0];

        for (reason, expected) in [
            (ColdStartReason::NoReadySandbox, "no_ready_sandbox"),
            (ColdStartReason::ImageNotWarm, "image_not_warm"),
            (ColdStartReason::WarmPoolDisabled, "warm_pool_disabled"),
            (ColdStartReason::SourceSnapshot, "source_snapshot"),
            (ColdStartReason::ConfidentialTier, "confidential_tier"),
        ] {
            let cold = stage.metadata("pod-uid-1", StartPath::Cold, Some(reason));
            assert_eq!(cold["start_path"], "cold");
            assert_eq!(cold["cold_reason"], expected);

            // Warm and resume starts must never emit cold_reason even if a
            // caller passes one.
            for non_cold in [StartPath::Warm, StartPath::Resume] {
                let meta = stage.metadata("pod-uid-1", non_cold, Some(reason));
                assert_eq!(meta["start_path"], non_cold.as_str());
                assert!(
                    meta.get("cold_reason").is_none(),
                    "non-cold path {non_cold:?} must omit cold_reason: {meta}"
                );
            }
        }

        // Fallback cold start with no known reason omits cold_reason.
        let fallback = stage.metadata("pod-uid-1", StartPath::Cold, None);
        assert_eq!(fallback["start_path"], "cold");
        assert!(fallback.get("cold_reason").is_none());
    }

    #[test]
    fn cold_start_reason_for_route_maps_warm_pool_disabled_custom_image_and_exhausted_pool() {
        let disabled_empty = SandboxWorkerCfg::default();
        let disabled_zero = SandboxWorkerCfg {
            warm_pool_shapes: "2000m/8192Mi/120Gi=0".into(),
            ..Default::default()
        };
        let enabled = SandboxWorkerCfg {
            warm_pool_shapes: "2000m/8192Mi/120Gi=2,4000m/16384Mi/120Gi=0".into(),
            ..Default::default()
        };

        assert!(!warm_pools_enabled(&disabled_empty));
        assert!(!warm_pools_enabled(&disabled_zero));
        assert!(warm_pools_enabled(&enabled));

        // Warm pool turned off (unset or all zero members) -> warm_pool_disabled.
        for cfg in [&disabled_empty, &disabled_zero] {
            assert_eq!(
                cold_start_reason_for_route(cfg, &Route::Cold(ColdReason::Unconfigured), false),
                Some(ColdStartReason::WarmPoolDisabled)
            );
            assert_eq!(
                cold_start_reason_for_route(cfg, &Route::Cold(ColdReason::Shape), false),
                Some(ColdStartReason::WarmPoolDisabled)
            );
            assert_eq!(
                resolve_cold_start_reason(cfg, StartPath::Cold, None),
                Some(ColdStartReason::WarmPoolDisabled)
            );
        }

        // Custom / non-warm-kept image with warm pools enabled -> image_not_warm.
        assert_eq!(
            cold_start_reason_for_route(&enabled, &Route::Cold(ColdReason::Image), false),
            Some(ColdStartReason::ImageNotWarm)
        );

        // Warm-eligible image with unpooled size, empty/exhausted direct or
        // legacy warm pool, rotation, or reclaim -> no_ready_sandbox.
        assert_eq!(
            cold_start_reason_for_route(&enabled, &Route::Cold(ColdReason::Revision), true),
            Some(ColdStartReason::NoReadySandbox)
        );
        assert_eq!(
            cold_start_reason_for_route(
                &enabled,
                &Route::Pool {
                    name: "cw-pool-2000m-8192mi-120gi-abcd1234".into(),
                },
                false,
            ),
            Some(ColdStartReason::NoReadySandbox)
        );
        for reason in [
            ColdReason::Shape,
            ColdReason::Revision,
            ColdReason::StaleMembers,
            ColdReason::Unavailable,
            ColdReason::Reclaimed,
        ] {
            assert_eq!(
                cold_start_reason_for_route(&enabled, &Route::Cold(reason), false),
                Some(ColdStartReason::NoReadySandbox),
                "{reason:?}"
            );
        }

        // Snapshot restores and confidential tier map to dedicated cold reasons.
        assert_eq!(
            cold_start_reason_for_route(&enabled, &Route::Cold(ColdReason::SourceSnapshot), false),
            Some(ColdStartReason::SourceSnapshot)
        );
        assert_eq!(
            cold_start_reason_for_route(&enabled, &Route::Cold(ColdReason::Tier), false),
            Some(ColdStartReason::ConfidentialTier)
        );

        // Cluster-internal reasons fall back cleanly to None.
        for reason in [
            ColdReason::DedicatedCpu,
            ColdReason::Identity,
            ColdReason::Rendering,
            ColdReason::Controller,
        ] {
            assert_eq!(
                cold_start_reason_for_route(&enabled, &Route::Cold(reason), false),
                None,
                "{reason:?}"
            );
        }

        // Non-cold paths resolve to None even if a reason was captured.
        assert_eq!(
            resolve_cold_start_reason(
                &enabled,
                StartPath::Warm,
                Some(ColdStartReason::NoReadySandbox)
            ),
            None
        );
        assert_eq!(
            resolve_cold_start_reason(
                &disabled_empty,
                StartPath::Resume,
                Some(ColdStartReason::WarmPoolDisabled)
            ),
            None
        );
        // Cold path preserves captured reason when warm pools are enabled.
        assert_eq!(
            resolve_cold_start_reason(
                &enabled,
                StartPath::Cold,
                Some(ColdStartReason::ImageNotWarm)
            ),
            Some(ColdStartReason::ImageNotWarm)
        );
        assert_eq!(
            resolve_cold_start_reason(&enabled, StartPath::Cold, None),
            None
        );
    }

    #[test]
    fn runtime_config_warm_pool_settings_drive_cold_reason_tokens() {
        use crate::sandbox::runtime_config::{
            SandboxRuntimeConfig, WarmPoolEntryConfig, WarmPoolJsonConfig,
        };

        let mut cfg = SandboxWorkerCfg {
            runtime_config: Some(SandboxRuntimeConfig {
                default_profile: "standard".into(),
                standard: None,
                confidential: None,
                warm_pool: None,
            }),
            ..Default::default()
        };
        assert!(!warm_pools_enabled(&cfg));
        assert_eq!(
            cold_start_reason_for_route(&cfg, &Route::Cold(ColdReason::Unconfigured), false),
            Some(ColdStartReason::WarmPoolDisabled)
        );

        cfg.runtime_config = Some(SandboxRuntimeConfig {
            default_profile: "standard".into(),
            standard: None,
            confidential: None,
            warm_pool: Some(WarmPoolJsonConfig {
                max_node_percent: None,
                pools: vec![WarmPoolEntryConfig {
                    cpu_millicores: 2000,
                    memory_mib: 8192,
                    disk_gib: 120,
                    members: 0,
                    profile: Some("standard".into()),
                    preload: None,
                }],
            }),
        });
        assert!(!warm_pools_enabled(&cfg));
        assert_eq!(
            cold_start_reason_for_route(&cfg, &Route::Cold(ColdReason::Shape), false),
            Some(ColdStartReason::WarmPoolDisabled)
        );

        cfg.runtime_config = Some(SandboxRuntimeConfig {
            default_profile: "standard".into(),
            standard: None,
            confidential: None,
            warm_pool: Some(WarmPoolJsonConfig {
                max_node_percent: None,
                pools: vec![WarmPoolEntryConfig {
                    cpu_millicores: 2000,
                    memory_mib: 8192,
                    disk_gib: 120,
                    members: 2,
                    profile: Some("standard".into()),
                    preload: None,
                }],
            }),
        });
        assert!(warm_pools_enabled(&cfg));
        let stages = pod_stage_timings(&cold_commodity_pod(), StartPath::Cold);
        let meta = stages[0].metadata(
            "pod-uid-1",
            StartPath::Cold,
            cold_start_reason_for_route(&cfg, &Route::Cold(ColdReason::Image), false),
        );
        assert_eq!(meta["cold_reason"], "image_not_warm");
    }
}
