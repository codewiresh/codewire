//! Sandbox billing-session lifecycle controller.
//!
//! Opens and closes `sandbox_running_sessions` rows as a Sandbox CR
//! starts (Ready) and stops (terminated / deleted / suspended). The
//! aggregation side (`AggregateMonthlyUsage`) already lives in
//! `codewire-billing::metering`; this is the writer that produces the
//! rows that aggregation reads.
//!
//! ## Informer → poll adaptation
//!
//! The Go controller registers a k8s shared informer over Sandboxes
//! (Add/Update → `reconcile`, Delete → `CloseByName`) and, after the
//! initial cache sync, runs `recoverOpenSessions` to close DB rows whose
//! Sandbox no longer exists. The Rust orchestration substitutes a
//! leader-gated poll for every watch it owns (`wait_for_ready`,
//! `sandbox_liveness_loop`), so this is a poll loop: each tick lists all
//! Sandboxes, reconciles each (open/heartbeat or close), then runs the
//! recovery sweep over the open DB rows. Because the recovery sweep runs
//! every tick (not just at startup), the explicit DeleteFunc branch from
//! Go is unnecessary — a vanished Sandbox is closed by the sweep with
//! reason `controller_lost_track`. (Go closes deletes immediately with
//! reason `deleted`; the steady-state row shape is identical, only the
//! close reason for a hard-deleted CR differs. Documented accepted drift.)
//!
//! ## Billing opens at bind (Program #2238 C3)
//!
//! Owner decision, 2026-10-02: a session opens at the environment's
//! claim-time binding, for every sandbox, cold or pool-born. A Ready Sandbox
//! opens a row only while the environment's live binding names this exact
//! Sandbox (`sandbox_workspace_bindings.sandbox_uid`), and the row starts at
//! that binding's `bound_at`, never before the Sandbox's previous session
//! ended. An unclaimed warm-pool member, and an adopted one that is not bound
//! yet, is never billed: it has no binding. An already open row keeps its
//! heartbeat, so a Pod replaced while running is billed without a gap.
//!
//! ## Gating
//!
//! Runs when `billing-session` is in `WORKER_LOOPS` (the default), under
//! the orchestration leader. The `ON CONFLICT (runtime_type, runtime_uid)
//! WHERE ended_at IS NULL` upsert is idempotent, so a concurrent writer
//! (e.g. the legacy Go controller during a deploy overlap) cannot corrupt
//! a row.

use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use prometheus::{
    IntCounterVec, IntGauge, IntGaugeVec, Opts, register_int_counter_vec, register_int_gauge,
    register_int_gauge_vec,
};
use sqlx::{PgPool, Row};

use super::WorkerContext;
use super::loops::Leadership;
use crate::runtime::{MemberPhase as Phase, Placement, Resources, RuntimeDriver, RuntimeMember};
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;

/// Mirrors the retired Go billing-session controller's default
/// `ResyncInterval` of `time.Minute`.
pub const BILLING_SESSION_INTERVAL: Duration = Duration::from_secs(60);

/// Mirrors `sessions.Identity`.
#[derive(Debug, Clone)]
pub(crate) struct Identity {
    pub(crate) environment_id: String,
    pub(crate) org_id: String,
    pub(crate) runtime_tier: String,
    pub(crate) runtime_uid: String,
    pub(crate) runtime_name: String,
    pub(crate) namespace: String,
    /// True once the environment has entered `destroying`/`destroyed` or its
    /// `desired_state` is `destroyed`: never open or advance billing (#7399).
    pub(crate) destroying_or_destroyed: bool,
}

#[derive(Debug)]
enum IdentityResolution {
    NotManaged,
    Resolved(Identity),
    Unresolved(&'static str),
}

static UNRESOLVED_IDENTITIES: OnceLock<IntCounterVec> = OnceLock::new();
static UNBILLABLE_RUNNING: OnceLock<IntGauge> = OnceLock::new();
static ACTIVE_SANDBOXES: OnceLock<IntGaugeVec> = OnceLock::new();

const RUNTIME_TIERS: [&str; 4] = ["standard", "gvisor", "reserved", "confidential"];

fn normalize_runtime_tier(raw: &str) -> &'static str {
    match raw {
        "gvisor" => "gvisor",
        "reserved" => "reserved",
        "confidential" => "confidential",
        _ => "standard",
    }
}

fn active_sandboxes_metric() -> &'static IntGaugeVec {
    ACTIVE_SANDBOXES.get_or_init(|| {
        register_int_gauge_vec!(
            Opts::new(
                "codewire_billing_active_sandboxes",
                "Current running, bound Codewire Sandboxes by runtime_tier."
            ),
            &["runtime_tier"]
        )
        .expect("active sandboxes billing metric registration must be unique")
    })
}

fn record_active_sandboxes(counts: &[(&str, i64)]) {
    let metric = active_sandboxes_metric();
    for tier in RUNTIME_TIERS {
        let count = counts
            .iter()
            .filter(|(label, _)| *label == tier)
            .map(|(_, value)| *value)
            .sum();
        metric.with_label_values(&[tier]).set(count);
    }
}

fn unresolved_identities_metric() -> &'static IntCounterVec {
    UNRESOLVED_IDENTITIES.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                "codewire_billing_identity_resolution_failures_total",
                "Running Codewire Sandboxes whose billable identity could not be resolved."
            ),
            &["reason"]
        )
        .expect("billing identity metric registration must be unique")
    })
}

static AWAITING_BIND: OnceLock<IntGauge> = OnceLock::new();

fn awaiting_bind_metric() -> &'static IntGauge {
    AWAITING_BIND.get_or_init(|| {
        register_int_gauge!(
            "codewire_billing_awaiting_bind_sandboxes",
            "Ready Codewire Sandboxes whose environment has not bound them yet, so nothing is billed."
        )
        .expect("awaiting-bind billing metric registration must be unique")
    })
}

fn unbillable_running_metric() -> &'static IntGauge {
    UNBILLABLE_RUNNING.get_or_init(|| {
        register_int_gauge!(
            "codewire_billing_unbillable_running_environments",
            "Current running Codewire Sandboxes that lack a resolved billable identity."
        )
        .expect("unbillable billing metric registration must be unique")
    })
}

/// Mirrors `sessions.OpenSession`.
struct OpenSession {
    id: String,
    runtime_uid: String,
    last_observed_at: time::OffsetDateTime,
}

// ── resources.go ───────────────────────────────────────────────────────

fn replace_workspace_billing_resources(
    workspace: &Resources,
    declared: Resources,
    applied_cpu_millicores: i32,
    applied_memory_mib: i32,
    applied_disk_gib: i32,
) -> Resources {
    Resources {
        cpu_millicores: declared.cpu_millicores - workspace.cpu_millicores + applied_cpu_millicores,
        memory_mib: declared.memory_mib - workspace.memory_mib + applied_memory_mib,
        disk_gib: declared.disk_gib - workspace.disk_gib + applied_disk_gib,
        runtime_class: declared.runtime_class,
    }
}

/// The declared resources with the workspace disk at the environment's
/// applied size, never below the size its volume claim template declares
/// (a PVC never shrinks below it).
fn bill_applied_workspace_disk(
    workspace: &Resources,
    declared: Resources,
    applied_disk_gb: Option<i32>,
) -> Resources {
    let disk_gib = applied_disk_gb.map_or(workspace.disk_gib, |applied| {
        applied.max(workspace.disk_gib)
    });
    replace_workspace_billing_resources(
        workspace,
        declared,
        workspace.cpu_millicores,
        workspace.memory_mib,
        disk_gib,
    )
}

/// Freeze an open billing session while a resize is active. Once a failed
/// operation is terminal, charge the durable last-applied workspace resources
/// even if Kubernetes desired-state rollback is still converging. Only the
/// latest operation counts: a later completed resize supersedes an earlier
/// failure.
///
/// Otherwise the workspace disk is the environment's applied size, the one
/// the dashboard and CLI show. A Sandbox's volume claim template is immutable,
/// so after a disk grows it still names the size the environment was created
/// with, while the PVC has the grown size (#3554).
async fn resize_billing_resources(
    pool: &PgPool,
    environment_id: &str,
    workspace: &Resources,
    declared: Resources,
) -> anyhow::Result<Resources> {
    let operation: Option<(String, i32, i32, i32)> = sqlx::query_as(
        "SELECT state, last_applied_cpu_millicores, last_applied_memory_mb,
                last_applied_disk_gb
           FROM environment_resize_operations
          WHERE environment_id = $1
          ORDER BY created_at DESC
          LIMIT 1",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await?;
    let Some((state, cpu, memory, disk)) = operation.filter(|(state, ..)| {
        matches!(
            state.as_str(),
            "pending" | "applying" | "restarting" | "failed"
        )
    }) else {
        let applied_disk_gb: Option<i32> =
            sqlx::query_scalar("SELECT disk_gb FROM environments WHERE id = $1")
                .bind(environment_id)
                .fetch_optional(pool)
                .await?;
        return Ok(bill_applied_workspace_disk(
            workspace,
            declared,
            applied_disk_gb,
        ));
    };

    if state != "failed" {
        let existing: Option<(i32, i32, i32, Option<String>)> = sqlx::query_as(
            "SELECT cpu_millicores, memory_mib, disk_gib, runtime_class
               FROM sandbox_running_sessions
              WHERE environment_id = $1 AND ended_at IS NULL
              ORDER BY started_at DESC
              LIMIT 1",
        )
        .bind(environment_id)
        .fetch_optional(pool)
        .await?;
        if let Some((cpu_millicores, memory_mib, disk_gib, runtime_class)) = existing {
            return Ok(Resources {
                cpu_millicores,
                memory_mib,
                disk_gib,
                runtime_class,
            });
        }
    }

    Ok(replace_workspace_billing_resources(
        workspace, declared, cpu, memory, disk,
    ))
}

// ── store.go ───────────────────────────────────────────────────────────

/// Mirrors `Store.ResolveIdentity`: derive (env, org, uid, name, ns) from
/// the member, falling back to the `sandbox_environment_backend`
/// claim-uid join and the `environments` org lookup. Returns `Ok(None)`
/// when the Sandbox is not a billable Codewire environment (the Go
/// `(Identity{}, false, nil)` path).
async fn resolve_identity(
    pool: &PgPool,
    member: &RuntimeMember,
) -> anyhow::Result<IdentityResolution> {
    // A snapshot's clearing Sandbox has a claim but no environment, and bills
    // nothing.
    if member.snapshot_clearing {
        return Ok(IdentityResolution::NotManaged);
    }
    let namespace = member.namespace.as_str();
    let runtime_name = member.name.as_str();
    let runtime_uid = member.uid.as_str();
    let mut env_id = member.environment_id.clone();
    let mut org_id = member.organization_id.clone();
    let claim_uid = member.claim_uid.as_str();

    if env_id.is_empty() && !claim_uid.is_empty() {
        let row = sqlx::query(
            "SELECT environment_id
               FROM sandbox_environment_backend
              WHERE sandbox_claim_uid = $1 AND namespace = $2",
        )
        .bind(claim_uid)
        .bind(namespace)
        .fetch_optional(pool)
        .await
        .map_err(|e| anyhow::anyhow!("resolve environment by claim uid: {e}"))?;
        match row {
            None => return Ok(IdentityResolution::Unresolved("claim_not_found")),
            Some(r) => env_id = r.try_get::<String, _>(0).unwrap_or_default(),
        }
    }
    if env_id.is_empty() {
        return Ok(IdentityResolution::NotManaged);
    }

    let row = sqlx::query(
        "SELECT e.org_id, e.isolation_tier, e.state, e.desired_state, e.dedicated_cpu
           FROM environments AS e
          WHERE e.id = $1",
    )
    .bind(&env_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| anyhow::anyhow!("resolve environment billing identity: {e}"))?;
    let Some(row) = row else {
        return Ok(IdentityResolution::Unresolved("environment_not_found"));
    };
    let stored_org_id: String = row.try_get(0).unwrap_or_default();
    let isolation_tier: String = row.try_get(1).unwrap_or_default();
    let env_state: String = row.try_get(2).unwrap_or_default();
    let desired_state: String = row.try_get(3).unwrap_or_default();
    let dedicated_cpu: bool = row.try_get(4).unwrap_or(false);
    let runtime_tier = if isolation_tier == "standard" && dedicated_cpu {
        "reserved".to_owned()
    } else {
        isolation_tier
    };
    let destroying_or_destroyed =
        matches!(env_state.as_str(), "destroying" | "destroyed") || desired_state == "destroyed";
    if org_id.is_empty() {
        org_id = stored_org_id;
    } else if org_id != stored_org_id {
        return Ok(IdentityResolution::Unresolved("organization_mismatch"));
    }

    if org_id.is_empty()
        || runtime_uid.is_empty()
        || runtime_name.is_empty()
        || namespace.is_empty()
    {
        return Ok(IdentityResolution::Unresolved("invalid_runtime_identity"));
    }

    Ok(IdentityResolution::Resolved(Identity {
        environment_id: env_id,
        org_id,
        runtime_tier,
        runtime_uid: runtime_uid.to_string(),
        runtime_name: runtime_name.to_string(),
        namespace: namespace.to_string(),
        destroying_or_destroyed,
    }))
}

/// What [`open_or_heartbeat`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionWrite {
    /// The open row was refreshed.
    Heartbeat,
    /// A row opened at the binding's `bound_at`.
    Opened,
    /// No open row and no live binding of this Sandbox: nothing is billed.
    AwaitingBind,
}

/// Heartbeat the open row for this runtime UID, or open one at bind.
///
/// An open row (keyed by the partial unique index `(runtime_type,
/// runtime_uid) WHERE ended_at IS NULL`) refreshes its resources and
/// `last_observed_at`, which never moves back: a paused session is observed
/// only up to its latest pause record. Otherwise a row opens only while the environment's
/// live binding names this Sandbox, starting at that binding's `bound_at`,
/// no earlier than the Sandbox's last closed session and no later than this
/// observation.
pub(crate) async fn open_or_heartbeat(
    pool: &PgPool,
    id: &Identity,
    res: &Resources,
    observed_at: time::OffsetDateTime,
) -> anyhow::Result<SessionWrite> {
    let refreshed = sqlx::query(
        r#"UPDATE sandbox_running_sessions s SET
               environment_id = $1,
               organization_id = $2,
               runtime_name = $4,
               runtime_namespace = $5,
               cpu_millicores = $6,
               memory_mib = $7,
               disk_gib = $8,
               runtime_class = $9,
               runtime_tier = $10,
               last_observed_at = GREATEST(s.last_observed_at, $11),
               updated_at = $11
           FROM environments e
           WHERE s.runtime_type = 'sandbox'
             AND s.runtime_uid = $3
             AND s.ended_at IS NULL
             AND e.id = $1
             AND e.state NOT IN ('destroying', 'destroyed')
             AND e.desired_state <> 'destroyed'"#,
    )
    .bind(&id.environment_id)
    .bind(&id.org_id)
    .bind(&id.runtime_uid)
    .bind(&id.runtime_name)
    .bind(&id.namespace)
    .bind(res.cpu_millicores)
    .bind(res.memory_mib)
    .bind(res.disk_gib)
    .bind(&res.runtime_class)
    .bind(&id.runtime_tier)
    .bind(observed_at)
    .execute(pool)
    .await
    .map_err(|e| anyhow::anyhow!("heartbeat sandbox session: {e}"))?
    .rows_affected();
    if refreshed > 0 {
        return Ok(SessionWrite::Heartbeat);
    }
    let opened = sqlx::query(
        r#"WITH bound AS (
               SELECT w.bound_at
                 FROM sandbox_environment_backend b
                 JOIN environments e
                   ON e.id = b.environment_id
                  AND e.state NOT IN ('destroying', 'destroyed')
                  AND e.desired_state <> 'destroyed'
                 JOIN sandbox_workspace_bindings w
                   ON w.environment_id = b.environment_id
                  AND w.pod_uid = b.pod_uid
                  AND w.released_at IS NULL
                WHERE b.environment_id = $1
                  AND b.bound_at IS NOT NULL
                  AND w.sandbox_uid = $3
           ), previous AS (
               SELECT max(ended_at) AS ended_at
                 FROM sandbox_running_sessions
                WHERE runtime_type = 'sandbox' AND runtime_uid = $3
           )
           INSERT INTO sandbox_running_sessions (
               environment_id, organization_id, runtime_type, runtime_uid, runtime_name,
               runtime_namespace, cpu_millicores, memory_mib, disk_gib, runtime_class, runtime_tier,
               started_at, last_observed_at, updated_at
           )
           SELECT $1, $2, 'sandbox', $3, $4, $5, $6, $7, $8, $9, $10,
                  LEAST($11, GREATEST(bound.bound_at, COALESCE(previous.ended_at, bound.bound_at))),
                  $11, $11
             FROM bound CROSS JOIN previous
           ON CONFLICT (runtime_type, runtime_uid) WHERE ended_at IS NULL
           DO UPDATE SET
               environment_id = EXCLUDED.environment_id,
               organization_id = EXCLUDED.organization_id,
               runtime_name = EXCLUDED.runtime_name,
               runtime_namespace = EXCLUDED.runtime_namespace,
               cpu_millicores = EXCLUDED.cpu_millicores,
               memory_mib = EXCLUDED.memory_mib,
               disk_gib = EXCLUDED.disk_gib,
               runtime_class = EXCLUDED.runtime_class,
               runtime_tier = EXCLUDED.runtime_tier,
               last_observed_at = EXCLUDED.last_observed_at,
               updated_at = EXCLUDED.updated_at"#,
    )
    .bind(&id.environment_id)
    .bind(&id.org_id)
    .bind(&id.runtime_uid)
    .bind(&id.runtime_name)
    .bind(&id.namespace)
    .bind(res.cpu_millicores)
    .bind(res.memory_mib)
    .bind(res.disk_gib)
    .bind(&res.runtime_class)
    .bind(&id.runtime_tier)
    .bind(observed_at)
    .execute(pool)
    .await
    .map_err(|e| anyhow::anyhow!("open sandbox session at bind: {e}"))?
    .rows_affected();
    Ok(if opened > 0 {
        SessionWrite::Opened
    } else {
        SessionWrite::AwaitingBind
    })
}

/// Mirrors `Store.CloseByUID`: set `ended_at`/`end_reason` on the open row
/// for this runtime UID. No-op when the UID is empty or already closed.
/// A row never ends before it was last observed running, so a draw already
/// made up to that observation stays within the session.
async fn close_by_uid(
    pool: &PgPool,
    runtime_uid: &str,
    reason: &str,
    ended_at: time::OffsetDateTime,
) -> anyhow::Result<()> {
    if runtime_uid.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"UPDATE sandbox_running_sessions
              SET ended_at = GREATEST(last_observed_at, $1), end_reason = $2,
                  updated_at = NOW()
            WHERE runtime_type = 'sandbox'
              AND runtime_uid = $3
              AND ended_at IS NULL"#,
    )
    .bind(ended_at)
    .bind(reason)
    .bind(runtime_uid)
    .execute(pool)
    .await
    .map_err(|e| anyhow::anyhow!("close sandbox session by uid: {e}"))?;
    Ok(())
}

/// Closes any open session for `runtime_uid` at its `last_observed_at`
/// (never advancing past what was already observed running, #5675 / #7399).
async fn close_at_last_observed_by_uid(
    pool: &PgPool,
    runtime_uid: &str,
    reason: &str,
) -> anyhow::Result<()> {
    if runtime_uid.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"UPDATE sandbox_running_sessions
              SET ended_at = COALESCE(ended_at, last_observed_at),
                  end_reason = COALESCE(end_reason, $1),
                  updated_at = NOW()
            WHERE runtime_type = 'sandbox'
              AND runtime_uid = $2
              AND ended_at IS NULL"#,
    )
    .bind(reason)
    .bind(runtime_uid)
    .execute(pool)
    .await
    .map_err(|e| anyhow::anyhow!("close sandbox session at last observed: {e}"))?;
    Ok(())
}

/// Mirrors `Store.ListOpen`: open rows in (or across, when `namespace` is
/// empty) the namespace, for the recovery sweep.
async fn list_open(pool: &PgPool, namespace: &str) -> anyhow::Result<Vec<OpenSession>> {
    let rows = sqlx::query(
        r#"SELECT id, runtime_uid, last_observed_at
             FROM sandbox_running_sessions
            WHERE runtime_type = 'sandbox'
              AND ended_at IS NULL
              AND ($1 = '' OR runtime_namespace = $1)"#,
    )
    .bind(namespace)
    .fetch_all(pool)
    .await
    .map_err(|e| anyhow::anyhow!("list open sandbox sessions: {e}"))?;
    Ok(rows
        .into_iter()
        .map(|r| OpenSession {
            id: r.try_get("id").unwrap_or_default(),
            runtime_uid: r.try_get("runtime_uid").unwrap_or_default(),
            last_observed_at: r
                .try_get("last_observed_at")
                .unwrap_or_else(|_| time::OffsetDateTime::now_utc()),
        })
        .collect())
}

// ── controller.go ──────────────────────────────────────────────────────

/// One Sandbox's billing state this cycle, for the gauges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Reconciled {
    /// Running without a resolved billable identity.
    unbillable: bool,
    /// Running, resolved, but not bound: billing waits for the bind.
    awaiting_bind: bool,
    /// Running, resolved, and bound: its normalized `runtime_tier`.
    active_runtime_tier: Option<&'static str>,
}

/// Mirrors `handler.reconcile`: resolve identity, classify, then open at
/// bind or heartbeat (Running) or close (Terminated). Pending is a no-op.
async fn reconcile(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    member: &RuntimeMember,
) -> Reconciled {
    let name = member.name.as_str();
    let uid = member.uid.as_str();
    let phase = member.phase;
    let id = match resolve_identity(pool, member).await {
        Ok(IdentityResolution::Resolved(id)) => id,
        Ok(IdentityResolution::NotManaged) => return Reconciled::default(),
        Ok(IdentityResolution::Unresolved(reason)) => {
            if phase == Phase::Running {
                unresolved_identities_metric()
                    .with_label_values(&[reason])
                    .inc();
                tracing::error!(reason, runtime_uid = %uid, "billing_identity_unresolved");
                return Reconciled {
                    unbillable: true,
                    ..Reconciled::default()
                };
            }
            return Reconciled::default();
        }
        Err(e) => {
            if phase == Phase::Running {
                unresolved_identities_metric()
                    .with_label_values(&["database_error"])
                    .inc();
                tracing::error!(error = %e, runtime_uid = %uid, reason = "database_error", "billing_identity_unresolved");
                return Reconciled {
                    unbillable: true,
                    ..Reconciled::default()
                };
            }
            tracing::error!(error = %e, "billing-session: resolve identity");
            return Reconciled::default();
        }
    };
    if id.destroying_or_destroyed {
        // An environment in `destroying`/`destroyed` (or with
        // `desired_state = 'destroyed'`) must never accrue further usage
        // billing even if its Pod is still Running while external cleanup
        // runs or stalls (#7399). Close any lingering open session at its
        // last observed timestamp (#5675).
        if let Err(e) = close_at_last_observed_by_uid(pool, uid, "environment_destroyed").await {
            tracing::error!(
                environment_id = id.environment_id,
                sandbox = name,
                error = %e,
                "billing-session: close session for destroying environment"
            );
        }
        return Reconciled::default();
    }
    let now = time::OffsetDateTime::now_utc();
    match phase {
        Phase::Running => {
            // A `standard` Sandbox's session splits at its pause records
            // first; unread, it isn't observed further this poll.
            let observed = match pauses::advance(pool, runtime, &id, now).await {
                pauses::Records::NotStandard => now,
                pauses::Records::Observed(observed) => observed,
                pauses::Records::Unread => return Reconciled::default(),
            };
            let res = match resize_billing_resources(
                pool,
                &id.environment_id,
                &member.workspace,
                member.declared.clone(),
            )
            .await
            {
                Ok(resources) => resources,
                Err(error) => {
                    tracing::error!(environment_id = id.environment_id, sandbox = name, %error, "billing-session: resolve resize resources");
                    return Reconciled::default();
                }
            };
            match open_or_heartbeat(pool, &id, &res, observed).await {
                Ok(SessionWrite::AwaitingBind) => {
                    return Reconciled {
                        awaiting_bind: true,
                        ..Reconciled::default()
                    };
                }
                Ok(SessionWrite::Opened) => {
                    tracing::info!(
                        environment_id = id.environment_id,
                        sandbox = name,
                        "billing-session: session opened at bind"
                    );
                    return Reconciled {
                        active_runtime_tier: Some(normalize_runtime_tier(&id.runtime_tier)),
                        ..Reconciled::default()
                    };
                }
                Ok(SessionWrite::Heartbeat) => {
                    return Reconciled {
                        active_runtime_tier: Some(normalize_runtime_tier(&id.runtime_tier)),
                        ..Reconciled::default()
                    };
                }
                Err(e) => {
                    tracing::error!(environment_id = id.environment_id, sandbox = name, error = %e, "billing-session: open/heartbeat session");
                }
            }
        }
        Phase::Terminated => {
            let reason = if member.phase_reason.is_empty() {
                "not_billable"
            } else {
                member.phase_reason.as_str()
            };
            // Charging ends when the Sandbox stopped running, as it records
            // it, not when this poll noticed (owner, 2026-11-10, #3950).
            // Without a record it ends now.
            let ended_at = member.stopped_at.map_or(now, |stopped| stopped.min(now));
            // A stop's SIGTERM wakes a paused VM and its runtime records the
            // resume, so a `standard` session reads its last records first,
            // while its Pod's log can still be read; what's left is settled.
            pauses::advance(pool, runtime, &id, now).await;
            if let Err(error) = pauses::settle_end(pool, uid, ended_at).await {
                tracing::error!(environment_id = id.environment_id, sandbox = name, %error, "billing-session: settle a paused session's end");
            }
            if let Err(e) = close_by_uid(pool, uid, reason, ended_at).await {
                tracing::error!(environment_id = id.environment_id, sandbox = name, reason, error = %e, "billing-session: close session");
            }
        }
        Phase::Pending => {}
    }
    Reconciled::default()
}

/// Placement namespaces reconciled by [`run_cycle`].
///
/// Always includes the primary Kubernetes sandbox `namespace`, and adds
/// [`RUNTIME_PROFILE_METAL_V2`] when a `MetalDriver` is configured on
/// `runtime` (avoiding duplicates if `namespace` is already `"metal-v2"`).
fn billing_placements<'a>(runtime: &dyn RuntimeDriver, namespace: &'a str) -> Vec<&'a str> {
    let mut placements = vec![namespace];
    if runtime.has_metal_driver() && namespace != RUNTIME_PROFILE_METAL_V2 {
        placements.push(RUNTIME_PROFILE_METAL_V2);
    }
    placements
}

/// Namespaces scanned for hibernated storage billing sessions.
///
/// An empty `namespace` already matches every namespace in SQL; otherwise
/// include [`RUNTIME_PROFILE_METAL_V2`] alongside the primary K8s namespace so
/// hibernated `metal-v2` sandboxes are metered without colliding with K8s rows.
fn hibernated_namespaces(namespace: &str) -> Vec<&str> {
    let mut namespaces = vec![namespace];
    if !namespace.is_empty() && namespace != RUNTIME_PROFILE_METAL_V2 {
        namespaces.push(RUNTIME_PROFILE_METAL_V2);
    }
    namespaces
}

/// One reconcile cycle: list every Sandbox across the configured placements,
/// reconcile each, then close DB rows whose Sandbox is gone (mirrors
/// `recoverOpenSessions`, run every tick rather than only at cache sync — see
/// the module note).
async fn run_cycle(pool: &PgPool, runtime: &dyn RuntimeDriver, namespace: &str) {
    let placements = billing_placements(runtime, namespace);
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut listed_namespaces: Vec<&str> = Vec::with_capacity(placements.len());
    let mut unbillable_running = 0i64;
    let mut awaiting_bind = 0i64;
    let mut active_by_tier: [(&str, i64); 4] = RUNTIME_TIERS.map(|tier| (tier, 0));

    for placement_ns in &placements {
        let members = match runtime.list_members(&Placement::new(placement_ns)).await {
            Ok(members) => members,
            Err(e) => {
                tracing::error!(
                    namespace = placement_ns,
                    error = %e,
                    "billing-session: list sandboxes"
                );
                continue;
            }
        };
        listed_namespaces.push(placement_ns);
        for member in &members {
            if !member.uid.is_empty() {
                seen.insert(member.uid.clone());
            }
            let reconciled = reconcile(pool, runtime, member).await;
            unbillable_running += i64::from(reconciled.unbillable);
            awaiting_bind += i64::from(reconciled.awaiting_bind);
            if let Some(tier) = reconciled.active_runtime_tier
                && let Some((_, count)) =
                    active_by_tier.iter_mut().find(|(label, _)| *label == tier)
            {
                *count += 1;
            }
        }
    }

    let all_listed = listed_namespaces.len() == placements.len();
    if all_listed {
        unbillable_running_metric().set(unbillable_running);
        awaiting_bind_metric().set(awaiting_bind);
        record_active_sandboxes(&active_by_tier);
    }

    let recovery_namespaces: Vec<&str> = if namespace.is_empty() {
        if all_listed { vec![""] } else { Vec::new() }
    } else {
        listed_namespaces
    };
    for recovery_ns in recovery_namespaces {
        let open = match list_open(pool, recovery_ns).await {
            Ok(o) => o,
            Err(e) => {
                tracing::error!(
                    namespace = recovery_ns,
                    error = %e,
                    "billing-session: list open sessions for recovery"
                );
                continue;
            }
        };
        for row in open {
            if seen.contains(&row.runtime_uid) {
                continue;
            }
            if let Err(e) =
                // A vanished runtime stopped contributing billable usage when it
                // was last observed, not when a later recovery poll noticed it.
                close_by_uid(
                    pool,
                    &row.runtime_uid,
                    "controller_lost_track",
                    row.last_observed_at,
                )
                .await
            {
                tracing::error!(
                    session_id = row.id,
                    runtime_uid = row.runtime_uid,
                    error = %e,
                    "billing-session: recover missing session"
                );
            }
        }
    }

    let now = time::OffsetDateTime::now_utc();
    for hib_ns in hibernated_namespaces(namespace) {
        reconcile_hibernated_sessions(pool, hib_ns, now).await;
    }
}

/// Reconciles `rate_kind = 'hibernated'` billing sessions for `standard` and
/// `metal-v2` Sandboxes whose runtime is stopped and whose host-observed
/// `hibernated_at` mark is set (#6647, `docs/dev/BILLING.md`, "A hibernated
/// stretch"). Uses `runtime_type = 'sandbox_hibernate'` so hibernated storage
/// sessions never collide with live Sandbox sessions (`runtime_type = 'sandbox'`).
async fn reconcile_hibernated_sessions(pool: &PgPool, namespace: &str, now: time::OffsetDateTime) {
    #[derive(sqlx::FromRow)]
    struct HibernatedEnv {
        id: String,
        org_id: String,
        runtime_profile: String,
        isolation_tier: String,
        disk_gb: i32,
        hibernated_at: time::OffsetDateTime,
        namespace: String,
    }
    let hibernated: Vec<HibernatedEnv> = match sqlx::query_as(
        r#"SELECT e.id, e.org_id, e.runtime_profile, e.isolation_tier, e.disk_gb,
                  e.hibernated_at, b.namespace
             FROM environments e
             JOIN sandbox_environment_backend b ON b.environment_id = e.id
            WHERE e.runtime_profile IN ('standard', 'metal-v2')
              AND e.state = 'stopped'
              AND e.desired_state <> 'destroyed'
              AND e.hibernated_at IS NOT NULL
              AND ($1 = '' OR b.namespace = $1)"#,
    )
    .bind(namespace)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::error!(%error, "billing-session: list hibernated sandboxes");
            return;
        }
    };

    let mut active_uids = std::collections::HashSet::with_capacity(hibernated.len());
    for env in hibernated {
        let uid = format!(
            "hib:{}:{}",
            env.id,
            codewire_orchestration_core::time_util::unix_timestamp_millis(env.hibernated_at)
        );
        active_uids.insert(uid.clone());
        let started_at = env.hibernated_at.min(now);
        if let Err(error) = sqlx::query(
            r#"INSERT INTO sandbox_running_sessions (
                   environment_id, organization_id, runtime_type, runtime_uid, runtime_name,
                   runtime_namespace, cpu_millicores, memory_mib, disk_gib, runtime_class,
                   runtime_tier, started_at, last_observed_at, updated_at, rate_kind
               )
               VALUES ($1, $2, 'sandbox_hibernate', $3, $4, $5, 0, 0, $6, $7, $8, $9, $10, $10, 'hibernated')
               ON CONFLICT (runtime_type, runtime_uid) WHERE ended_at IS NULL
               DO UPDATE SET
                   disk_gib = EXCLUDED.disk_gib,
                   last_observed_at = GREATEST(sandbox_running_sessions.last_observed_at, EXCLUDED.last_observed_at),
                   updated_at = EXCLUDED.updated_at"#,
        )
        .bind(&env.id)
        .bind(&env.org_id)
        .bind(&uid)
        .bind(format!("hibernate-{}", env.id))
        .bind(&env.namespace)
        .bind(env.disk_gb)
        .bind(&env.runtime_profile)
        .bind(&env.isolation_tier)
        .bind(started_at)
        .bind(now)
        .execute(pool)
        .await
        {
            tracing::error!(environment_id = env.id, %error, "billing-session: upsert hibernated session");
        }
    }

    #[derive(sqlx::FromRow)]
    struct OpenHibernatedSession {
        id: String,
        runtime_uid: String,
        destroying_or_destroyed: bool,
    }
    let open_hibernated: Vec<OpenHibernatedSession> = match sqlx::query_as(
        r#"SELECT s.id,
                  s.runtime_uid,
                  (e.state IN ('destroying', 'destroyed')
                   OR e.desired_state = 'destroyed') AS destroying_or_destroyed
             FROM sandbox_running_sessions s
             JOIN environments e ON e.id = s.environment_id
            WHERE s.runtime_type = 'sandbox_hibernate'
              AND s.ended_at IS NULL
              AND ($1 = '' OR s.runtime_namespace = $1)"#,
    )
    .bind(namespace)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::error!(%error, "billing-session: list open hibernated sessions");
            return;
        }
    };
    for session in open_hibernated {
        if active_uids.contains(&session.runtime_uid) {
            continue;
        }
        let result = if session.destroying_or_destroyed {
            sqlx::query(
                r#"UPDATE sandbox_running_sessions
                      SET ended_at = COALESCE(ended_at, last_observed_at),
                          end_reason = COALESCE(end_reason, 'environment_destroyed'),
                          updated_at = NOW()
                    WHERE id = $1 AND ended_at IS NULL"#,
            )
            .bind(&session.id)
            .execute(pool)
            .await
        } else {
            sqlx::query(
                r#"UPDATE sandbox_running_sessions
                      SET ended_at = GREATEST(last_observed_at, $2),
                          end_reason = 'hibernate_ended',
                          updated_at = NOW()
                    WHERE id = $1 AND ended_at IS NULL"#,
            )
            .bind(&session.id)
            .bind(now)
            .execute(pool)
            .await
        };
        if let Err(error) = result {
            tracing::error!(session_id = session.id, %error, "billing-session: close ended hibernated session");
        }
    }
}

/// Leader-gated poll loop. Mirrors `StartSandboxController`'s guards (no
/// kube client / no pool → skip) and resync cadence.
pub(crate) async fn billing_session_loop(
    ctx: Arc<WorkerContext>,
    leadership: Arc<Leadership>,
    namespace: String,
) {
    let Some(runtime) = ctx.runtime.clone() else {
        tracing::info!("billing-session: sandbox client unavailable, skipping");
        return;
    };
    tracing::info!(namespace, "billing-session controller: started");
    let mut ticker = tokio::time::interval(BILLING_SESSION_INTERVAL);
    ticker.tick().await; // align with Go's NewTicker (first fire after interval)
    loop {
        ticker.tick().await;
        let Some(_pass) = leadership.pass() else {
            continue;
        };
        run_cycle(&ctx.pool, runtime.as_ref(), &namespace).await;
    }
}

#[path = "billing_sessions/pause_split.rs"]
pub(crate) mod pause_split;
#[path = "billing_sessions/pauses.rs"]
mod pauses;

#[cfg(test)]
#[path = "billing_sessions/database_tests.rs"]
mod database_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(cpu_millicores: i32, memory_mib: i32, disk_gib: i32) -> Resources {
        Resources {
            cpu_millicores,
            memory_mib,
            disk_gib,
            runtime_class: None,
        }
    }

    #[test]
    fn a_shared_workspace_is_billed_for_its_full_vcpus() {
        let workspace = workspace(2000, 8192, 80);
        let declared = Resources {
            cpu_millicores: 2500,
            memory_mib: 9216,
            disk_gib: 80,
            runtime_class: None,
        };

        let resized =
            replace_workspace_billing_resources(&workspace, declared.clone(), 4000, 16384, 80);
        assert_eq!(resized.cpu_millicores, 4500);

        let unchanged = bill_applied_workspace_disk(&workspace, declared, Some(80));
        assert_eq!(unchanged.cpu_millicores, 2500);
    }

    #[test]
    fn resize_billing_replaces_only_workspace_resources() {
        let workspace = workspace(4000, 8192, 40);
        let declared = Resources {
            cpu_millicores: 4250,
            memory_mib: 8704,
            disk_gib: 40,
            runtime_class: Some("commodity".into()),
        };
        let applied = replace_workspace_billing_resources(&workspace, declared, 2000, 4096, 30);

        assert_eq!(applied.cpu_millicores, 2250);
        assert_eq!(applied.memory_mib, 4608);
        assert_eq!(applied.disk_gib, 30);
        assert_eq!(applied.runtime_class.as_deref(), Some("commodity"));
    }

    #[test]
    fn a_grown_disk_is_billed_at_its_applied_size() {
        let workspace = workspace(2000, 8192, 80);
        let declared = Resources {
            cpu_millicores: 2500,
            memory_mib: 9216,
            disk_gib: 80,
            runtime_class: None,
        };

        // The Sandbox still declares 80 Gi after the PVC grew to 120 Gi.
        let grown = bill_applied_workspace_disk(&workspace, declared.clone(), Some(120));
        assert_eq!(grown.disk_gib, 120);
        assert_eq!(grown.cpu_millicores, 2500);
        assert_eq!(grown.memory_mib, 9216);

        let unchanged = bill_applied_workspace_disk(&workspace, declared.clone(), Some(80));
        assert_eq!(unchanged.disk_gib, 80);
        let unknown = bill_applied_workspace_disk(&workspace, declared.clone(), None);
        assert_eq!(unknown.disk_gib, 80);
        let below = bill_applied_workspace_disk(&workspace, declared, Some(10));
        assert_eq!(below.disk_gib, 80);
    }

    #[test]
    fn normalize_runtime_tier_maps_to_closed_label_set() {
        assert_eq!(normalize_runtime_tier("standard"), "standard");
        assert_eq!(normalize_runtime_tier("gvisor"), "gvisor");
        assert_eq!(normalize_runtime_tier("reserved"), "reserved");
        assert_eq!(normalize_runtime_tier("confidential"), "confidential");
        assert_eq!(normalize_runtime_tier(""), "standard");
        assert_eq!(normalize_runtime_tier("unknown-tier"), "standard");
    }

    #[test]
    fn record_active_sandboxes_updates_and_resets_every_runtime_tier() {
        record_active_sandboxes(&[("gvisor", 3), ("standard", 2), ("reserved", 1)]);
        let metric = active_sandboxes_metric();
        assert_eq!(metric.with_label_values(&["gvisor"]).get(), 3);
        assert_eq!(metric.with_label_values(&["standard"]).get(), 2);
        assert_eq!(metric.with_label_values(&["reserved"]).get(), 1);
        assert_eq!(metric.with_label_values(&["confidential"]).get(), 0);

        record_active_sandboxes(&[("confidential", 1)]);
        assert_eq!(metric.with_label_values(&["gvisor"]).get(), 0);
        assert_eq!(metric.with_label_values(&["standard"]).get(), 0);
        assert_eq!(metric.with_label_values(&["reserved"]).get(), 0);
        assert_eq!(metric.with_label_values(&["confidential"]).get(), 1);
    }

    #[test]
    fn billing_placements_includes_metal_v2_only_when_metal_driver_is_configured() {
        use crate::runtime::fake::FakeRuntimeDriver;
        use crate::runtime::routing::RoutingRuntimeDriver;

        let k8s_only = FakeRuntimeDriver::default();
        assert_eq!(
            billing_placements(&k8s_only, "codewire-sandboxes"),
            vec!["codewire-sandboxes"]
        );

        let direct_metal = FakeRuntimeDriver {
            has_metal: true,
            ..FakeRuntimeDriver::default()
        };
        assert_eq!(
            billing_placements(&direct_metal, "codewire-sandboxes"),
            vec!["codewire-sandboxes", RUNTIME_PROFILE_METAL_V2]
        );
        assert_eq!(
            billing_placements(&direct_metal, RUNTIME_PROFILE_METAL_V2),
            vec![RUNTIME_PROFILE_METAL_V2]
        );
        assert_eq!(
            billing_placements(&direct_metal, ""),
            vec!["", RUNTIME_PROFILE_METAL_V2]
        );

        let routing = RoutingRuntimeDriver::new(
            Arc::new(FakeRuntimeDriver::default()),
            Arc::new(FakeRuntimeDriver {
                has_metal: true,
                ..FakeRuntimeDriver::default()
            }),
        );
        assert_eq!(
            billing_placements(&routing, "codewire-sandboxes"),
            vec!["codewire-sandboxes", RUNTIME_PROFILE_METAL_V2]
        );
    }

    #[test]
    fn hibernated_namespaces_includes_metal_v2_without_duplicates() {
        assert_eq!(
            hibernated_namespaces("codewire-sandboxes"),
            vec!["codewire-sandboxes", RUNTIME_PROFILE_METAL_V2]
        );
        assert_eq!(
            hibernated_namespaces(RUNTIME_PROFILE_METAL_V2),
            vec![RUNTIME_PROFILE_METAL_V2]
        );
        assert_eq!(hibernated_namespaces(""), vec![""]);
    }
}
