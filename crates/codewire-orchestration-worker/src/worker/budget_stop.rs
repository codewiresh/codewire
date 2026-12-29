//! Per-sandbox spend ceiling enforcement (#9014): billing metering records
//! `environments.budget_exceeded_at` and emits a `budget_exceeded` audit event
//! when cumulative environment spend reaches `max_cost_nano_usd`. The
//! reconciler then stops (default) or hibernates the sandbox while keeping its
//! workspace disk intact and free ($0).

use sqlx::PgPool;

use super::WorkerContext;
use crate::lifecycle::{PgLifecycleStore, Service, StopReason};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct BudgetExceededCandidate {
    pub id: String,
    pub org_id: String,
    pub budget_action: String,
    pub runtime_profile: String,
    pub isolation_tier: String,
    pub host_id: Option<String>,
}

impl BudgetExceededCandidate {
    /// Whether this sandbox should hibernate rather than stop on budget breach.
    pub fn should_hibernate(&self) -> bool {
        self.budget_action == "hibernate"
            && self.host_id.is_none()
            && crate::sandbox::template::supports_vm_sleep(
                &self.runtime_profile,
                &self.isolation_tier,
            )
    }
}

/// Started environments whose spend ceiling has been reached. A protected
/// environment is stopped too: protection guards against deletion, and
/// stopping keeps its storage intact at $0.
pub async fn budget_exceeded_environments(
    pool: &PgPool,
) -> Result<Vec<BudgetExceededCandidate>, sqlx::Error> {
    sqlx::query_as(
        r#"SELECT e.id, e.org_id, e.budget_action, e.runtime_profile,
                  e.isolation_tier, e.host_id
           FROM environments e
           WHERE e.budget_exceeded_at IS NOT NULL
             AND e.desired_state = 'started'
             AND e.state NOT IN ('destroyed', 'destroying', 'error', 'stopped', 'archived')
           ORDER BY e.id"#,
    )
    .fetch_all(pool)
    .await
}

/// Stops or hibernates environments whose cumulative spend reached their
/// configured spend ceiling (`--max-cost`).
pub(crate) async fn stop_budget_exceeded_environments(ctx: &WorkerContext) {
    let svc = Service::<PgLifecycleStore>::for_pool(ctx.pool.clone());
    let candidates = match budget_exceeded_environments(&ctx.pool).await {
        Ok(candidates) => candidates,
        Err(error) => {
            tracing::error!(error = %error, "reconciler: query budget-exceeded environments");
            return;
        }
    };
    let use_r2_hibernate_jobs = crate::worker::jobs::r2_hibernate_jobs_enabled();
    for candidate in candidates {
        if candidate.should_hibernate() {
            let transition = if use_r2_hibernate_jobs {
                svc.request_hibernate_with_outbox(
                    &candidate.id,
                    &candidate.org_id,
                    "hibernate_budget",
                )
                .await
            } else {
                svc.request_hibernate(&candidate.id, &candidate.org_id, "hibernate_budget")
                    .await
            };
            match transition {
                Ok(true) => {
                    tracing::info!(
                        environment_id = candidate.id,
                        "reconciler: hibernating a sandbox that reached its spend ceiling"
                    );
                    let stopped = crate::audit::Lifecycle::Stopped {
                        reason: Some(crate::audit::PlatformReason::BudgetExceeded),
                        idle_stop_seconds: None,
                    };
                    crate::audit::record_platform(
                        &ctx.pool,
                        &candidate.id,
                        crate::audit::What::Lifecycle(stopped),
                    )
                    .await;
                    if !use_r2_hibernate_jobs
                        && let Err(error) = super::loops::enqueue_environment_reconcile(
                            ctx,
                            &candidate.id,
                            false,
                            "stop",
                        )
                        .await
                    {
                        tracing::error!(
                            environment_id = candidate.id,
                            error = %error,
                            "reconciler: failed to enqueue stop workflow for budget hibernate"
                        );
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::error!(
                        environment_id = candidate.id,
                        error = %error,
                        "reconciler: request budget hibernate"
                    );
                }
            }
        } else {
            tracing::info!(
                environment_id = candidate.id,
                "reconciler: stopping a sandbox that reached its spend ceiling"
            );
            if let Err(error) = svc
                .request_stop(&candidate.id, StopReason::BudgetExceeded)
                .await
            {
                tracing::error!(
                    environment_id = candidate.id,
                    error = %error,
                    "reconciler: set desired_state=stopped for budget ceiling"
                );
                continue;
            }
            let stopped = crate::audit::Lifecycle::Stopped {
                reason: Some(crate::audit::PlatformReason::BudgetExceeded),
                idle_stop_seconds: None,
            };
            crate::audit::record_platform(
                &ctx.pool,
                &candidate.id,
                crate::audit::What::Lifecycle(stopped),
            )
            .await;
            if let Err(error) = super::loops::enqueue_environment_reconcile(
                ctx,
                &candidate.id,
                false,
                "budget exceeded",
            )
            .await
            {
                tracing::error!(
                    environment_id = candidate.id,
                    error = %error,
                    "reconciler: failed to enqueue reconcile for budget ceiling"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_candidate_hibernates_only_when_configured_and_vm_sleep_supported() {
        let mut candidate = BudgetExceededCandidate {
            id: "env-1".into(),
            org_id: "org-1".into(),
            budget_action: "hibernate".into(),
            runtime_profile: "standard".into(),
            isolation_tier: "standard".into(),
            host_id: None,
        };
        assert!(candidate.should_hibernate());

        candidate.runtime_profile = "metal-v2".into();
        assert!(candidate.should_hibernate());

        candidate.isolation_tier = "confidential".into();
        assert!(!candidate.should_hibernate());

        candidate.isolation_tier = "standard".into();
        candidate.host_id = Some("host-1".into());
        assert!(!candidate.should_hibernate());

        candidate.host_id = None;
        candidate.budget_action = "stop".into();
        assert!(!candidate.should_hibernate());
    }
}
