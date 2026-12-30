//! Starting a stopped environment.

use super::*;

pub(crate) async fn start_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
) -> AppResult<StartEnvironmentResult> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "operator",
        "access denied",
    )
    .await?;
    let env = fetch_env_summary(&state.pool, org_id, env_id).await?;
    require_bring_up_access(state, user, org_id, &env).await?;
    require_selected_secret_project_environment(&state.pool, org_id, &env.id).await?;
    // Fail-closed: refuse start/retry for suspended organizations even on
    // errored or pending environments that bypass admit_start.
    {
        let mut tx = state.pool.begin().await.map_err(AppError::from)?;
        check_not_suspended_in(&mut tx, org_id).await?;
    }

    let dispatch_ambiguous = AtomicBool::new(false);
    // The admitted operation outlives a dropped request, so it owns its inputs.
    let owned_state = state.clone();
    let owned_user = user.clone();
    let owned_org_id = org_id.to_owned();
    run_environment_runtime_mutation(&state.pool, org_id, env_id, async move {
        let (state, user, org_id) = (&owned_state, &owned_user, owned_org_id.as_str());
        let result: AppResult<StartEnvironmentResult> = async {
            let lifecycle = crate::lifecycle::Service::for_pool(state.pool.clone());
            match env.state.as_str() {
                "stopped" => {} // normal start flow below
                "error" | "pending" => {
                    // Retrying an errored or pending environment re-allocates
                    // compute, so it must pass the start rate limit, spend
                    // ceiling, and (for `state = 'error'`) full quota, credit,
                    // plan, and cloud-activation admission under the org lock.
                    crate::api::create::take_start_limit(&state.pool, &user.user_id, org_id)
                        .await?;
                    let quota = admission_quota(&state.pool, org_id).await?;
                    let start_quota = crate::lifecycle::StartQuota {
                        credit_enforcement: state.credit_enforcement,
                        quota,
                        env_type: &env.env_type,
                        cpu_millicores: env.cpu_millicores,
                        memory_mb: env.memory_mb,
                    };
                    let boot_job_kind = if env.isolation_tier == "confidential" {
                        crate::worker::jobs::sev_snp_boot_jobs_enabled()
                            .then_some(crate::worker::jobs::JobKind::SevSnpBoot)
                    } else {
                        crate::worker::jobs::cold_oci_pull_jobs_enabled()
                            .then_some(crate::worker::jobs::JobKind::ColdOciPull)
                    };
                    let retry_op_id = match boot_job_kind {
                        Some(crate::worker::jobs::JobKind::SevSnpBoot)
                            if env.state == "error" =>
                        {
                            lifecycle
                                .retry_confidential_start_with_outbox(&env.id, org_id, start_quota)
                                .await
                                .map(Some)
                        }
                        Some(kind) => lifecycle
                            .reset_for_retry_with_outbox(&env.id, org_id, start_quota, kind)
                            .await
                            .map(Some),
                        None if env.state == "error" && env.isolation_tier == "confidential" => {
                            lifecycle
                                .retry_confidential_start(&env.id, org_id, start_quota)
                                .await
                                .map(|()| None)
                        }
                        None => lifecycle
                            .admit_reset_for_retry(&env.id, org_id, start_quota)
                            .await
                            .map(|()| None),
                    };
                    let mut operation_id = match retry_op_id {
                        Ok(op_id) => op_id,
                        Err(error) => {
                            let error = match error.downcast::<AppError>() {
                                Ok(refused) => return Err(refused),
                                Err(error) => error,
                            };
                            tracing::error!(
                                %error,
                                environment_id = env.id,
                                "retry environment admission failed"
                            );
                            return Err(coded(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "internal_error",
                                "failed to reset environment",
                            ));
                        }
                    };
                    if boot_job_kind.is_none() {
                        match trigger_environment_returning_id(state, &env.id, "create").await {
                            Ok(triggered_id) => operation_id = triggered_id,
                            Err(_) => {
                                dispatch_ambiguous.store(true, Ordering::Release);
                                return Err(coded(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "internal_error",
                                    "failed to retry environment create",
                                ));
                            }
                        }
                    }
                    return Ok(StartEnvironmentResult {
                        status: "retry requested",
                        outcome: StartOutcomeCore::Retried,
                        operation_id,
                    });
                }
                _ => {
                    return Err(coded(
                        StatusCode::BAD_REQUEST,
                        "invalid_state",
                        "environment must be stopped, pending, or errored to start",
                    ));
                }
            }

            crate::api::create::take_start_limit(&state.pool, &user.user_id, org_id).await?;

            // Starting resumes compute allocation: the quota is checked and
            // the start intent recorded under the organization row lock.
            let quota = admission_quota(&state.pool, org_id).await?;
            let use_r2_uffd_wake_jobs = crate::worker::jobs::r2_uffd_wake_jobs_enabled();
            let start_quota = crate::lifecycle::StartQuota {
                credit_enforcement: state.credit_enforcement,
                quota,
                env_type: &env.env_type,
                cpu_millicores: env.cpu_millicores,
                memory_mb: env.memory_mb,
            };
            let admit_res = if use_r2_uffd_wake_jobs {
                lifecycle
                    .admit_start_with_outbox(
                        &env.id,
                        org_id,
                        &env.isolation_tier,
                        start_quota,
                        crate::worker::jobs::JobKind::R2UffdWake,
                    )
                    .await
                    .map(Some)
            } else {
                lifecycle
                    .admit_start(&env.id, org_id, &env.isolation_tier, start_quota)
                    .await
                    .map(|()| None)
            };
            let mut operation_id = match admit_res {
                Ok(op_id) => op_id,
                Err(error) => {
                    let error = match error.downcast::<AppError>() {
                        Ok(refused) => return Err(refused),
                        Err(error) => error,
                    };
                    tracing::error!(%error, environment_id = env.id, "start environment admission failed");
                    return Err(coded(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "failed to start environment",
                    ));
                }
            };
            if !use_r2_uffd_wake_jobs {
                match trigger_environment_returning_id(state, &env.id, "start").await {
                    Ok(triggered_id) => operation_id = triggered_id,
                    Err(_) => {
                        dispatch_ambiguous.store(true, Ordering::Release);
                        return Err(coded(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            "failed to request environment start",
                        ));
                    }
                }
            }
            Ok(StartEnvironmentResult {
                status: "start requested",
                outcome: StartOutcomeCore::Started,
                operation_id,
            })
        }
        .await;
        match result {
            Ok(response) => Ok(response),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await
}

/// Refuse starting a Sandbox whose selected project environment was deleted (#6314).
pub(crate) async fn require_selected_secret_project_environment(
    pool: &sqlx::PgPool,
    org_id: &str,
    env_id: &str,
) -> AppResult<()> {
    let selected: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT project_spec->'secrets'->>'project', project_spec->'secrets'->>'environment' \
         FROM environments WHERE id = $1 AND org_id = $2",
    )
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, env_id, "start environment secret project environment check failed");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to inspect environment secrets selection",
        )
    })?;
    let Some((project_ref, Some(env_ref))) = selected else {
        return Ok(());
    };
    let Some(secret_env_id) = env_ref.strip_prefix("platform:id:") else {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "secrets_environment_missing",
            "the secrets environment selected by this Sandbox no longer exists; update its secrets selection before starting",
        ));
    };
    let Some(secret_project_id) = project_ref
        .as_deref()
        .and_then(|value| value.strip_prefix("platform:id:"))
    else {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "secrets_environment_missing",
            "the secrets environment selected by this Sandbox no longer exists; update its secrets selection before starting",
        ));
    };
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
            SELECT 1 FROM secret_project_environments \
            WHERE id = $1 AND org_id = $2 AND secret_project_id = $3 \
         )",
    )
    .bind(secret_env_id)
    .bind(org_id)
    .bind(secret_project_id)
    .fetch_one(pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, env_id, "start environment secret project environment lookup failed");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to verify selected secrets environment",
        )
    })?;
    if !exists {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "secrets_environment_missing",
            "the secrets environment selected by this Sandbox no longer exists; update its secrets selection before starting",
        ));
    }
    Ok(())
}
