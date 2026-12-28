use super::{OrganizationDeletionState, require_safe_deletion_phase, valid_failure_code};

#[test]
fn failure_codes_are_safe_value_blind_identifiers() {
    assert!(valid_failure_code("temporal_start_failed"));
    assert!(valid_failure_code("provider_503"));
    assert!(!valid_failure_code(""));
    assert!(!valid_failure_code("Stripe response: secret"));
    assert!(!valid_failure_code(&"a".repeat(129)));
}

#[test]
fn deletion_phases_are_safe_value_blind_identifiers() {
    assert_eq!(
        require_safe_deletion_phase("write_fenced").unwrap(),
        "write_fenced"
    );
    assert!(require_safe_deletion_phase("provider body: credential=secret").is_err());
}

#[test]
fn organization_deletion_state_parses_closed_set() {
    assert_eq!(
        OrganizationDeletionState::parse("active").unwrap(),
        OrganizationDeletionState::Active
    );
    assert!(!OrganizationDeletionState::Active.is_deleting());
    assert_eq!(
        OrganizationDeletionState::parse("deleting").unwrap(),
        OrganizationDeletionState::Deleting
    );
    assert!(OrganizationDeletionState::Deleting.is_deleting());
    assert_eq!(
        OrganizationDeletionState::parse("delete_failed").unwrap(),
        OrganizationDeletionState::DeleteFailed
    );
    assert!(!OrganizationDeletionState::DeleteFailed.is_deleting());
    assert!(OrganizationDeletionState::parse("unknown").is_err());
}

#[test]
fn runtime_mutation_wrappers_bound_future_size_and_run_on_2_mib_worker() {
    use super::{
        OrganizationRuntimeMutationError, RuntimeMutationOutcome,
        run_deferred_organization_runtime_mutation_with_lease, run_environment_runtime_mutation,
        run_environment_runtime_mutation_with_outcome, run_organization_runtime_mutation,
        run_organization_runtime_mutation_with_lease, run_owned_runtime_mutation,
    };

    const MAX_WRAPPER_FUTURE_BYTES: usize = 4 * 1024;
    const TWO_MIB: usize = 2 * 1024 * 1024;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_stack_size(TWO_MIB)
        .enable_all()
        .build()
        .expect("build 2 MiB worker runtime");

    rt.block_on(async {
        let pool = sqlx::PgPool::connect_lazy("postgres://127.0.0.1:1/unused").expect("lazy pool");

        async fn large_op() -> Result<usize, OrganizationRuntimeMutationError> {
            let buf = [7u8; 32 * 1024];
            tokio::task::yield_now().await;
            Ok(buf[0] as usize)
        }

        let env_fut = run_environment_runtime_mutation(&pool, "org-1", "env-1", large_op());
        assert!(
            std::mem::size_of_val(&env_fut) <= MAX_WRAPPER_FUTURE_BYTES,
            "run_environment_runtime_mutation future grew to {} bytes",
            std::mem::size_of_val(&env_fut)
        );

        let org_fut = run_organization_runtime_mutation(&pool, "org-1", large_op());
        assert!(
            std::mem::size_of_val(&org_fut) <= MAX_WRAPPER_FUTURE_BYTES,
            "run_organization_runtime_mutation future grew to {} bytes",
            std::mem::size_of_val(&org_fut)
        );

        let outcome_fut =
            run_environment_runtime_mutation_with_outcome(&pool, "org-1", "env-1", async {
                let buf = [9u8; 32 * 1024];
                tokio::task::yield_now().await;
                RuntimeMutationOutcome::release(buf[0] as usize)
            });
        assert!(
            std::mem::size_of_val(&outcome_fut) <= MAX_WRAPPER_FUTURE_BYTES,
            "run_environment_runtime_mutation_with_outcome future grew to {} bytes",
            std::mem::size_of_val(&outcome_fut)
        );

        let lease_fut =
            run_organization_runtime_mutation_with_lease(&pool, "org-1", |_lease| large_op());
        assert!(
            std::mem::size_of_val(&lease_fut) <= MAX_WRAPPER_FUTURE_BYTES,
            "run_organization_runtime_mutation_with_lease future grew to {} bytes",
            std::mem::size_of_val(&lease_fut)
        );

        let deferred_fut =
            run_deferred_organization_runtime_mutation_with_lease(&pool, |_lease| large_op());
        assert!(
            std::mem::size_of_val(&deferred_fut) <= MAX_WRAPPER_FUTURE_BYTES,
            "run_deferred_organization_runtime_mutation_with_lease future grew to {} bytes",
            std::mem::size_of_val(&deferred_fut)
        );

        // Execute a heavy owned mutation on the 2 MiB worker thread itself.
        let value = tokio::spawn(async {
            run_owned_runtime_mutation(Box::pin(async {
                let buf = [42u8; 64 * 1024];
                tokio::task::yield_now().await;
                Ok::<u8, crate::error::AppError>(buf[buf.len() - 1])
            }))
            .await
        })
        .await
        .expect("worker task joined")
        .expect("owned mutation succeeded");
        assert_eq!(value, 42);
    });
}
