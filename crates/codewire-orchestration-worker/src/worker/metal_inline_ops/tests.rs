use super::*;
use crate::worker::activity_authority::{
    inline_create_active_run_id, inline_create_done_run_id, inline_op_active_run_id,
    inline_op_done_run_id, is_inline_active_claim, is_inline_done_claim,
};
use crate::worker::create::metal_inline_snapshot::can_single_pass_metal_snapshot_restore;
use crate::worker::env_data::EnvironmentRow;

fn sample_metal_env_row() -> EnvironmentRow {
    EnvironmentRow {
        id: "env-snap-1".to_owned(),
        org_id: "org-1".to_owned(),
        preset_id: None,
        env_type: "sandbox".to_owned(),
        state: "creating".to_owned(),
        desired_state: "started".to_owned(),
        external_cleanup_completed_at: None,
        cpu_millicores: 2000,
        memory_mb: 2048,
        disk_gb: 20,
        source_snapshot_id: Some("snap-1".to_owned()),
        isolation_tier: "standard".to_owned(),
        dedicated_cpu: false,
        systemd_workspace: true,
        runtime_profile: RUNTIME_PROFILE_METAL_V2.to_owned(),
        storage_layout: crate::sandbox::template::StandardStorageLayout::Filesystem,
        systemd_environments_enabled: true,
        nested_kvm_enabled: false,
        never_ran: true,
        ttl_seconds: None,
        project_spec: codewire_project::ProjectSpec::default(),
        operation_generation: 1,
        projection_selection: Ok(None),
        managed_credential_clients: Ok(Default::default()),
    }
}

#[test]
fn inline_limiter_enforces_bounds_and_releases_permits() {
    let limiter = InlineMetalOpsLimiter::new(2, 1);

    let s1 = limiter.try_acquire_sleep().expect("first sleep permit");
    let s2 = limiter.try_acquire_sleep().expect("second sleep permit");
    assert!(
        limiter.try_acquire_sleep().is_none(),
        "third sleep permit must saturate without blocking"
    );
    drop(s1);
    assert!(
        limiter.try_acquire_sleep().is_some(),
        "dropping a sleep permit must restore capacity"
    );
    drop(s2);

    let c1 = limiter.try_acquire_capture().expect("first capture permit");
    assert!(
        limiter.try_acquire_capture().is_none(),
        "second capture permit must saturate without blocking"
    );
    drop(c1);
    assert!(
        limiter.try_acquire_capture().is_some(),
        "dropping a capture permit must restore capacity"
    );
}

#[test]
fn inline_op_claim_helpers_classify_active_and_done_claims() {
    let create_active = inline_create_active_run_id("env-1");
    let create_done = inline_create_done_run_id("env-1");
    let op_active = inline_op_active_run_id("restore", "env-1");
    let op_done = inline_op_done_run_id("restore", "env-1");
    let temporal_run = "0195c8e2-1234-7abc-9def-0123456789ab";

    assert!(is_inline_active_claim(&create_active));
    assert!(is_inline_active_claim(&op_active));
    assert!(!is_inline_active_claim(&create_done));
    assert!(!is_inline_active_claim(&op_done));
    assert!(!is_inline_active_claim(temporal_run));

    assert!(is_inline_done_claim(&create_done));
    assert!(is_inline_done_claim(&op_done));
    assert!(!is_inline_done_claim(&create_active));
    assert!(!is_inline_done_claim(&op_active));
    assert!(!is_inline_done_claim(temporal_run));
}

#[test]
fn can_single_pass_metal_snapshot_restore_enforces_confidential_and_secret_gates() {
    let base = sample_metal_env_row();
    assert!(can_single_pass_metal_snapshot_restore(&base));

    let mut confidential = base.clone();
    confidential.isolation_tier = "confidential".to_owned();
    assert!(
        !can_single_pass_metal_snapshot_restore(&confidential),
        "confidential SEV-SNP sandboxes must never enter inline snapshot restore"
    );

    let mut standard = base.clone();
    standard.runtime_profile = "standard".to_owned();
    assert!(!can_single_pass_metal_snapshot_restore(&standard));

    let mut with_secrets = base.clone();
    with_secrets.project_spec.secrets.project = "proj-1".to_owned();
    assert!(
        !can_single_pass_metal_snapshot_restore(&with_secrets),
        "sandboxes carrying application secrets must defer to durable Temporal path"
    );

    let mut destroying = base;
    destroying.desired_state = "destroyed".to_owned();
    assert!(!can_single_pass_metal_snapshot_restore(&destroying));
}

#[tokio::test]
async fn suspend_and_resume_metal_core_refuse_confidential_and_fallback_non_metal() {
    let pool = PgPool::connect_lazy("postgres://127.0.0.1:1/unused").expect("lazy pool");

    let conf_target = MetalSleepTarget {
        runtime_profile: RUNTIME_PROFILE_METAL_V2,
        isolation_tier: "confidential",
        environment_id: "env-c",
    };
    let std_target = MetalSleepTarget {
        runtime_profile: "standard",
        isolation_tier: "standard",
        environment_id: "env-s",
    };

    let suspend_conf = suspend_metal_core(&pool, None, conf_target)
        .await
        .expect("confidential suspend result");
    assert!(matches!(suspend_conf, MetalSuspendOutcome::Forbidden(_)));

    let suspend_std = suspend_metal_core(&pool, None, std_target)
        .await
        .expect("standard suspend result");
    assert_eq!(suspend_std, MetalSuspendOutcome::FallbackToDaemon);

    let resume_conf: MetalResumeOutcome<&'static str> = resume_metal_core(
        &pool,
        None,
        conf_target,
        OffsetDateTime::now_utc(),
        Duration::from_millis(50),
        || async { Ok(()) },
    )
    .await
    .expect("confidential resume result");
    assert!(matches!(resume_conf, MetalResumeOutcome::Forbidden(_)));

    let resume_std: MetalResumeOutcome<&'static str> = resume_metal_core(
        &pool,
        None,
        std_target,
        OffsetDateTime::now_utc(),
        Duration::from_millis(50),
        || async { Ok(()) },
    )
    .await
    .expect("standard resume result");
    assert_eq!(resume_std, MetalResumeOutcome::FallbackToDaemon);
}
