//! Plan gating, monthly compute allowance admission, per-plan VM/sandbox
//! quotas, and team-member caps (#6659).

use codewire_server_core::auth::AuthUser;
use codewire_server_core::credit_enforcement::CreditEnforcement;

use super::*;
use crate::api::organizations::{InviteMemberBody, create_invitation};
use crate::api::runtime_lease_test_support::LeaseFixture;
use crate::runtime::RuntimeBackend;

fn coded_code(err: &AppError) -> Option<&str> {
    match err {
        AppError::Coded { code, .. } | AppError::CodedWithMetadata { code, .. } => Some(code),
        _ => None,
    }
}

fn coded_detail(err: &AppError) -> Option<&str> {
    match err {
        AppError::Coded { detail, .. } | AppError::CodedWithMetadata { detail, .. } => {
            Some(detail.as_ref())
        }
        _ => None,
    }
}

fn coded_metadata<'a>(err: &'a AppError, key: &str) -> Option<&'a str> {
    match err {
        AppError::CodedWithMetadata { metadata, .. } => metadata.get(key).map(String::as_str),
        _ => None,
    }
}

async fn upsert_subscription(pool: &PgPool, org_id: &str, plan: &str, status: &str) {
    sqlx::query(
        r#"INSERT INTO org_subscriptions (org_id, plan, status)
           VALUES ($1, $2, $3)
           ON CONFLICT (org_id) DO UPDATE SET plan = EXCLUDED.plan, status = EXCLUDED.status"#,
    )
    .bind(org_id)
    .bind(plan)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_plan_allowance_and_quotas_govern_admission() {
    let fixture = LeaseFixture::seed("synthetic-plan-admission").await;
    let pool = &fixture.pool;
    let org_id = fixture.id.as_str();

    // Active monthly allowance with an active subscription admits a zero-balance org.
    upsert_subscription(pool, org_id, "pro", "active").await;
    let invoice_id = format!("{org_id}-allowance");
    let allowance_id: i64 = sqlx::query_scalar(
        r#"INSERT INTO billing_plan_allowances
               (organization_id, plan_key, stripe_invoice_id,
                period_start, period_end, granted_nano_usd, drawn_nano_usd)
           VALUES ($1, 'pro', $2,
                   now() - interval '1 hour', now() + interval '1 day',
                   100000000000, 0)
           RETURNING id"#,
    )
    .bind(org_id)
    .bind(&invoice_id)
    .fetch_one(pool)
    .await
    .unwrap();

    let mut tx = pool.begin().await.unwrap();
    admission::check_credit_in(&mut tx, org_id)
        .await
        .expect("active allowance with active sub must admit zero-balance org");
    tx.rollback().await.unwrap();

    // Canceled subscription must NOT be admitted by leftover cycle allowance in check_credit_in.
    upsert_subscription(pool, org_id, "pro", "canceled").await;
    let mut tx = pool.begin().await.unwrap();
    let err = admission::check_credit_in(&mut tx, org_id)
        .await
        .expect_err("canceled subscription cannot draw leftover cycle allowance");
    assert_eq!(coded_code(&err), Some("credit_exhausted"));
    tx.rollback().await.unwrap();
    upsert_subscription(pool, org_id, "pro", "active").await;

    // Exhausting the monthly allowance falls back to prepaid balance ($0 -> 402).
    sqlx::query(
        "UPDATE billing_plan_allowances SET drawn_nano_usd = granted_nano_usd WHERE id = $1",
    )
    .bind(allowance_id)
    .execute(pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let err = admission::check_credit_in(&mut tx, org_id)
        .await
        .expect_err("exhausted allowance with $0 prepaid must refuse");
    assert_eq!(coded_code(&err), Some("credit_exhausted"));
    tx.rollback().await.unwrap();

    let req = |cpu_millicores: i32,
               memory_mb: i32,
               backend: RuntimeBackend,
               credit_enforcement: CreditEnforcement| QuotaRequest {
        credit_enforcement,
        quota: NO_QUOTA,
        env_type: "sandbox",
        backend,
        cpu_millicores,
        memory_mb,
        disk_gb: 10,
        user_id: None,
    };

    // Pay as you go: 10 sandboxes, 8 vCPU / 16 GB RAM max.
    upsert_subscription(pool, org_id, "payg", "active").await;
    let payg_quota = get_org_quota(pool, org_id).await.unwrap();
    assert_eq!(payg_quota.max_concurrent_sandbox, 10);
    assert_eq!(payg_quota.max_concurrent_environments, 10);
    assert_eq!(payg_quota.max_cpu_millicores, 80_000);
    assert_eq!(payg_quota.max_memory_mb, 163_840);

    let mut tx = pool.begin().await.unwrap();
    admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage {
            active_total: 2,
            active_sandbox: 2,
            total_cpu: 0,
            total_memory_mb: 0,
        },
        &req(
            8_000,
            16_384,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect("PAYG admits 8 vCPU / 16 GB at 2 active sandboxes");

    let err = admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage {
            active_total: 2,
            active_sandbox: 2,
            total_cpu: 0,
            total_memory_mb: 0,
        },
        &req(
            16_000,
            16_384,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect_err("PAYG refuses 16 vCPU");
    assert_eq!(coded_code(&err), Some("plan_vm_size_exceeded"));

    // Resize VM-size check admits at the plan cap (120 GB disk) and refuses growth past it (121 / 200 GB).
    admission::check_plan_vm_size_in(
        &mut tx,
        org_id,
        CreditEnforcement::On,
        RuntimeBackend::Kubernetes,
        4_000,
        8_192,
        120,
    )
    .await
    .expect("PAYG resize admits 120 GB disk");
    let err = admission::check_plan_vm_size_in(
        &mut tx,
        org_id,
        CreditEnforcement::On,
        RuntimeBackend::Kubernetes,
        4_000,
        8_192,
        121,
    )
    .await
    .expect_err("PAYG resize refuses 121 GB disk");
    assert_eq!(coded_code(&err), Some("plan_vm_size_exceeded"));
    let err = admission::check_plan_vm_size_in(
        &mut tx,
        org_id,
        CreditEnforcement::On,
        RuntimeBackend::Kubernetes,
        4_000,
        8_192,
        200,
    )
    .await
    .expect_err("PAYG resize refuses 200 GB disk");
    assert_eq!(coded_code(&err), Some("plan_vm_size_exceeded"));
    admission::check_plan_vm_size_in(
        &mut tx,
        org_id,
        CreditEnforcement::On,
        RuntimeBackend::Host,
        32_000,
        65_536,
        500,
    )
    .await
    .expect("host resize bypasses cloud plan VM cap");

    let err = admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage {
            active_total: 10,
            active_sandbox: 10,
            total_cpu: 0,
            total_memory_mb: 0,
        },
        &req(
            4_000,
            8_192,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect_err("PAYG refuses 11th concurrent sandbox");
    assert_eq!(coded_code(&err), Some("plan_sandbox_limit_reached"));

    // Non-platform (local/host) runtimes are never restricted by cloud plans.
    admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage {
            active_total: 10,
            active_sandbox: 10,
            total_cpu: 0,
            total_memory_mb: 0,
        },
        &req(32_000, 65_536, RuntimeBackend::Host, CreditEnforcement::On),
    )
    .await
    .expect("host runtime bypasses cloud plan caps");
    tx.rollback().await.unwrap();

    // Pro: 50 sandboxes, 8 vCPU / 16 GB RAM max.
    upsert_subscription(pool, org_id, "pro", "active").await;
    let pro_quota = get_org_quota(pool, org_id).await.unwrap();
    assert_eq!(pro_quota.max_concurrent_sandbox, 50);
    assert_eq!(pro_quota.max_concurrent_environments, 50);
    assert_eq!(pro_quota.max_cpu_millicores, 400_000);
    assert_eq!(pro_quota.max_memory_mb, 819_200);

    let mut tx = pool.begin().await.unwrap();
    let err = admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage {
            active_total: 50,
            active_sandbox: 50,
            total_cpu: 0,
            total_memory_mb: 0,
        },
        &req(
            8_000,
            16_384,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect_err("Pro refuses 51st concurrent sandbox");
    assert_eq!(coded_code(&err), Some("plan_sandbox_limit_reached"));
    tx.rollback().await.unwrap();

    // Max: unlimited concurrent sandboxes, 16 vCPU / 32 GB RAM max.
    upsert_subscription(pool, org_id, "max", "active").await;
    let max_quota = get_org_quota(pool, org_id).await.unwrap();
    assert_eq!(max_quota.max_concurrent_sandbox, -1);
    assert_eq!(max_quota.max_concurrent_environments, -1);
    assert_eq!(max_quota.max_cpu_millicores, -1);
    assert_eq!(max_quota.max_memory_mb, -1);

    let mut tx = pool.begin().await.unwrap();
    admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage {
            active_total: 50,
            active_sandbox: 50,
            total_cpu: 0,
            total_memory_mb: 0,
        },
        &req(
            16_000,
            32_768,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect("Max admits 50 concurrent sandboxes at 16 vCPU / 32 GB");

    let err = admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage {
            active_total: 1,
            active_sandbox: 1,
            total_cpu: 0,
            total_memory_mb: 0,
        },
        &req(
            32_000,
            32_768,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect_err("Max refuses 32 vCPU");
    assert_eq!(coded_code(&err), Some("plan_vm_size_exceeded"));
    tx.rollback().await.unwrap();

    // Ultra: unlimited concurrent sandboxes, 16 vCPU / 32 GB RAM max.
    upsert_subscription(pool, org_id, "ultra", "active").await;
    let ultra_quota = get_org_quota(pool, org_id).await.unwrap();
    assert_eq!(ultra_quota.max_concurrent_sandbox, -1);
    assert_eq!(ultra_quota.max_concurrent_environments, -1);
    assert_eq!(ultra_quota.max_cpu_millicores, -1);
    assert_eq!(ultra_quota.max_memory_mb, -1);

    let mut tx = pool.begin().await.unwrap();
    admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage {
            active_total: 100,
            active_sandbox: 100,
            total_cpu: 0,
            total_memory_mb: 0,
        },
        &req(
            16_000,
            32_768,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect("Ultra admits 100 concurrent sandboxes at 16 vCPU / 32 GB");
    tx.rollback().await.unwrap();

    // Canceled subscription refuses cloud creates (via check_quota_in BEFORE credit_exhausted)
    // and refuses cloud resizes with plan_required.
    upsert_subscription(pool, org_id, "pro", "canceled").await;
    let mut tx = pool.begin().await.unwrap();
    let err = admission::check_quota_in(
        &mut tx,
        org_id,
        req(
            2_000,
            4_096,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect_err(
        "canceled subscription with $0 credit must return plan_required before credit_exhausted",
    );
    assert_eq!(coded_code(&err), Some("plan_required"));
    assert_eq!(coded_metadata(&err, "plan_state"), Some("inactive"));
    let detail = coded_detail(&err).unwrap_or_default();
    assert!(detail.contains("/new/"), "{detail}");
    assert!(detail.contains("cw create --local"), "{detail}");

    let err = admission::check_plan_vm_size_in(
        &mut tx,
        org_id,
        CreditEnforcement::On,
        RuntimeBackend::Kubernetes,
        16_000,
        32_768,
        200,
    )
    .await
    .expect_err("canceled subscription refuses cloud resize");
    assert_eq!(coded_code(&err), Some("plan_required"));
    tx.rollback().await.unwrap();

    // Missing plan (`org_subscriptions` deleted, `billing_plan = 'none'`) refuses
    // Cloud creates and resizes with plan_required (plan_state=none) both at $0 and $20 credit,
    // while RuntimeBackend::Host stays ungated.
    sqlx::query("DELETE FROM org_subscriptions WHERE org_id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE organizations SET billing_plan = 'none', billing_status = 'none' WHERE id = $1",
    )
    .bind(org_id)
    .execute(pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let err = admission::check_quota_in(
        &mut tx,
        org_id,
        req(
            2_000,
            4_096,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect_err("missing plan with $0 credit must return plan_required before credit_exhausted");
    assert_eq!(coded_code(&err), Some("plan_required"));
    assert_eq!(coded_metadata(&err, "plan_state"), Some("none"));

    admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage::default(),
        &req(2_000, 4_096, RuntimeBackend::Host, CreditEnforcement::On),
    )
    .await
    .expect("BYOM Host runtime bypasses Cloud plan gating");
    tx.rollback().await.unwrap();

    // With $20 prepaid credit (granted through the append-only ledger) and no
    // paid subscription, positive credit is spendable without hitting plan_required (#8386).
    sqlx::query(
        r#"INSERT INTO billing_credit_ledger
               (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason)
           VALUES ($1, 'adjustment', 20000000000, $2, 'test', 'plan-gate test credit')"#,
    )
    .bind(org_id)
    .bind(format!("{org_id}-plan-gate-credit-add"))
    .execute(pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    admission::check_quota_in(
        &mut tx,
        org_id,
        req(
            2_000,
            4_096,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect("missing plan with positive credit must spend credit without plan_required");
    tx.rollback().await.unwrap();
    sqlx::query(
        r#"INSERT INTO billing_credit_ledger
               (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason)
           VALUES ($1, 'adjustment', -20000000000, $2, 'test', 'plan-gate test credit reset')"#,
    )
    .bind(org_id)
    .bind(format!("{org_id}-plan-gate-credit-reset"))
    .execute(pool)
    .await
    .unwrap();

    // billing_exempt = true bypasses plan_required and credit_exhausted.
    sqlx::query("UPDATE organizations SET billing_exempt = true WHERE id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    admission::check_quota_in(
        &mut tx,
        org_id,
        req(
            2_000,
            4_096,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect("billing_exempt organization bypasses plan and credit gating");
    tx.rollback().await.unwrap();
    sqlx::query("UPDATE organizations SET billing_exempt = false WHERE id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();

    // Unlimited rate card bypasses plan_required and plan caps.
    sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    admission::check_plan_in(
        &mut tx,
        org_id,
        OrgEnvironmentUsage::default(),
        &req(
            32_000,
            65_536,
            RuntimeBackend::Kubernetes,
            CreditEnforcement::On,
        ),
    )
    .await
    .expect("unlimited rate card bypasses plan gating");
    tx.rollback().await.unwrap();

    sqlx::query("DELETE FROM billing_plan_allowances WHERE organization_id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM org_subscriptions WHERE org_id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_plan_team_member_cap_enforces_payg_pro_and_max() {
    let fixture = LeaseFixture::seed("synthetic-plan-team-cap").await;
    let pool = &fixture.pool;
    let org_id = fixture.id.as_str();
    let owner = AuthUser {
        user_id: fixture.id.clone(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    };

    let invite = |suffix: &str| {
        let email = format!("{org_id}-{suffix}@example.test");
        create_invitation(
            pool,
            &owner,
            org_id,
            "owner",
            InviteMemberBody {
                email,
                role: "member".to_owned(),
                assignments: Vec::new(),
            },
        )
    };

    // PAYG: max 1 member (owner already occupies the slot).
    upsert_subscription(pool, org_id, "payg", "active").await;
    let err = invite("one")
        .await
        .expect_err("PAYG must refuse inviting a second member");
    assert_eq!(coded_code(&err), Some("team_member_limit_reached"));

    // Pro: max 5 members (owner + 4 pending invitations allowed; 5th refused).
    upsert_subscription(pool, org_id, "pro", "active").await;
    for suffix in ["m2", "m3", "m4", "m5"] {
        invite(suffix)
            .await
            .unwrap_or_else(|e| panic!("Pro should allow {suffix}: {e:?}"));
    }
    let err = invite("m6")
        .await
        .expect_err("Pro must refuse 6th member/pending invitation");
    assert_eq!(coded_code(&err), Some("team_member_limit_reached"));

    // Canceled subscription refuses invitations (never treated as unlimited).
    upsert_subscription(pool, org_id, "pro", "canceled").await;
    let err = invite("canceled")
        .await
        .expect_err("canceled subscription must refuse invitations");
    assert_eq!(coded_code(&err), Some("team_member_limit_reached"));

    // Pending invitation issued while on Pro cannot be accepted after downgrading to PAYG (cap 1).
    let invitee_id = format!("{org_id}-invitee");
    let invitee_email = format!("{org_id}-m2@example.test");
    sqlx::query(
        "INSERT INTO users (id, email, email_verified, enabled) VALUES ($1, $2, true, true)",
    )
    .bind(&invitee_id)
    .bind(&invitee_email)
    .execute(pool)
    .await
    .unwrap();
    let inv_id: String = sqlx::query_scalar(
        "SELECT id FROM org_invitations WHERE org_id = $1 AND email = $2 AND status = 'pending'",
    )
    .bind(org_id)
    .bind(&invitee_email)
    .fetch_one(pool)
    .await
    .unwrap();
    upsert_subscription(pool, org_id, "payg", "active").await;
    let invitee = AuthUser {
        user_id: invitee_id.clone(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    };
    let err = crate::api::organizations::accept_invitation(
        pool,
        &invitee,
        crate::api::organizations::AcceptInvitationBy::Id(inv_id.clone()),
    )
    .await
    .expect_err("accepting pre-downgrade pending invitation on PAYG must refuse");
    assert_eq!(coded_code(&err), Some("team_member_limit_reached"));
    let still_pending: String =
        sqlx::query_scalar("SELECT status FROM org_invitations WHERE id = $1")
            .bind(&inv_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(still_pending, "pending");

    // Max & Ultra: unlimited members.
    upsert_subscription(pool, org_id, "max", "active").await;
    invite("m6")
        .await
        .expect("Max must allow inviting beyond 5 members");
    upsert_subscription(pool, org_id, "ultra", "active").await;
    invite("m7")
        .await
        .expect("Ultra must allow inviting beyond 5 members");

    sqlx::query("DELETE FROM org_invitations WHERE org_id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&invitee_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM rate_limit WHERE key IN ($1, $2)")
        .bind(format!("org_invite_org:{org_id}"))
        .bind(format!("org_invite_user:{org_id}"))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM org_subscriptions WHERE org_id = $1")
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap();
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_cloud_activation_gates_cloud_compute_and_propagates_on_invite() {
    let fixture = LeaseFixture::seed("synthetic-cloud-activation").await;
    let pool = &fixture.pool;
    let active_org_id = fixture.id.as_str();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let short = &nonce[..10];
    let waiting_user_id = format!("cloud-wait-user-{short}");
    let waiting_email = format!("{waiting_user_id}@example.test");
    let invited_user_id = format!("cloud-inv-user-{short}");
    let invited_email = format!("{invited_user_id}@example.test");
    let waiting_slug = format!("wait-org-{short}");

    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified, enabled, cloud_activated_at) \
         VALUES ($1, $2, 'Waiting Owner', true, true, NULL)",
    )
    .bind(&waiting_user_id)
    .bind(&waiting_email)
    .execute(pool)
    .await
    .unwrap();

    // 1. Waiting user creates a waiting organization.
    let waiting_org = crate::api::organizations::create_organization(
        pool,
        &waiting_user_id,
        "Waiting Org",
        &waiting_slug,
    )
    .await
    .expect("waiting user must be allowed to create an organization");
    assert!(
        waiting_org.cloud_activation_pending,
        "org created by waiting user must inherit cloud_activation_pending = true"
    );

    let unlimited_quota = OrgQuota {
        max_concurrent_environments: -1,
        max_concurrent_sandbox: -1,
        max_cpu_millicores: -1,
        max_memory_mb: -1,
    };

    // 2. Cloud compute is refused with org_not_activated (403) before credit/plan checks.
    let mut tx = pool.begin().await.unwrap();
    let err = admission::check_quota_in(
        &mut tx,
        &waiting_org.id,
        admission::QuotaRequest {
            credit_enforcement: CreditEnforcement::On,
            quota: unlimited_quota,
            env_type: "sandbox",
            backend: RuntimeBackend::Kubernetes,
            cpu_millicores: 1_000,
            memory_mb: 1_024,
            disk_gb: 20,
            user_id: None,
        },
    )
    .await
    .expect_err("waiting org must refuse cloud sandbox admission");
    assert_eq!(coded_code(&err), Some("org_not_activated"));
    assert!(
        coded_detail(&err).is_some_and(|detail| detail.contains("cw create --local")),
        "refusal detail should include local sandbox hint: {err:?}"
    );
    tx.rollback().await.unwrap();

    // 3. Non-cloud (host/local) runtime stays allowed while waiting.
    let mut tx = pool.begin().await.unwrap();
    admission::check_quota_in(
        &mut tx,
        &waiting_org.id,
        admission::QuotaRequest {
            credit_enforcement: CreditEnforcement::On,
            quota: unlimited_quota,
            env_type: "sandbox",
            backend: RuntimeBackend::Host,
            cpu_millicores: 1_000,
            memory_mb: 1_024,
            disk_gb: 20,
            user_id: None,
        },
    )
    .await
    .expect("host/local backend must not be blocked while waiting for cloud activation");
    tx.rollback().await.unwrap();

    // 4. Once activated, cloud admission passes (with unlimited card / credit enforcement off).
    sqlx::query("UPDATE organizations SET cloud_activated_at = NOW() WHERE id = $1")
        .bind(&waiting_org.id)
        .execute(pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    admission::check_quota_in(
        &mut tx,
        &waiting_org.id,
        admission::QuotaRequest {
            credit_enforcement: CreditEnforcement::Off,
            quota: unlimited_quota,
            env_type: "sandbox",
            backend: RuntimeBackend::Kubernetes,
            cpu_millicores: 1_000,
            memory_mb: 1_024,
            disk_gb: 20,
            user_id: None,
        },
    )
    .await
    .expect("activated org must pass cloud admission");
    tx.rollback().await.unwrap();

    // 5. Accepting an invitation into an active org activates a waiting invitee.
    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified, enabled, cloud_activated_at) \
         VALUES ($1, $2, 'Waiting Invitee', true, true, NULL)",
    )
    .bind(&invited_user_id)
    .bind(&invited_email)
    .execute(pool)
    .await
    .unwrap();
    let inv_id = format!("cloud-act-inv-{short}");
    sqlx::query(
        "INSERT INTO org_invitations (id, org_id, email, role, token_hash, invited_by, status, expires_at) \
         VALUES ($1, $2, $3, 'member', $4, $5, 'pending', NOW() + interval '1 day')",
    )
    .bind(&inv_id)
    .bind(active_org_id)
    .bind(&invited_email)
    .bind(format!("{nonce}{nonce}"))
    .bind(active_org_id)
    .execute(pool)
    .await
    .unwrap();

    let invitee = AuthUser {
        user_id: invited_user_id.clone(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    };
    crate::api::organizations::accept_invitation(
        pool,
        &invitee,
        crate::api::organizations::AcceptInvitationBy::Id(inv_id.clone()),
    )
    .await
    .expect("verified invitee must accept invitation");

    let invitee_activated: bool =
        sqlx::query_scalar("SELECT cloud_activated_at IS NOT NULL FROM users WHERE id = $1")
            .bind(&invited_user_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(
        invitee_activated,
        "accepting an invitation to an active org must activate the user"
    );

    sqlx::query("DELETE FROM org_invitations WHERE id = $1")
        .bind(&inv_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&waiting_org.id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM rate_limit WHERE key = $1")
        .bind(format!("org_create:{waiting_user_id}"))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id IN ($1, $2)")
        .bind(&waiting_user_id)
        .bind(&invited_user_id)
        .execute(pool)
        .await
        .unwrap();
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires disposable TEST_DATABASE_URL; run by the database capability gate"]
async fn db_default_cloud_sandbox_resources_pass_every_plan_definition() {
    let fixture = LeaseFixture::seed("synthetic-plan-default-fit").await;
    let pool = &fixture.pool;
    let org_id = fixture.id.as_str();

    let plan_keys: Vec<String> =
        sqlx::query_scalar("SELECT plan_key FROM billing_plan_definitions ORDER BY plan_key")
            .fetch_all(pool)
            .await
            .unwrap();
    assert!(
        plan_keys.len() >= 4,
        "expected seeded billing_plan_definitions rows, got {plan_keys:?}"
    );

    for plan_key in &plan_keys {
        upsert_subscription(pool, org_id, plan_key, "active").await;
        for isolation_tier in ["standard", "gvisor", "confidential"] {
            let mut spec = codewire_project::ProjectSpec::default();
            crate::api::create::apply_environment_resource_defaults(&mut spec, isolation_tier);
            let cpu = i32::try_from(spec.resources.cpu_millicores.expect("default cpu")).unwrap();
            let mem = i32::try_from(spec.resources.memory_mib.expect("default memory")).unwrap();
            let disk = i32::try_from(spec.resources.disk_gib.expect("default disk")).unwrap();

            let mut tx = pool.begin().await.unwrap();
            let result = admission::check_plan_in(
                &mut tx,
                org_id,
                OrgEnvironmentUsage {
                    active_total: 0,
                    active_sandbox: 0,
                    total_cpu: 0,
                    total_memory_mb: 0,
                },
                &QuotaRequest {
                    credit_enforcement: CreditEnforcement::On,
                    quota: NO_QUOTA,
                    env_type: "sandbox",
                    backend: RuntimeBackend::Kubernetes,
                    cpu_millicores: cpu,
                    memory_mb: mem,
                    disk_gb: disk,
                    user_id: None,
                },
            )
            .await;
            tx.rollback().await.unwrap();
            assert!(
                result.is_ok(),
                "default {isolation_tier} resources ({cpu}m / {mem}Mi / {disk}Gi) must fit plan {plan_key:?}: {result:?}"
            );
        }
    }

    fixture.cleanup().await;
}

async fn seed_start_admission_env(
    pool: &sqlx::PgPool,
    org_id: &str,
    user_id: &str,
    env_id: &str,
    state: &str,
    cloud_activated: bool,
) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(user_id)
        .bind(format!("{user_id}@example.test"))
        .execute(pool)
        .await?;
    let slug: String = org_id
        .replace('_', "-")
        .chars()
        .take(24)
        .collect::<String>()
        .trim_end_matches('-')
        .to_owned();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by, rate_card, cloud_activated_at)
         VALUES ($1, $1, $2, $3, 'regular', CASE WHEN $4 THEN NOW() ELSE NULL END)
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(&slug)
    .bind(user_id)
    .bind(cloud_activated)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec)
         VALUES ($1, $1, 'Preset', 'ready', '{}'::jsonb)
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments
            (id, org_id, created_by, type, preset_id, state, desired_state,
             runtime_backend, isolation_tier, cpu_millicores, memory_mb, disk_gb, project_spec)
         VALUES ($1, $2, $3, 'sandbox', $2, $4, 'stopped',
                 'kubernetes', 'standard', 2000, 4096, 120, '{}'::jsonb)",
    )
    .bind(env_id)
    .bind(org_id)
    .bind(user_id)
    .bind(state)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_start_errored_environment_enforces_credit_quota_and_activation() -> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let org_id = format!("org_err_{suffix}");
        let user_id = format!("user_err_{suffix}");
        let env_id = format!("env_err_{suffix}");
        seed_start_admission_env(&pool, &org_id, &user_id, &env_id, "error", false).await?;
        let lifecycle = crate::lifecycle::Service::for_pool(pool.clone());
        let zero_balance_quota = crate::lifecycle::StartQuota {
            credit_enforcement: CreditEnforcement::On,
            quota: crate::quota::OrgQuota {
                max_concurrent_environments: 10,
                max_concurrent_sandbox: 10,
                max_cpu_millicores: 64_000,
                max_memory_mb: 131_072,
            },
            env_type: "sandbox",
            cpu_millicores: 2000,
            memory_mb: 4096,
        };

        // 1. Unactivated org must be refused with org_not_activated.
        let err = lifecycle
            .admit_reset_for_retry(&env_id, &org_id, zero_balance_quota)
            .await
            .expect_err("unactivated org must not retry errored cloud sandbox");
        let app_err = err
            .downcast::<codewire_server_core::AppError>()
            .expect("AppError");
        assert!(
            format!("{app_err:?}").contains("org_not_activated"),
            "{app_err:?}"
        );

        // 2. Activated org without a plan and 0 credit must be refused with plan_required.
        sqlx::query("UPDATE organizations SET cloud_activated_at = NOW() WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await?;
        let err = lifecycle
            .admit_reset_for_retry(&env_id, &org_id, zero_balance_quota)
            .await
            .expect_err("unplanned org with zero balance must not retry errored cloud sandbox");
        let app_err = err
            .downcast::<codewire_server_core::AppError>()
            .expect("AppError");
        assert!(
            format!("{app_err:?}").contains("plan_required"),
            "{app_err:?}"
        );

        // 3. Activated org on active PAYG with 0 credit balance must be refused with credit_exhausted.
        upsert_subscription(&pool, &org_id, "payg", "active").await;
        let err = lifecycle
            .admit_reset_for_retry(&env_id, &org_id, zero_balance_quota)
            .await
            .expect_err("zero balance org must not retry errored cloud sandbox");
        let app_err = err
            .downcast::<codewire_server_core::AppError>()
            .expect("AppError");
        assert!(
            format!("{app_err:?}").contains("credit_exhausted"),
            "{app_err:?}"
        );

        // 4. Org at max_concurrent_environments = 1 must be refused with quota_exceeded.
        let running_env = format!("env_run_{suffix}");
        seed_start_admission_env(&pool, &org_id, &user_id, &running_env, "running", true).await?;
        let tight_quota = crate::lifecycle::StartQuota {
            credit_enforcement: CreditEnforcement::Off,
            quota: crate::quota::OrgQuota {
                max_concurrent_environments: 1,
                max_concurrent_sandbox: 1,
                max_cpu_millicores: 64_000,
                max_memory_mb: 131_072,
            },
            env_type: "sandbox",
            cpu_millicores: 2000,
            memory_mb: 4096,
        };
        let err = lifecycle
            .admit_reset_for_retry(&env_id, &org_id, tight_quota)
            .await
            .expect_err("org at concurrent quota must not retry errored cloud sandbox");
        let app_err = err
            .downcast::<codewire_server_core::AppError>()
            .expect("AppError");
        assert!(
            format!("{app_err:?}").contains("quota_exceeded"),
            "{app_err:?}"
        );

        let still_error: String =
            sqlx::query_scalar("SELECT state FROM environments WHERE id = $1")
                .bind(&env_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(still_error, "error");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn db_start_and_retry_refuse_budget_exceeded_environment() -> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let pool = db.pool.clone();
    let result = async {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let org_id = format!("org_bgt_{suffix}");
        let user_id = format!("user_bgt_{suffix}");
        let stopped_env = format!("env_bgt_stop_{suffix}");
        let errored_env = format!("env_bgt_err_{suffix}");
        seed_start_admission_env(&pool, &org_id, &user_id, &stopped_env, "stopped", true).await?;
        seed_start_admission_env(&pool, &org_id, &user_id, &errored_env, "error", true).await?;

        sqlx::query(
            "UPDATE environments
                SET max_cost_nano_usd = 1000,
                    cumulative_cost_nano_usd = 1000,
                    budget_exceeded_at = NOW()
              WHERE id IN ($1, $2)",
        )
        .bind(&stopped_env)
        .bind(&errored_env)
        .execute(&pool)
        .await?;

        let lifecycle = crate::lifecycle::Service::for_pool(pool.clone());
        let open_quota = crate::lifecycle::StartQuota {
            credit_enforcement: CreditEnforcement::Off,
            quota: crate::quota::OrgQuota {
                max_concurrent_environments: 10,
                max_concurrent_sandbox: 10,
                max_cpu_millicores: 64_000,
                max_memory_mb: 131_072,
            },
            env_type: "sandbox",
            cpu_millicores: 2000,
            memory_mb: 4096,
        };

        let start_err = lifecycle
            .admit_start(&stopped_env, &org_id, "standard", open_quota)
            .await
            .expect_err("budget_exceeded stopped sandbox must not start");
        let app_err = start_err
            .downcast::<codewire_server_core::AppError>()
            .expect("AppError");
        assert!(
            format!("{app_err:?}").contains("budget_exceeded"),
            "{app_err:?}"
        );

        let retry_err = lifecycle
            .admit_reset_for_retry(&errored_env, &org_id, open_quota)
            .await
            .expect_err("budget_exceeded errored sandbox must not retry");
        let app_err = retry_err
            .downcast::<codewire_server_core::AppError>()
            .expect("AppError");
        assert!(
            format!("{app_err:?}").contains("budget_exceeded"),
            "{app_err:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
