use super::*;

fn facts<'a>(
    billing_plan: &'a str,
    billing_status: &'a str,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: &'a str,
    plan_limits: Option<(i32, i32, i32)>,
) -> OrgRateLimitFacts<'a> {
    OrgRateLimitFacts {
        sub_plan: None,
        sub_status: None,
        billing_plan,
        billing_status,
        billing_exempt,
        has_payment_method,
        rate_card,
        plan_limits: plan_limits.map(|(cpm, cph, spm)| SandboxRateLimits {
            creates_per_minute: cpm,
            creates_per_hour: cph,
            starts_per_minute: spm,
        }),
    }
}

#[test]
fn free_and_inactive_no_card_orgs_stay_at_free_limits() {
    assert_eq!(
        classify_sandbox_rate_policy(facts("none", "none", false, false, "regular", None)),
        SandboxRatePolicy::FREE
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts("", "", false, false, "discounted", None)),
        SandboxRatePolicy::FREE
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts(
            "free",
            "active",
            false,
            false,
            "regular",
            Some((120, 1_200, 120))
        )),
        SandboxRatePolicy::FREE
    );
    for plan in ["payg", "pro", "max", "ultra"] {
        for status in ["none", "", "canceled", "unpaid", "incomplete", "paused"] {
            assert_eq!(
                classify_sandbox_rate_policy(facts(plan, status, false, false, "regular", None)),
                SandboxRatePolicy::FREE
            );
        }
    }
}

#[test]
fn active_paid_plans_and_org_subscriptions_use_plan_definition_limits() {
    for (plan, cpm, cph, spm) in [
        ("payg", 20, 200, 20),
        ("pro", 120, 1_200, 120),
        ("max", 360, 4_500, 360),
        ("ultra", 720, 15_000, 720),
    ] {
        for status in ["active", "trialing", "past_due"] {
            let expected = SandboxRatePolicy::Bounded(SandboxRateLimits {
                creates_per_minute: cpm,
                creates_per_hour: cph,
                starts_per_minute: spm,
            });
            assert_eq!(
                classify_sandbox_rate_policy(facts(
                    plan,
                    status,
                    false,
                    true,
                    "regular",
                    Some((cpm, cph, spm))
                )),
                expected
            );
            let mut via_sub = facts(
                "none",
                "none",
                false,
                false,
                "regular",
                Some((cpm, cph, spm)),
            );
            via_sub.sub_plan = Some(plan);
            via_sub.sub_status = Some(status);
            assert_eq!(classify_sandbox_rate_policy(via_sub), expected);
        }
    }
    let mut canceled_sub = facts("pro", "active", false, false, "regular", None);
    canceled_sub.sub_plan = Some("pro");
    canceled_sub.sub_status = Some("canceled");
    assert_eq!(
        classify_sandbox_rate_policy(canceled_sub),
        SandboxRatePolicy::FREE
    );
}

#[test]
fn card_on_file_exempt_and_unlimited_rate_card_policies() {
    assert_eq!(
        classify_sandbox_rate_policy(facts("none", "none", false, true, "regular", None)),
        SandboxRatePolicy::Bounded(SandboxRateLimits::CARD_ON_FILE)
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts(
            "pro",
            "canceled",
            false,
            true,
            "regular",
            Some((25, 250, 25))
        )),
        SandboxRatePolicy::Bounded(SandboxRateLimits {
            creates_per_minute: 25,
            creates_per_hour: 250,
            starts_per_minute: 25,
        })
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts(
            "none",
            "none",
            true,
            false,
            "regular",
            Some((800, 18_000, 800))
        )),
        SandboxRatePolicy::Bounded(SandboxRateLimits {
            creates_per_minute: 800,
            creates_per_hour: 18_000,
            starts_per_minute: 800,
        })
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts("none", "none", false, false, "unlimited", None)),
        SandboxRatePolicy::Unlimited
    );
    assert_eq!(
        classify_sandbox_rate_policy(facts(
            "payg",
            "active",
            false,
            true,
            "unlimited",
            Some((20, 200, 20))
        )),
        SandboxRatePolicy::Unlimited
    );
}

#[tokio::test]
async fn closed_pool_fails_closed_with_rate_limit_unavailable() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
        .unwrap();
    pool.close().await;
    for err in [
        take_create_limits(&pool, "u1", "org1")
            .await
            .expect_err("closed pool must fail closed for create"),
        take_start_limit(&pool, "u1", "org1")
            .await
            .expect_err("closed pool must fail closed for start"),
    ] {
        match err {
            codewire_server_core::AppError::Coded { status, code, .. } => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(code, "rate_limit_unavailable");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
