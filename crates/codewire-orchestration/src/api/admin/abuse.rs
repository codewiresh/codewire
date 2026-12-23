//! 24-hour organization abuse score and signal aggregation for `/admin/organizations/`
//! and `/admin/organizations/<id>/`.
//!
//! Combines host-enforced egress refusals (`environment_egress_records`),
//! Metal V2 anti-abuse scorer containment/alert events (`audit_logs` and
//! `sandbox_audit_events`), 429/4xx rate-limit bursts (`rate_limit` and
//! denied audit events), and failed/egress-locked sandboxes into a bounded
//! 0..=100 risk score and severity tier (`low`, `elevated`, `high`, `critical`).

use std::collections::HashMap;

use codewire_server_core::{AppError, AppResult};
use sqlx::PgPool;
use time::OffsetDateTime;

/// Discrete risk tier derived from a 0..=100 composite abuse score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbuseLevel {
    Low,
    Elevated,
    High,
    Critical,
}

impl AbuseLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Elevated => "elevated",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn from_score(score: i32) -> Self {
        match score {
            75.. => Self::Critical,
            50..=74 => Self::High,
            25..=49 => Self::Elevated,
            _ => Self::Low,
        }
    }
}

/// One contributing signal displayed in the Abuse Score & Signals card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbuseSignalItem {
    pub code: &'static str,
    pub label: &'static str,
    pub severity: &'static str,
    pub count: i64,
    pub detail: String,
}

/// Raw 24-hour signal counts for one organization.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OrgAbuseCounts {
    pub egress_refusals_24h: i64,
    pub anti_abuse_signals_24h: i64,
    pub rate_limit_bursts_24h: i64,
    pub failed_sandboxes_24h: i64,
}

/// Evaluated 24-hour abuse score and signal breakdown for one organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationAbuseSignals {
    pub score: i32,
    pub level: AbuseLevel,
    pub egress_refusals_24h: i64,
    pub anti_abuse_signals_24h: i64,
    pub rate_limit_bursts_24h: i64,
    pub failed_sandboxes_24h: i64,
    pub signals: Vec<AbuseSignalItem>,
    pub evaluated_at: OffsetDateTime,
}

/// Compact summary for `/admin/organizations/` list rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrganizationAbuseSummary {
    pub score: i32,
    pub level: AbuseLevel,
}

impl Default for OrganizationAbuseSummary {
    fn default() -> Self {
        Self {
            score: 0,
            level: AbuseLevel::Low,
        }
    }
}

#[derive(sqlx::FromRow)]
struct OrgCountRow {
    org_id: String,
    total: i64,
}

fn abuse_failure(action: &'static str) -> impl FnOnce(sqlx::Error) -> AppError {
    move |error| {
        tracing::error!(error = %error, action, "admin: abuse signals query failed");
        AppError::InternalMsg(format!("failed to {action}").into())
    }
}

/// Computes the 0..=100 abuse score, tier, and contributing signal items from
/// 24-hour counts. Pure and deterministic so unit tests and list/detail views
/// always agree.
pub fn evaluate_abuse_signals(
    counts: OrgAbuseCounts,
    evaluated_at: OffsetDateTime,
) -> OrganizationAbuseSignals {
    let egress_pts: i32 = match counts.egress_refusals_24h {
        0 => 0,
        1..=9 => 10,
        10..=49 => 20,
        50..=199 => 30,
        _ => 40,
    };
    let scorer_pts: i32 = match counts.anti_abuse_signals_24h {
        0 => 0,
        1 => 25,
        2..=4 => 40,
        _ => 50,
    };
    let rate_limit_pts: i32 = match counts.rate_limit_bursts_24h {
        0 => 0,
        1..=2 => 10,
        3..=9 => 20,
        _ => 30,
    };
    let failed_pts: i32 = match counts.failed_sandboxes_24h {
        0 => 0,
        1..=2 => 5,
        3..=9 => 15,
        _ => 20,
    };

    let score = (egress_pts + scorer_pts + rate_limit_pts + failed_pts).clamp(0, 100);
    let level = AbuseLevel::from_score(score);

    let mut signals = Vec::new();
    if counts.anti_abuse_signals_24h > 0 {
        signals.push(AbuseSignalItem {
            code: "anti_abuse_scorer",
            label: "Anti-abuse scorer triggers",
            severity: if counts.anti_abuse_signals_24h >= 2 {
                "danger"
            } else {
                "warning"
            },
            count: counts.anti_abuse_signals_24h,
            detail: format!(
                "{} host anti-abuse throttle or quarantine signal(s) in the last 24h",
                counts.anti_abuse_signals_24h
            ),
        });
    }
    if counts.egress_refusals_24h > 0 {
        signals.push(AbuseSignalItem {
            code: "egress_refusals",
            label: "Egress policy refusals",
            severity: if counts.egress_refusals_24h >= 50 {
                "danger"
            } else if counts.egress_refusals_24h >= 10 {
                "warning"
            } else {
                "info"
            },
            count: counts.egress_refusals_24h,
            detail: format!(
                "{} blocked outbound DNS/TCP/UDP egress attempt(s) in the last 24h",
                counts.egress_refusals_24h
            ),
        });
    }
    if counts.rate_limit_bursts_24h > 0 {
        signals.push(AbuseSignalItem {
            code: "rate_limit_bursts",
            label: "429 / 4xx bursts",
            severity: if counts.rate_limit_bursts_24h >= 10 {
                "danger"
            } else if counts.rate_limit_bursts_24h >= 3 {
                "warning"
            } else {
                "info"
            },
            count: counts.rate_limit_bursts_24h,
            detail: format!(
                "{} rate-limit burst window(s) or access-denied spikes in the last 24h",
                counts.rate_limit_bursts_24h
            ),
        });
    }
    if counts.failed_sandboxes_24h > 0 {
        signals.push(AbuseSignalItem {
            code: "failed_sandboxes",
            label: "Failed or egress-locked sandboxes",
            severity: if counts.failed_sandboxes_24h >= 3 {
                "warning"
            } else {
                "info"
            },
            count: counts.failed_sandboxes_24h,
            detail: format!(
                "{} sandbox(es) entered error or egress fail-closed state in the last 24h",
                counts.failed_sandboxes_24h
            ),
        });
    }

    OrganizationAbuseSignals {
        score,
        level,
        egress_refusals_24h: counts.egress_refusals_24h,
        anti_abuse_signals_24h: counts.anti_abuse_signals_24h,
        rate_limit_bursts_24h: counts.rate_limit_bursts_24h,
        failed_sandboxes_24h: counts.failed_sandboxes_24h,
        signals,
        evaluated_at,
    }
}

/// Evaluates 24-hour abuse signals for a single organization.
pub(crate) async fn get_organization_abuse_signals(
    pool: &PgPool,
    organization_id: &str,
) -> AppResult<OrganizationAbuseSignals> {
    let now = OffsetDateTime::now_utc();
    let cutoff_ms = (now - time::Duration::hours(24)).unix_timestamp() * 1000;

    let egress_refusals_24h: i64 = sqlx::query_scalar(
        r#"SELECT COALESCE(SUM(r.count), 0)::bigint
           FROM environment_egress_records r
           JOIN environments e ON e.id = r.environment_id
           WHERE e.org_id = $1
             AND r.outcome = 'refused'
             AND r.last_seen >= NOW() - interval '24 hours'"#,
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(abuse_failure("read 24h egress refusals"))?;

    let anti_abuse_signals_24h: i64 = sqlx::query_scalar(
        r#"SELECT (
               SELECT COUNT(*)::bigint
               FROM audit_logs
               WHERE timestamp >= NOW() - interval '24 hours'
                 AND (
                     metadata->>'organization_id' = $1
                     OR metadata->>'org_id' = $1
                 )
                 AND (
                     action LIKE 'anti_abuse.%'
                     OR action LIKE 'metal.abuse.%'
                     OR action LIKE 'sandbox.quarantine%'
                     OR action LIKE 'sandbox.throttle%'
                 )
           ) + (
               SELECT COALESCE(SUM(count), 0)::bigint
               FROM sandbox_audit_events
               WHERE org_id = $1
                 AND first_at >= NOW() - interval '24 hours'
                 AND (
                     action LIKE 'anti_abuse.%'
                     OR action LIKE 'quarantine%'
                     OR action LIKE 'throttle%'
                 )
           ) + (
               SELECT COALESCE(SUM(count), 0)::bigint
               FROM sandbox_audit_pending
               WHERE org_id = $1
                 AND first_at >= NOW() - interval '24 hours'
                 AND (
                     action LIKE 'anti_abuse.%'
                     OR action LIKE 'quarantine%'
                     OR action LIKE 'throttle%'
                 )
           )"#,
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(abuse_failure("read 24h anti-abuse scorer signals"))?;

    let rate_limit_bursts_24h: i64 = sqlx::query_scalar(
        r#"SELECT (
               SELECT COUNT(*)::bigint
               FROM rate_limit rl
               WHERE rl.last_request >= $2
                 AND rl.count >= 10
                 AND (
                     split_part(rl.key, ':', 2) = $1
                     OR EXISTS (
                         SELECT 1 FROM org_members m
                         WHERE m.org_id = $1
                           AND m.user_id = split_part(rl.key, ':', 2)
                     )
                 )
           ) + (
               SELECT COUNT(*)::bigint
               FROM audit_logs
               WHERE timestamp >= NOW() - interval '24 hours'
                 AND (
                     metadata->>'organization_id' = $1
                     OR metadata->>'org_id' = $1
                 )
                 AND (
                     action LIKE '%.denied'
                     OR action LIKE '%rate_limit%'
                 )
           )"#,
    )
    .bind(organization_id)
    .bind(cutoff_ms)
    .fetch_one(pool)
    .await
    .map_err(abuse_failure("read 24h rate-limit and 4xx bursts"))?;

    let failed_sandboxes_24h: i64 = sqlx::query_scalar(
        r#"SELECT (
               SELECT COUNT(*)::bigint
               FROM environments
               WHERE org_id = $1
                 AND state IN ('error', 'build_failed')
                 AND state_changed_at >= NOW() - interval '24 hours'
           ) + (
               SELECT COUNT(*)::bigint
               FROM sandbox_egress_enforcement s
               JOIN environments e ON e.id = s.environment_id
               WHERE e.org_id = $1
                 AND s.state = 'failed_closed'
                 AND s.reported_at >= NOW() - interval '24 hours'
           )"#,
    )
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(abuse_failure("read 24h failed sandboxes"))?;

    Ok(evaluate_abuse_signals(
        OrgAbuseCounts {
            egress_refusals_24h,
            anti_abuse_signals_24h,
            rate_limit_bursts_24h,
            failed_sandboxes_24h,
        },
        now,
    ))
}

/// Batch-evaluates 24-hour abuse scores across all organizations for the
/// `/admin/organizations/` list without N+1 queries.
pub(crate) async fn list_organization_abuse_summaries(
    pool: &PgPool,
) -> AppResult<HashMap<String, OrganizationAbuseSummary>> {
    let now = OffsetDateTime::now_utc();
    let cutoff_ms = (now - time::Duration::hours(24)).unix_timestamp() * 1000;
    let mut by_org: HashMap<String, OrgAbuseCounts> = HashMap::new();

    let egress_rows: Vec<OrgCountRow> = sqlx::query_as(
        r#"SELECT e.org_id, COALESCE(SUM(r.count), 0)::bigint AS total
           FROM environment_egress_records r
           JOIN environments e ON e.id = r.environment_id
           WHERE r.outcome = 'refused'
             AND r.last_seen >= NOW() - interval '24 hours'
           GROUP BY e.org_id"#,
    )
    .fetch_all(pool)
    .await
    .map_err(abuse_failure("list 24h egress refusals"))?;
    for row in egress_rows {
        by_org.entry(row.org_id).or_default().egress_refusals_24h += row.total;
    }

    let scorer_rows: Vec<OrgCountRow> = sqlx::query_as(
        r#"SELECT org_id, SUM(total)::bigint AS total
           FROM (
               SELECT COALESCE(metadata->>'organization_id', metadata->>'org_id') AS org_id,
                      COUNT(*)::bigint AS total
               FROM audit_logs
               WHERE timestamp >= NOW() - interval '24 hours'
                 AND COALESCE(metadata->>'organization_id', metadata->>'org_id') IS NOT NULL
                 AND (
                     action LIKE 'anti_abuse.%'
                     OR action LIKE 'metal.abuse.%'
                     OR action LIKE 'sandbox.quarantine%'
                     OR action LIKE 'sandbox.throttle%'
                 )
               GROUP BY 1
               UNION ALL
               SELECT org_id, COALESCE(SUM(count), 0)::bigint AS total
               FROM sandbox_audit_events
               WHERE first_at >= NOW() - interval '24 hours'
                 AND (
                     action LIKE 'anti_abuse.%'
                     OR action LIKE 'quarantine%'
                     OR action LIKE 'throttle%'
                 )
               GROUP BY org_id
               UNION ALL
               SELECT org_id, COALESCE(SUM(count), 0)::bigint AS total
               FROM sandbox_audit_pending
               WHERE first_at >= NOW() - interval '24 hours'
                 AND (
                     action LIKE 'anti_abuse.%'
                     OR action LIKE 'quarantine%'
                     OR action LIKE 'throttle%'
                 )
               GROUP BY org_id
           ) combined
           GROUP BY org_id"#,
    )
    .fetch_all(pool)
    .await
    .map_err(abuse_failure("list 24h anti-abuse scorer signals"))?;
    for row in scorer_rows {
        by_org.entry(row.org_id).or_default().anti_abuse_signals_24h += row.total;
    }

    let burst_rows: Vec<OrgCountRow> = sqlx::query_as(
        r#"SELECT org_id, SUM(total)::bigint AS total
           FROM (
               SELECT m.org_id, COUNT(DISTINCT rl.id)::bigint AS total
               FROM rate_limit rl
               JOIN org_members m ON m.user_id = split_part(rl.key, ':', 2)
               WHERE rl.last_request >= $1
                 AND rl.count >= 10
               GROUP BY m.org_id
               UNION ALL
               SELECT COALESCE(metadata->>'organization_id', metadata->>'org_id') AS org_id,
                      COUNT(*)::bigint AS total
               FROM audit_logs
               WHERE timestamp >= NOW() - interval '24 hours'
                 AND COALESCE(metadata->>'organization_id', metadata->>'org_id') IS NOT NULL
                 AND (
                     action LIKE '%.denied'
                     OR action LIKE '%rate_limit%'
                 )
               GROUP BY 1
           ) combined
           GROUP BY org_id"#,
    )
    .bind(cutoff_ms)
    .fetch_all(pool)
    .await
    .map_err(abuse_failure("list 24h rate-limit bursts"))?;
    for row in burst_rows {
        by_org.entry(row.org_id).or_default().rate_limit_bursts_24h += row.total;
    }

    let failed_rows: Vec<OrgCountRow> = sqlx::query_as(
        r#"SELECT org_id, SUM(total)::bigint AS total
           FROM (
               SELECT org_id, COUNT(*)::bigint AS total
               FROM environments
               WHERE state IN ('error', 'build_failed')
                 AND state_changed_at >= NOW() - interval '24 hours'
               GROUP BY org_id
               UNION ALL
               SELECT e.org_id, COUNT(*)::bigint AS total
               FROM sandbox_egress_enforcement s
               JOIN environments e ON e.id = s.environment_id
               WHERE s.state = 'failed_closed'
                 AND s.reported_at >= NOW() - interval '24 hours'
               GROUP BY e.org_id
           ) combined
           GROUP BY org_id"#,
    )
    .fetch_all(pool)
    .await
    .map_err(abuse_failure("list 24h failed sandboxes"))?;
    for row in failed_rows {
        by_org.entry(row.org_id).or_default().failed_sandboxes_24h += row.total;
    }

    Ok(by_org
        .into_iter()
        .map(|(org_id, counts)| {
            let evaluated = evaluate_abuse_signals(counts, now);
            (
                org_id,
                OrganizationAbuseSummary {
                    score: evaluated.score,
                    level: evaluated.level,
                },
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_org_scores_zero_and_low_with_no_signals() {
        let now = OffsetDateTime::now_utc();
        let evaluated = evaluate_abuse_signals(OrgAbuseCounts::default(), now);
        assert_eq!(evaluated.score, 0);
        assert_eq!(evaluated.level, AbuseLevel::Low);
        assert!(evaluated.signals.is_empty());
    }

    #[test]
    fn elevated_egress_and_rate_limit_bursts_raise_score_and_tier() {
        let now = OffsetDateTime::now_utc();
        let elevated = evaluate_abuse_signals(
            OrgAbuseCounts {
                egress_refusals_24h: 15,
                anti_abuse_signals_24h: 0,
                rate_limit_bursts_24h: 2,
                failed_sandboxes_24h: 0,
            },
            now,
        );
        assert_eq!(elevated.score, 30);
        assert_eq!(elevated.level, AbuseLevel::Elevated);
        assert_eq!(elevated.signals.len(), 2);

        let critical = evaluate_abuse_signals(
            OrgAbuseCounts {
                egress_refusals_24h: 250,
                anti_abuse_signals_24h: 3,
                rate_limit_bursts_24h: 12,
                failed_sandboxes_24h: 4,
            },
            now,
        );
        assert_eq!(critical.score, 100);
        assert_eq!(critical.level, AbuseLevel::Critical);
        assert_eq!(critical.signals.len(), 4);
    }
}
