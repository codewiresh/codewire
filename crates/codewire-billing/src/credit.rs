//! Prepaid compute credit (#3381). Metering draws each running sandbox
//! session's allocated vCPU, memory and disk from its organization's credit,
//! per second, at the organization's rate card.
//!
//! Each session carries a watermark (`credit_drawn_through`). One draw locks
//! an organization's due sessions, writes one `usage` ledger entry for the
//! time since their watermarks, and moves the watermarks, in one
//! transaction: a failed or concurrent draw never charges the same second
//! twice. An organization on the Unlimited card is never charged, but its
//! watermarks still move, so a later switch to another card charges only
//! from the switch.
//!
//! An open session draws only through its last observation. A session whose
//! runtime vanishes closes at that time, and metering stops counting there,
//! so credit drawn past it could never be earned (#3898).

use std::sync::OnceLock;
use std::time::Duration;

use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::usage_discount::apply_usage_discount_bps;
use prometheus::{CounterVec, IntCounterVec, Opts, register_counter_vec, register_int_counter_vec};
use sqlx::PgPool;
use time::OffsetDateTime;

/// Prometheus counter for billed running sandbox seconds by `runtime_tier`.
pub const BILLED_SANDBOX_SECONDS_METRIC: &str = "codewire_billing_billed_sandbox_seconds_total";
/// Prometheus counter for drawn usage in nano-EUR by `runtime_tier`.
pub const USAGE_DRAWN_NANO_EUR_METRIC: &str = "codewire_billing_usage_drawn_nano_eur_total";

static BILLED_SANDBOX_SECONDS: OnceLock<CounterVec> = OnceLock::new();
static USAGE_DRAWN_NANO_EUR: OnceLock<IntCounterVec> = OnceLock::new();

fn billed_sandbox_seconds_metric() -> &'static CounterVec {
    BILLED_SANDBOX_SECONDS.get_or_init(|| {
        register_counter_vec!(
            Opts::new(
                BILLED_SANDBOX_SECONDS_METRIC,
                "Total billed running sandbox seconds by runtime_tier."
            ),
            &["runtime_tier"]
        )
        .expect("billed sandbox seconds metric registration must be unique")
    })
}

fn usage_drawn_nano_eur_metric() -> &'static IntCounterVec {
    USAGE_DRAWN_NANO_EUR.get_or_init(|| {
        register_int_counter_vec!(
            Opts::new(
                USAGE_DRAWN_NANO_EUR_METRIC,
                "Total usage drawn in nano-euros by runtime_tier."
            ),
            &["runtime_tier"]
        )
        .expect("usage drawn nano-eur metric registration must be unique")
    })
}

/// Zero-initializes every billing unit-economics series across the closed
/// `runtime_tier` label set so `/metrics` exposes all tiers from startup.
pub fn expose_metrics() {
    let billed_seconds = billed_sandbox_seconds_metric();
    let usage_drawn = usage_drawn_nano_eur_metric();
    for tier in RuntimeTier::ALL {
        let _ = billed_seconds.with_label_values(&[tier.as_str()]);
        let _ = usage_drawn.with_label_values(&[tier.as_str()]);
    }
}

fn record_draw_metrics(rates: Rates, rate_card: &str, windows: &[SessionWindow]) {
    let billed_seconds = billed_sandbox_seconds_metric();
    let usage_drawn = usage_drawn_nano_eur_metric();
    for tier in RuntimeTier::ALL {
        let running_micros: i128 = windows
            .iter()
            .filter(|w| w.runtime_tier == tier && !w.paused)
            .map(|w| i128::from(w.microseconds.max(0)))
            .sum();
        if running_micros > 0 {
            billed_seconds
                .with_label_values(&[tier.as_str()])
                .inc_by(running_micros as f64 / 1_000_000.0);
        }
        if rate_card != UNLIMITED_RATE_CARD {
            let tier_windows: Vec<SessionWindow> = windows
                .iter()
                .copied()
                .filter(|w| w.runtime_tier == tier)
                .collect();
            if !tier_windows.is_empty() {
                let tier_amount = usage_nano_eur(rates, &tier_windows);
                if let Ok(amount_u64) = u64::try_from(tier_amount)
                    && amount_u64 > 0
                {
                    usage_drawn
                        .with_label_values(&[tier.as_str()])
                        .inc_by(amount_u64);
                }
            }
        }
    }
}

/// How often the leader draws usage.
pub const CREDIT_METERING_INTERVAL: Duration = Duration::from_secs(60);

/// The rate card that is never charged.
pub const UNLIMITED_RATE_CARD: &str = "unlimited";

/// Execution / CPU-allocation billing tier recorded on `sandbox_running_sessions`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RuntimeTier {
    #[default]
    Standard,
    Gvisor,
    Reserved,
    Confidential,
}

impl RuntimeTier {
    pub const ALL: [Self; 4] = [
        Self::Standard,
        Self::Gvisor,
        Self::Reserved,
        Self::Confidential,
    ];

    pub fn parse(raw: &str) -> Self {
        match raw {
            "gvisor" => Self::Gvisor,
            "reserved" => Self::Reserved,
            "confidential" => Self::Confidential,
            _ => Self::Standard,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Gvisor => "gvisor",
            Self::Reserved => "reserved",
            Self::Confidential => "confidential",
        }
    }
}

/// A rate card's prices, in nano-euros per unit-hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rates {
    pub cpu_per_vcpu_hour: i64,
    pub gvisor_cpu_per_vcpu_hour: i64,
    pub reserved_cpu_per_vcpu_hour: i64,
    pub confidential_cpu_per_vcpu_hour: i64,
    pub memory_per_gib_hour: i64,
    pub disk_per_gib_hour: i64,
    /// A GiB-hour of disk while a Sandbox is suspended.
    pub parked_storage_per_gib_hour: i64,
    /// A GiB-hour of stored hosted snapshot storage.
    pub snapshot_storage_per_gib_hour: i64,
    /// Legacy gVisor compute multiplier in basis points (`0..=10_000`), kept
    /// for wire compatibility. Explicit tier vCPU rates govern per-tier billing.
    pub gvisor_compute_multiplier_bps: i32,
}

impl Rates {
    pub fn cpu_rate_for(self, tier: RuntimeTier) -> i64 {
        match tier {
            RuntimeTier::Standard => self.cpu_per_vcpu_hour,
            RuntimeTier::Gvisor => self.gvisor_cpu_per_vcpu_hour,
            RuntimeTier::Reserved => self.reserved_cpu_per_vcpu_hour,
            RuntimeTier::Confidential => self.confidential_cpu_per_vcpu_hour,
        }
    }

    #[must_use]
    pub fn with_discount_bps(self, discount_bps: i32) -> Self {
        Self {
            cpu_per_vcpu_hour: apply_usage_discount_bps(self.cpu_per_vcpu_hour, discount_bps),
            gvisor_cpu_per_vcpu_hour: apply_usage_discount_bps(
                self.gvisor_cpu_per_vcpu_hour,
                discount_bps,
            ),
            reserved_cpu_per_vcpu_hour: apply_usage_discount_bps(
                self.reserved_cpu_per_vcpu_hour,
                discount_bps,
            ),
            confidential_cpu_per_vcpu_hour: apply_usage_discount_bps(
                self.confidential_cpu_per_vcpu_hour,
                discount_bps,
            ),
            memory_per_gib_hour: apply_usage_discount_bps(self.memory_per_gib_hour, discount_bps),
            disk_per_gib_hour: apply_usage_discount_bps(self.disk_per_gib_hour, discount_bps),
            parked_storage_per_gib_hour: apply_usage_discount_bps(
                self.parked_storage_per_gib_hour,
                discount_bps,
            ),
            snapshot_storage_per_gib_hour: apply_usage_discount_bps(
                self.snapshot_storage_per_gib_hour,
                discount_bps,
            ),
            gvisor_compute_multiplier_bps: self.gvisor_compute_multiplier_bps,
        }
    }
}

/// Basis-point denominator for full-rate compute (`100%`).
pub const BASIS_POINTS_FULL: i32 = 10_000;
/// Default compute (CPU + memory) multiplier in basis points for the discounted
/// `gvisor` isolation tier (`50%` off compute; persistent disk stays at the
/// full rate, #6935).
pub const GVISOR_COMPUTE_MULTIPLIER_BPS: i32 = 5_000;

/// Compute (CPU + memory) multiplier in basis points for a sandbox session's
/// `runtime_tier`, using `gvisor_compute_multiplier_bps` from the organization's
/// rate card. Persistent disk is always charged at [`BASIS_POINTS_FULL`].
pub fn compute_multiplier_bps_for(runtime_tier: &str, gvisor_compute_multiplier_bps: i32) -> i32 {
    if runtime_tier == "gvisor" {
        gvisor_compute_multiplier_bps.clamp(0, BASIS_POINTS_FULL)
    } else {
        BASIS_POINTS_FULL
    }
}

/// Default compute multiplier for `runtime_tier` using
/// [`GVISOR_COMPUTE_MULTIPLIER_BPS`].
pub fn compute_multiplier_bps(runtime_tier: &str) -> i32 {
    compute_multiplier_bps_for(runtime_tier, GVISOR_COMPUTE_MULTIPLIER_BPS)
}

/// One session's allocated size and the time to draw for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionWindow {
    pub cpu_millicores: i32,
    pub memory_mib: i32,
    pub disk_gib: i32,
    pub microseconds: i64,
    /// A paused `standard` session's (#5529): only its disk is drawn, at
    /// the storage rate.
    pub paused: bool,
    /// Compute (CPU + memory) multiplier in basis points (`10_000` = full rate).
    /// Per-tier vCPU pricing uses `runtime_tier` with `BASIS_POINTS_FULL`.
    pub compute_multiplier_bps: i32,
    /// Billing tier selecting the vCPU rate (`standard`, `gvisor`, `reserved`,
    /// `confidential`).
    pub runtime_tier: RuntimeTier,
}

const HOUR_MICROSECONDS: i128 = 3_600_000_000;
const BYTES_PER_GIB: i128 = 1_073_741_824;
// Millicores per vCPU, MiB per GiB, one hour in microseconds, and the basis
// point denominator share one denominator, so the sum is divided, and rounded
// down, once.
const DENOMINATOR: i128 = 1_000 * 1_024 * HOUR_MICROSECONDS * (BASIS_POINTS_FULL as i128);
const SNAPSHOT_DENOMINATOR: i128 = BYTES_PER_GIB * HOUR_MICROSECONDS;

/// Free stored snapshot storage allowance per organization (`10 GiB`,
/// with additional stored snapshot capacity billed at `$0.08/GiB-month`).
pub const SNAPSHOT_STORAGE_FREE_GIB: i64 = 10;
pub const SNAPSHOT_STORAGE_FREE_BYTES: i64 = SNAPSHOT_STORAGE_FREE_GIB * (1_i64 << 30);

/// One ready stored snapshot's billed size and the time to draw for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotWindow {
    /// Recorded billed snapshot size in bytes (`hosted_snapshots.size_bytes`),
    /// never inflated for internal PVC headroom.
    pub size_bytes: i64,
    pub microseconds: i64,
}

/// One ready stored snapshot's billed size over a relative interval
/// `[from_micros, to_micros]` for concurrent free-allowance metering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotInterval {
    pub size_bytes: i64,
    pub from_micros: i64,
    pub to_micros: i64,
}

/// What stored snapshots cost at `rate_nano_eur_per_gib_hour`, in nano-euros,
/// rounded down once across all windows (without applying a free allowance).
pub fn snapshot_storage_usage_nano_eur(
    rate_nano_eur_per_gib_hour: i64,
    windows: &[SnapshotWindow],
) -> i64 {
    let rate = i128::from(rate_nano_eur_per_gib_hour.max(0));
    if rate == 0 {
        return 0;
    }
    let numerator: i128 = windows
        .iter()
        .map(|window| {
            let bytes = i128::from(window.size_bytes.max(0));
            let time = i128::from(window.microseconds.max(0));
            bytes.saturating_mul(rate).saturating_mul(time)
        })
        .sum();
    i64::try_from(numerator / SNAPSHOT_DENOMINATOR).unwrap_or(i64::MAX)
}

/// What an organization's stored snapshots cost at `rate_nano_eur_per_gib_hour`
/// after subtracting the concurrent `free_bytes` allowance (default 10 GiB per
/// organization), rounded down once across all intervals.
pub fn snapshot_storage_usage_with_free_allowance_nano_eur(
    rate_nano_eur_per_gib_hour: i64,
    free_bytes: i64,
    intervals: &[SnapshotInterval],
) -> i64 {
    let rate = i128::from(rate_nano_eur_per_gib_hour.max(0));
    if rate == 0 || intervals.is_empty() {
        return 0;
    }
    let free = i128::from(free_bytes.max(0));
    let mut events: Vec<(i64, i128)> = Vec::with_capacity(intervals.len() * 2);
    for iv in intervals {
        if iv.size_bytes <= 0 || iv.to_micros <= iv.from_micros {
            continue;
        }
        let bytes = i128::from(iv.size_bytes);
        events.push((iv.from_micros, bytes));
        events.push((iv.to_micros, -bytes));
    }
    if events.is_empty() {
        return 0;
    }
    events.sort_unstable_by_key(|(t, _)| *t);

    let mut active_bytes: i128 = 0;
    let mut numerator: i128 = 0;
    let mut idx = 0;
    while idx < events.len() {
        let t = events[idx].0;
        while idx < events.len() && events[idx].0 == t {
            active_bytes += events[idx].1;
            idx += 1;
        }
        if idx < events.len() {
            let next_t = events[idx].0;
            let dt = i128::from(next_t) - i128::from(t);
            let billable = active_bytes - free;
            if dt > 0 && billable > 0 {
                numerator =
                    numerator.saturating_add(billable.saturating_mul(rate).saturating_mul(dt));
            }
        }
    }
    i64::try_from(numerator / SNAPSHOT_DENOMINATOR).unwrap_or(i64::MAX)
}

/// What the windows cost at `rates`, in nano-euros, rounded down. A paused
/// window costs only its disk, at the storage rate.
pub fn usage_nano_eur(rates: Rates, windows: &[SessionWindow]) -> i64 {
    let full_bps = i128::from(BASIS_POINTS_FULL);
    let numerator: i128 = windows
        .iter()
        .map(|window| {
            let time = i128::from(window.microseconds.max(0));
            let disk = i128::from(window.disk_gib.max(0)) * 1_024_000;
            if window.paused {
                return disk * i128::from(rates.parked_storage_per_gib_hour) * full_bps * time;
            }
            let bps = i128::from(window.compute_multiplier_bps.max(0));
            let cpu = i128::from(window.cpu_millicores.max(0))
                * 1_024
                * i128::from(rates.cpu_rate_for(window.runtime_tier))
                * bps;
            let memory = i128::from(window.memory_mib.max(0))
                * 1_000
                * i128::from(rates.memory_per_gib_hour)
                * bps;
            let disk = disk * i128::from(rates.disk_per_gib_hour) * full_bps;
            (cpu + memory + disk) * time
        })
        .sum();
    i64::try_from(numerator / DENOMINATOR).unwrap_or(i64::MAX)
}

/// Per-environment drawn spend in nano-USD for one metering tick, grouped by
/// `environment_id` in deterministic order.
pub fn per_environment_usage_nano_usd(
    rates: Rates,
    rate_card: &str,
    sessions: &[(&str, SessionWindow)],
) -> Vec<(String, i64)> {
    if rate_card == UNLIMITED_RATE_CARD || sessions.is_empty() {
        return Vec::new();
    }
    let mut grouped: std::collections::BTreeMap<&str, Vec<SessionWindow>> =
        std::collections::BTreeMap::new();
    for (env_id, window) in sessions {
        grouped.entry(*env_id).or_default().push(*window);
    }
    grouped
        .into_iter()
        .filter_map(|(env_id, windows)| {
            let cost = usage_nano_eur(rates, &windows);
            (cost > 0).then(|| (env_id.to_owned(), cost))
        })
        .collect()
}

/// Whether an environment's cumulative spend has reached or exceeded its
/// configured spend ceiling.
pub const fn spend_ceiling_exceeded(
    cumulative_cost_nano_usd: i64,
    max_cost_nano_usd: Option<i64>,
) -> bool {
    match max_cost_nano_usd {
        Some(limit) if limit > 0 => cumulative_cost_nano_usd >= limit,
        _ => false,
    }
}

/// One run of the draw.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DrawSummary {
    pub organizations: usize,
    pub failed: usize,
    pub drawn_nano_eur: i64,
}

/// Draws every organization with due sessions or ready stored snapshots. A
/// failed organization is logged and drawn again on the next run, from the same
/// watermarks.
pub async fn draw_due_usage(pool: &PgPool) -> anyhow::Result<DrawSummary> {
    let organizations: Vec<String> = sqlx::query_scalar(
        r#"SELECT DISTINCT organization_id FROM (
               SELECT organization_id FROM sandbox_running_sessions
               WHERE ended_at IS NULL OR credit_drawn_through IS NULL
                  OR credit_drawn_through < ended_at
               UNION
               SELECT org_id AS organization_id FROM hosted_snapshots
               WHERE state = 'ready' AND size_bytes > 0
           ) due"#,
    )
    .fetch_all(pool)
    .await
    .map_err(|error| anyhow::anyhow!("list organizations with due usage: {error}"))?;
    let mut summary = DrawSummary::default();
    for organization_id in organizations {
        match draw_organization(pool, &organization_id).await {
            Ok(drawn) => {
                summary.organizations += 1;
                summary.drawn_nano_eur = summary.drawn_nano_eur.saturating_add(drawn);
            }
            Err(error) => {
                summary.failed += 1;
                tracing::error!(organization_id, %error, "credit metering: draw failed");
            }
        }
    }
    Ok(summary)
}

/// Draws one organization's due sessions (each through its end or, while it is
/// open, its last observation) and ready stored snapshots (through `now`), and
/// returns the total amount drawn, in nano-euros.
pub async fn draw_organization(pool: &PgPool, organization_id: &str) -> anyhow::Result<i64> {
    let mut transaction = pool.begin().await?;
    type RateCardRow = (String, i32, i64, i64, i64, i64, i64, i64, i64, i64, i32);
    let card: Option<RateCardRow> = sqlx::query_as(
        r#"SELECT o.rate_card, o.usage_discount_bps,
                  r.cpu_nano_eur_per_vcpu_hour,
                  r.gvisor_cpu_nano_eur_per_vcpu_hour,
                  r.reserved_cpu_nano_eur_per_vcpu_hour,
                  r.confidential_cpu_nano_eur_per_vcpu_hour,
                  r.memory_nano_eur_per_gib_hour, r.disk_nano_eur_per_gib_hour,
                  r.parked_storage_nano_eur_per_gib_hour,
                  r.snapshot_storage_nano_eur_per_gib_hour,
                  r.gvisor_compute_multiplier_bps
           FROM organizations o
           JOIN billing_rate_cards r ON r.rate_card = o.rate_card
           WHERE o.id = $1"#,
    )
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((
        rate_card,
        usage_discount_bps,
        cpu,
        gvisor_cpu,
        reserved_cpu,
        confidential_cpu,
        memory,
        disk,
        parked_storage,
        snapshot_storage,
        gvisor_multiplier_bps,
    )) = card
    else {
        // Deleted since it was listed; its sessions went with it.
        return Ok(0);
    };
    clear_exhausted_if_funded(&mut transaction, organization_id).await?;
    let now: OffsetDateTime = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *transaction)
        .await?;
    type Row = (
        String,
        String,
        i32,
        i32,
        i32,
        OffsetDateTime,
        OffsetDateTime,
        bool,
        String,
    );
    // Lock candidate `environments` rows in deterministic `id` order before
    // `sandbox_running_sessions` so credit metering follows the same
    // `environments -> sandbox_running_sessions` lock hierarchy as lifecycle
    // destroy and cleanup transactions and never AB-BA deadlocks (40P01).
    let locked_env_ids: Vec<String> = sqlx::query_scalar(
        r#"SELECT id
           FROM environments
           WHERE org_id = $1
             AND (
               id IN (
                 SELECT environment_id
                 FROM sandbox_running_sessions
                 WHERE organization_id = $1
                   AND (ended_at IS NULL OR credit_drawn_through IS NULL
                        OR credit_drawn_through < ended_at)
               )
               OR (
                 max_cost_nano_usd IS NOT NULL
                 AND budget_exceeded_at IS NULL
                 AND desired_state = 'started'
                 AND state NOT IN ('stopped', 'stopping', 'destroyed', 'destroying', 'error', 'archived')
               )
             )
           ORDER BY id
           FOR NO KEY UPDATE"#,
    )
    .bind(organization_id)
    .fetch_all(&mut *transaction)
    .await?;

    let due: Vec<Row> = if locked_env_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            r#"SELECT id, environment_id, cpu_millicores, memory_mib, disk_gib,
                      COALESCE(credit_drawn_through, started_at),
                      LEAST(COALESCE(ended_at, last_observed_at), $2),
                      rate_kind IN ('paused', 'hibernated'),
                      runtime_tier
               FROM sandbox_running_sessions
               WHERE organization_id = $1
                 AND environment_id = ANY($3)
                 AND (ended_at IS NULL OR credit_drawn_through IS NULL
                      OR credit_drawn_through < ended_at)
               ORDER BY id
               FOR UPDATE"#,
        )
        .bind(organization_id)
        .bind(now)
        .bind(&locked_env_ids)
        .fetch_all(&mut *transaction)
        .await?
    };
    let due: Vec<Row> = due
        .into_iter()
        .filter(|(_, _, _, _, _, from, to, _, _)| to > from)
        .collect();

    type SnapshotRow = (String, i64, OffsetDateTime, OffsetDateTime);
    let due_snapshots: Vec<SnapshotRow> = sqlx::query_as(
        r#"SELECT id, size_bytes,
                  COALESCE(credit_drawn_through, updated_at),
                  $2
           FROM hosted_snapshots
           WHERE org_id = $1
             AND state = 'ready'
             AND size_bytes > 0
           ORDER BY id
           FOR UPDATE"#,
    )
    .bind(organization_id)
    .bind(now)
    .fetch_all(&mut *transaction)
    .await?;
    let due_snapshots: Vec<SnapshotRow> = due_snapshots
        .into_iter()
        .filter(|(_, _, from, to)| to > from)
        .collect();

    if due.is_empty() && due_snapshots.is_empty() {
        if !locked_env_ids.is_empty() {
            enforce_environment_spend_ceilings(
                &mut transaction,
                organization_id,
                &locked_env_ids,
                now,
            )
            .await?;
        }
        transaction.commit().await?;
        return Ok(0);
    }

    let windows: Vec<SessionWindow> = due
        .iter()
        .map(
            |(_, _, cpu, memory, disk, from, to, paused, runtime_tier)| SessionWindow {
                cpu_millicores: *cpu,
                memory_mib: *memory,
                disk_gib: *disk,
                microseconds: i64::try_from((*to - *from).whole_microseconds()).unwrap_or(i64::MAX),
                paused: *paused,
                compute_multiplier_bps: BASIS_POINTS_FULL,
                runtime_tier: RuntimeTier::parse(runtime_tier),
            },
        )
        .collect();
    let snapshot_base = due_snapshots.iter().map(|row| row.2).min().unwrap_or(now);
    let snapshot_intervals: Vec<SnapshotInterval> = due_snapshots
        .iter()
        .map(|(_, size_bytes, from, to)| SnapshotInterval {
            size_bytes: *size_bytes,
            from_micros: i64::try_from((*from - snapshot_base).whole_microseconds()).unwrap_or(0),
            to_micros: i64::try_from((*to - snapshot_base).whole_microseconds())
                .unwrap_or(i64::MAX),
        })
        .collect();
    let rates = Rates {
        cpu_per_vcpu_hour: cpu,
        gvisor_cpu_per_vcpu_hour: gvisor_cpu,
        reserved_cpu_per_vcpu_hour: reserved_cpu,
        confidential_cpu_per_vcpu_hour: confidential_cpu,
        memory_per_gib_hour: memory,
        disk_per_gib_hour: disk,
        parked_storage_per_gib_hour: parked_storage,
        snapshot_storage_per_gib_hour: snapshot_storage,
        gvisor_compute_multiplier_bps: gvisor_multiplier_bps,
    }
    .with_discount_bps(usage_discount_bps);
    let amount = if rate_card == UNLIMITED_RATE_CARD {
        0
    } else {
        usage_nano_eur(rates, &windows).saturating_add(
            snapshot_storage_usage_with_free_allowance_nano_eur(
                rates.snapshot_storage_per_gib_hour,
                SNAPSHOT_STORAGE_FREE_BYTES,
                &snapshot_intervals,
            ),
        )
    };
    if amount > 0 {
        let started = due
            .iter()
            .map(|row| row.5)
            .chain(due_snapshots.iter().map(|row| row.2))
            .min()
            .unwrap_or(now);
        let ended = due
            .iter()
            .map(|row| row.6)
            .chain(due_snapshots.iter().map(|row| row.3))
            .max()
            .unwrap_or(now);
        let idempotency_key = format!("usage:{}", crate::time_util::format_rfc3339_micros(now));
        record_usage_draw(
            &mut transaction,
            organization_id,
            &rate_card,
            now,
            (started, ended),
            amount,
            &idempotency_key,
        )
        .await?;
    }
    if !due.is_empty() {
        let ids: Vec<String> = due.iter().map(|row| row.0.clone()).collect();
        let through: Vec<OffsetDateTime> = due.iter().map(|row| row.6).collect();
        sqlx::query(
            r#"UPDATE sandbox_running_sessions s
               SET credit_drawn_through = d.through
               FROM UNNEST($1::text[], $2::timestamptz[]) AS d(id, through)
               WHERE s.id = d.id"#,
        )
        .bind(&ids)
        .bind(&through)
        .execute(&mut *transaction)
        .await?;

        let env_sessions: Vec<(&str, SessionWindow)> = due
            .iter()
            .zip(windows.iter())
            .map(|(row, window)| (row.1.as_str(), *window))
            .collect();
        let env_costs = per_environment_usage_nano_usd(rates, &rate_card, &env_sessions);
        if !env_costs.is_empty() {
            let env_ids: Vec<String> = env_costs.iter().map(|(id, _)| id.clone()).collect();
            let costs: Vec<i64> = env_costs.iter().map(|(_, cost)| *cost).collect();
            sqlx::query(
                r#"UPDATE environments e
                   SET cumulative_cost_nano_usd = e.cumulative_cost_nano_usd + d.cost
                   FROM UNNEST($1::text[], $2::bigint[]) AS d(id, cost)
                   WHERE e.id = d.id"#,
            )
            .bind(&env_ids)
            .bind(&costs)
            .execute(&mut *transaction)
            .await?;
        }
    }
    if !locked_env_ids.is_empty() {
        enforce_environment_spend_ceilings(&mut transaction, organization_id, &locked_env_ids, now)
            .await?;
    }
    if !due_snapshots.is_empty() {
        let snap_ids: Vec<String> = due_snapshots.iter().map(|row| row.0.clone()).collect();
        let snap_through: Vec<OffsetDateTime> = due_snapshots.iter().map(|row| row.3).collect();
        sqlx::query(
            r#"UPDATE hosted_snapshots s
               SET credit_drawn_through = d.through
               FROM UNNEST($1::text[], $2::timestamptz[]) AS d(id, through)
               WHERE s.id = d.id"#,
        )
        .bind(&snap_ids)
        .bind(&snap_through)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    record_draw_metrics(rates, &rate_card, &windows);
    Ok(amount)
}

/// Evaluates per-sandbox spend ceilings for `organization_id`: any started
/// environment whose `cumulative_cost_nano_usd >= max_cost_nano_usd` is marked
/// `budget_exceeded_at = now` and recorded with a `budget_exceeded` audit event
/// in the same transaction. The orchestration reconciler then stops or
/// hibernates the sandbox while keeping its disk intact at $0 (#9014).
async fn enforce_environment_spend_ceilings(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    locked_env_ids: &[String],
    now: OffsetDateTime,
) -> anyhow::Result<usize> {
    if locked_env_ids.is_empty() {
        return Ok(0);
    }
    type BreachedRow = (String, String, i64, i64, String);
    let breached: Vec<BreachedRow> = sqlx::query_as(
        r#"SELECT id, created_by, max_cost_nano_usd, cumulative_cost_nano_usd, budget_action
           FROM environments
           WHERE org_id = $1
             AND id = ANY($2)
             AND max_cost_nano_usd IS NOT NULL
             AND cumulative_cost_nano_usd >= max_cost_nano_usd
             AND budget_exceeded_at IS NULL
             AND desired_state = 'started'
             AND state NOT IN ('stopped', 'stopping', 'destroyed', 'destroying', 'error', 'archived')
           ORDER BY id
           FOR NO KEY UPDATE"#,
    )
    .bind(organization_id)
    .bind(locked_env_ids)
    .fetch_all(&mut **transaction)
    .await?;

    for (env_id, created_by, max_cost_nano_usd, cumulative_cost_nano_usd, budget_action) in
        &breached
    {
        if !spend_ceiling_exceeded(*cumulative_cost_nano_usd, Some(*max_cost_nano_usd)) {
            continue;
        }
        sqlx::query(
            r#"UPDATE environments
               SET budget_exceeded_at = $2
               WHERE id = $1
                 AND budget_exceeded_at IS NULL"#,
        )
        .bind(env_id)
        .bind(now)
        .execute(&mut **transaction)
        .await?;

        sqlx::query(
            r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
               VALUES (gen_random_uuid()::text, $1, 'budget_exceeded', $2,
                       jsonb_build_object(
                           'organization_id', $3::text,
                           'environment_id', $4::text,
                           'max_cost_nano_usd', $5::bigint,
                           'cumulative_cost_nano_usd', $6::bigint,
                           'budget_action', $7::text
                       ),
                       'warning')"#,
        )
        .bind(now)
        .bind(created_by)
        .bind(organization_id)
        .bind(env_id)
        .bind(*max_cost_nano_usd)
        .bind(*cumulative_cost_nano_usd)
        .bind(budget_action)
        .execute(&mut **transaction)
        .await?;

        tracing::warn!(
            organization_id,
            environment_id = %env_id,
            max_cost_nano_usd,
            cumulative_cost_nano_usd,
            budget_action = %budget_action,
            "credit metering: environment reached spend ceiling"
        );
    }

    Ok(breached.len())
}

pub(crate) async fn record_usage_draw(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    rate_card: &str,
    now: OffsetDateTime,
    (started, ended): (OffsetDateTime, OffsetDateTime),
    amount: i64,
    idempotency_key: &str,
) -> anyhow::Result<()> {
    let mut remaining = amount;
    // Two-bucket metering (#6659): draw from the active cycle's monthly
    // plan allowance first, then draw any excess from prepaid credit.
    let allowance: Option<(i64, i64, i64)> = sqlx::query_as(
        r#"SELECT id, granted_nano_usd, drawn_nano_usd
           FROM billing_plan_allowances
           WHERE organization_id = $1
             AND period_start <= $2
             AND period_end > $2
             AND drawn_nano_usd < granted_nano_usd
           ORDER BY period_end ASC, id ASC
           LIMIT 1
           FOR UPDATE"#,
    )
    .bind(organization_id)
    .bind(now)
    .fetch_optional(&mut **transaction)
    .await?;
    if let Some((allowance_id, granted, drawn)) = allowance {
        let available = (granted - drawn).max(0);
        let from_allowance = remaining.min(available);
        if from_allowance > 0 {
            sqlx::query(
                r#"UPDATE billing_plan_allowances
                   SET drawn_nano_usd = drawn_nano_usd + $2,
                       updated_at = now()
                   WHERE id = $1"#,
            )
            .bind(allowance_id)
            .bind(from_allowance)
            .execute(&mut **transaction)
            .await?;
            remaining -= from_allowance;
        }
    }
    if remaining > 0 {
        sqlx::query(
            r#"INSERT INTO billing_credit_ledger
                   (organization_id, entry_kind, amount_nano_eur, idempotency_key,
                    rate_card, usage_started_at, usage_ended_at)
               VALUES ($1, 'usage', $2, $3, $4, $5, $6)"#,
        )
        .bind(organization_id)
        .bind(-remaining)
        .bind(idempotency_key)
        .bind(rate_card)
        .bind(started)
        .bind(ended)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

const NANO_EUR_PER_EURO: i64 = 1_000_000_000;
pub(crate) const NANO_EUR_PER_CENT: i64 = 10_000_000;

async fn clear_exhausted_if_funded(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"UPDATE organizations o SET credit_exhausted_at = NULL
           WHERE o.id = $1 AND o.credit_exhausted_at IS NOT NULL
             AND (o.rate_card = 'unlimited'
                  OR EXISTS (
                      SELECT 1 FROM billing_credit_balances b
                      WHERE b.organization_id = o.id AND b.balance_nano_eur > 0)
                  OR EXISTS (
                      SELECT 1 FROM billing_plan_allowances a
                      WHERE a.organization_id = o.id
                        AND a.period_start <= now()
                        AND a.period_end > now()
                        AND a.drawn_nano_usd < a.granted_nano_usd))"#,
    )
    .bind(organization_id)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// One ledger row's signed change and timestamp, in ledger `id` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LedgerStep {
    amount_nano_eur: i64,
    created_at: OffsetDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct LedgerStepWithBalance {
    amount_nano_eur: i64,
    created_at: OffsetDateTime,
    current_balance: i64,
}

/// When an organization was marked exhausted at `marked_at` and its balance
/// later rose above zero and fell back to zero or below (within one billing
/// tick, before settlement saw the positive balance), returns the timestamp
/// of the ledger entry that started the latest out-of-credit spell (#6523).
///
/// `steps_newest_first` must hold every ledger row from the earliest credit
/// after `marked_at` through the latest row, ordered newest (`id DESC`) first,
/// with `current_balance` equal to the balance after all of them.
fn re_exhausted_at_since(
    marked_at: OffsetDateTime,
    current_balance: i64,
    steps_newest_first: &[LedgerStep],
) -> Option<OffsetDateTime> {
    if current_balance > 0 {
        return None;
    }
    let mut balance_after = i128::from(current_balance);
    let mut spell_started_at: Option<OffsetDateTime> = None;
    for step in steps_newest_first {
        if balance_after > 0 && step.created_at > marked_at {
            // Never return a timestamp earlier than the credit that ended the
            // prior spell (e.g. if an older concurrent transaction committed a
            // debit right after).
            return spell_started_at.map(|at| at.max(step.created_at));
        }
        if balance_after <= 0 {
            spell_started_at = Some(step.created_at);
        }
        balance_after -= i128::from(step.amount_nano_eur);
    }
    None
}

/// Checks whether an organization marked exhausted at `marked_at` returned
/// above zero and ran out again afterwards, returning the start of the latest
/// out-of-credit spell (#6523).
pub(crate) async fn re_exhausted_at_for_org(
    pool: &PgPool,
    organization_id: &str,
    marked_at: OffsetDateTime,
) -> anyhow::Result<Option<OffsetDateTime>> {
    let rows: Vec<LedgerStepWithBalance> = sqlx::query_as(
        r#"WITH latest_balance AS (
               SELECT COALESCE(
                   (SELECT balance_nano_eur FROM billing_credit_balances
                    WHERE organization_id = $1),
                   0
               ) AS balance_nano_eur
           ),
           first_credit AS (
               SELECT MIN(id) AS min_id
               FROM billing_credit_ledger
               WHERE organization_id = $1
                 AND created_at > $2
                 AND amount_nano_eur > 0
           )
           SELECT l.amount_nano_eur,
                  l.created_at,
                  lb.balance_nano_eur AS current_balance
           FROM billing_credit_ledger l
           CROSS JOIN latest_balance lb
           CROSS JOIN first_credit fc
           WHERE l.organization_id = $1
             AND fc.min_id IS NOT NULL
             AND l.id >= fc.min_id
           ORDER BY l.id DESC"#,
    )
    .bind(organization_id)
    .bind(marked_at)
    .fetch_all(pool)
    .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let current_balance = first.current_balance;
    let steps: Vec<LedgerStep> = rows
        .into_iter()
        .map(|row| LedgerStep {
            amount_nano_eur: row.amount_nano_eur,
            created_at: row.created_at,
        })
        .collect();
    Ok(re_exhausted_at_since(marked_at, current_balance, &steps))
}

async fn mark_exhausted(pool: &PgPool, organization_id: &str) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE organizations SET credit_exhausted_at = COALESCE(credit_exhausted_at, now()) \
         WHERE id = $1",
    )
    .bind(organization_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn reset_exhausted_at(
    pool: &PgPool,
    organization_id: &str,
    exhausted_at: OffsetDateTime,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"UPDATE organizations o
           SET credit_exhausted_at = $2
           WHERE o.id = $1
             AND o.rate_card <> 'unlimited'
             AND NOT EXISTS (
                 SELECT 1 FROM billing_credit_balances b
                 WHERE b.organization_id = o.id AND b.balance_nano_eur > 0)
             AND NOT EXISTS (
                 SELECT 1 FROM billing_plan_allowances a
                 WHERE a.organization_id = o.id
                   AND a.period_start <= now()
                   AND a.period_end > now()
                   AND a.drawn_nano_usd < a.granted_nano_usd)
             AND o.credit_exhausted_at IS DISTINCT FROM $2"#,
    )
    .bind(organization_id)
    .bind(exhausted_at)
    .execute(pool)
    .await?;
    Ok(())
}

async fn clear_stale_exhausted_at(
    pool: &PgPool,
    organization_id: &str,
    stale_marked_at: OffsetDateTime,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE organizations SET credit_exhausted_at = NULL \
         WHERE id = $1 AND credit_exhausted_at = $2",
    )
    .bind(organization_id)
    .bind(stale_marked_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Records a paid top-up and its credit, once, whether the charge or its
/// `invoice.paid` webhook gets here first.
pub async fn complete_top_up(
    pool: &PgPool,
    top_up_id: &str,
    invoice_id: &str,
) -> anyhow::Result<bool> {
    let mut transaction = pool.begin().await?;
    let top_up: Option<(String, i32)> = sqlx::query_as(
        r#"UPDATE billing_top_ups SET state = 'paid', stripe_invoice_id = $2,
               completed_at = now(), failure_code = NULL,
               claim_token = NULL, claim_expires_at = NULL
           WHERE id = $1 AND state <> 'paid'
           RETURNING organization_id, amount_cents"#,
    )
    .bind(top_up_id)
    .bind(invoice_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((organization_id, amount_cents)) = top_up else {
        transaction.commit().await?;
        return Ok(false);
    };
    sqlx::query(
        r#"INSERT INTO billing_credit_ledger
               (organization_id, entry_kind, amount_nano_eur, idempotency_key, provider_object_id)
           VALUES ($1, 'top_up', $2, $3, $4)
           ON CONFLICT (organization_id, idempotency_key) DO NOTHING"#,
    )
    .bind(&organization_id)
    .bind(i64::from(amount_cents) * NANO_EUR_PER_CENT)
    .bind(top_up_ledger_key(top_up_id))
    .bind(invoice_id)
    .execute(&mut *transaction)
    .await?;
    clear_exhausted_if_funded(&mut transaction, &organization_id).await?;
    transaction.commit().await?;
    Ok(true)
}

/// Grants the platform's sign-up compute credit once per user account when an
/// organization they created attaches its first payment method (#3381, #7411),
/// returning the granted amount in nano-units.
///
/// Computes the lowercase hex SHA-256 hash of a Stripe
/// `PaymentMethod.card.fingerprint` for card-bonus deduplication (#8386).
/// Returns `None` when the fingerprint is blank.
pub fn card_fingerprint_sha256(fingerprint: &str) -> Option<String> {
    use sha2::{Digest, Sha256};

    let trimmed = fingerprint.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Some(hex)
}

/// Atomically grants the one-time card-added bonus credit
/// (`card_added_credit_cents`, default $20) once per user account
/// (`users.card_credit_granted_at`) AND deduplicated across all accounts by the
/// SHA-256 hash of Stripe's `PaymentMethod.card.fingerprint`
/// (`billing_card_credit_fingerprints`, #8386).
///
/// Leaves both user eligibility and the fingerprint table untouched when
/// `card_added_credit_cents` is `0` or when `card_fingerprint` is absent.
/// `UNIQUE (organization_id, idempotency_key)` on `billing_credit_ledger`
/// stays as defense-in-depth.
pub async fn grant_card_added_credit(
    pool: &PgPool,
    organization_id: &str,
    user_id: &str,
    card_fingerprint: Option<&str>,
) -> anyhow::Result<Option<i64>> {
    let Some(fingerprint_sha256) = card_fingerprint.and_then(card_fingerprint_sha256) else {
        tracing::warn!(
            organization_id,
            user_id,
            "billing: skipping card-added bonus credit because card fingerprint is unavailable"
        );
        return Ok(None);
    };

    let mut tx = pool.begin().await?;
    let amount_nano_eur: Option<i64> = sqlx::query_scalar(
        r#"SELECT int_value::int8 * 10000000
             FROM billing_catalog_settings
            WHERE setting_key = 'card_added_credit_cents'
              AND int_value > 0"#,
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(amount_nano_eur) = amount_nano_eur else {
        tx.commit().await?;
        return Ok(None);
    };

    let org_already_granted: bool = sqlx::query_scalar(
        r#"SELECT EXISTS(
               SELECT 1
                 FROM billing_credit_ledger
                WHERE organization_id = $1
                  AND idempotency_key = 'card_added_credit'
           )"#,
    )
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;
    if org_already_granted {
        tx.commit().await?;
        return Ok(None);
    }

    let user_already_granted: Option<bool> = sqlx::query_scalar(
        r#"SELECT card_credit_granted_at IS NOT NULL
             FROM users
            WHERE id = $1
              FOR UPDATE"#,
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if user_already_granted != Some(false) {
        tx.commit().await?;
        return Ok(None);
    }

    let claimed_fingerprint: Option<String> = sqlx::query_scalar(
        r#"INSERT INTO billing_card_credit_fingerprints
               (fingerprint_sha256, user_id, organization_id)
           VALUES ($1, $2, $3)
           ON CONFLICT (fingerprint_sha256) DO NOTHING
           RETURNING fingerprint_sha256"#,
    )
    .bind(&fingerprint_sha256)
    .bind(user_id)
    .bind(organization_id)
    .fetch_optional(&mut *tx)
    .await?;
    if claimed_fingerprint.is_none() {
        tx.commit().await?;
        tracing::info!(
            organization_id,
            user_id,
            "billing: skipping card-added bonus credit because this card already claimed a bonus"
        );
        return Ok(None);
    }

    let claimed_user: Option<String> = sqlx::query_scalar(
        r#"UPDATE users
              SET card_credit_granted_at = NOW()
            WHERE id = $1
              AND card_credit_granted_at IS NULL
           RETURNING id"#,
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if claimed_user.is_none() {
        tx.rollback().await?;
        return Ok(None);
    }

    let granted: Option<i64> = sqlx::query_scalar(
        r#"INSERT INTO billing_credit_ledger
               (organization_id, entry_kind, amount_nano_eur, idempotency_key, reason)
           VALUES ($1, 'grant', $2, 'card_added_credit', 'Card added bonus credit')
           ON CONFLICT (organization_id, idempotency_key) DO NOTHING
           RETURNING amount_nano_eur"#,
    )
    .bind(organization_id)
    .bind(amount_nano_eur)
    .fetch_optional(&mut *tx)
    .await?;
    if granted.is_some() {
        clear_exhausted_if_funded(&mut tx, organization_id).await?;
    }
    tx.commit().await?;
    if let Some(amount_nano_eur) = granted {
        tracing::info!(
            organization_id,
            user_id,
            amount_nano_eur,
            "billing: granted card-added bonus compute credit"
        );
    }
    Ok(granted)
}

/// Records a declined top-up and, when the organization has no credit, that
/// it has no way to get it, which starts the 24-hour clock on its running
/// sandboxes. A refused one-time purchase leaves a funded organization as it
/// was. A declined top-up whose invoice is paid later still credits once:
/// [`complete_top_up`] completes a failed top-up too.
pub async fn fail_top_up(
    pool: &PgPool,
    top_up_id: &str,
    invoice_id: Option<&str>,
    code: &str,
) -> anyhow::Result<()> {
    let organization_id: Option<String> = sqlx::query_scalar(
        r#"UPDATE billing_top_ups SET state = 'failed', completed_at = now(),
               failure_code = $2, stripe_invoice_id = COALESCE(stripe_invoice_id, $3),
               claim_token = NULL, claim_expires_at = NULL
           WHERE id = $1 AND state = 'pending'
           RETURNING organization_id"#,
    )
    .bind(top_up_id)
    .bind(crate::stripe_client::failure_code(Some(code)))
    .bind(invoice_id)
    .fetch_optional(pool)
    .await?;
    if let Some(organization_id) = organization_id {
        let marked_at: Option<OffsetDateTime> =
            sqlx::query_scalar("SELECT credit_exhausted_at FROM organizations WHERE id = $1")
                .bind(&organization_id)
                .fetch_optional(pool)
                .await?
                .flatten();
        let stale = match marked_at {
            Some(at) => re_exhausted_at_for_org(pool, &organization_id, at)
                .await?
                .is_some(),
            None => false,
        };
        sqlx::query(
            r#"UPDATE organizations o
               SET credit_exhausted_at = CASE
                   WHEN $2 THEN now()
                   ELSE COALESCE(o.credit_exhausted_at, now())
               END
               WHERE o.id = $1 AND o.rate_card <> 'unlimited'
                 AND NOT EXISTS (
                     SELECT 1 FROM billing_credit_balances b
                     WHERE b.organization_id = o.id AND b.balance_nano_eur > 0)
                 AND NOT EXISTS (
                     SELECT 1 FROM billing_plan_allowances a
                     WHERE a.organization_id = o.id
                       AND a.period_start <= now()
                       AND a.period_end > now()
                       AND a.drawn_nano_usd < a.granted_nano_usd)"#,
        )
        .bind(&organization_id)
        .bind(stale)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// A pending top-up older than this may outlive its Stripe idempotency keys,
/// which Stripe keeps for at least 24 hours, so paying it looks for its paid
/// invoice first (#5365). A younger one is resumed by its keys, and by this
/// age Stripe's search, which can lag by up to an hour, has its invoice.
const STALE_TOP_UP: &str = "12 hours";

/// How long a buyer waits for another caller paying the same top-up.
const CLAIM_WAIT: Duration = Duration::from_secs(30);

/// How long a committed top-up claim lease stays live if the holder dies before
/// releasing it.
const CLAIM_LEASE: &str = "90s";

/// Poll cadence while a buyer waits for another caller's claim to finish.
const CLAIM_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(test)]
pub(crate) static TOP_UP_CLAIM_WAITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The one caller paying a pending top-up (#5365). A purchase and settlement
/// both pay pending rows, with the same idempotency keys, and Stripe refuses
/// the second of two concurrent requests with one key (409). The claim is a
/// short-lived committed lease on the `billing_top_ups` row so paying holds no
/// database connection across Stripe HTTP calls.
pub(crate) struct TopUpClaim {
    pool: PgPool,
    top_up_id: String,
    claim_token: String,
    stale: bool,
}

/// What claiming a top-up came to.
pub(crate) enum Claim {
    Paying(TopUpClaim),
    /// Another caller is paying it.
    Busy,
    /// It is no longer pending.
    Settled,
}

/// Claims a pending top-up for paying. With `wait`, waits up to
/// [`CLAIM_WAIT`] for another caller to finish; without, leaves a top-up
/// another caller holds to that caller.
pub(crate) async fn claim_top_up(
    pool: &PgPool,
    top_up_id: &str,
    wait: bool,
) -> anyhow::Result<Claim> {
    claim_top_up_with_policy(pool, top_up_id, wait, CLAIM_WAIT, CLAIM_LEASE).await
}

async fn claim_top_up_with_policy(
    pool: &PgPool,
    top_up_id: &str,
    wait: bool,
    wait_timeout: Duration,
    lease_interval: &str,
) -> anyhow::Result<Claim> {
    let deadline = tokio::time::Instant::now() + wait_timeout;
    let claim_token = uuid::Uuid::new_v4().to_string();
    loop {
        let stale: Option<bool> = sqlx::query_scalar(
            "UPDATE billing_top_ups
             SET claim_token = $2,
                 claim_expires_at = now() + $3::interval
             WHERE id = $1
               AND state = 'pending'
               AND (claim_expires_at IS NULL OR claim_expires_at <= now())
             RETURNING created_at < now() - $4::interval",
        )
        .bind(top_up_id)
        .bind(&claim_token)
        .bind(lease_interval)
        .bind(STALE_TOP_UP)
        .fetch_optional(pool)
        .await?;
        if let Some(stale) = stale {
            return Ok(Claim::Paying(TopUpClaim {
                pool: pool.clone(),
                top_up_id: top_up_id.to_owned(),
                claim_token,
                stale,
            }));
        }
        let still_pending: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM billing_top_ups WHERE id = $1 AND state = 'pending')",
        )
        .bind(top_up_id)
        .fetch_one(pool)
        .await?;
        if !still_pending {
            return Ok(Claim::Settled);
        }
        if !wait {
            return Ok(Claim::Busy);
        }
        #[cfg(test)]
        TOP_UP_CLAIM_WAITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(Claim::Busy);
        }
        tokio::time::sleep(CLAIM_POLL_INTERVAL.min(deadline - now)).await;
    }
}

impl TopUpClaim {
    /// The invoice that already paid this top-up, when it is old enough that
    /// charging it again could make a new one. A younger top-up does not ask.
    pub(crate) async fn paid_invoice(
        &self,
        stripe: &crate::stripe_client::StripeHandle,
    ) -> Result<Option<String>, codewire_server_core::AppError> {
        if !self.stale {
            return Ok(None);
        }
        stripe.paid_top_up_invoice(&self.top_up_id).await
    }

    /// Lets the next caller in, once this one has recorded how the charge
    /// ended.
    pub(crate) async fn release(self) {
        // Best-effort clear; if the connection fails, the lease expires on its own.
        let _ = sqlx::query(
            "UPDATE billing_top_ups
             SET claim_token = NULL, claim_expires_at = NULL
             WHERE id = $1 AND claim_token = $2",
        )
        .bind(&self.top_up_id)
        .bind(&self.claim_token)
        .execute(&self.pool)
        .await;
    }
}

/// Credits a one-time purchase paid through Stripe Checkout, once per
/// top-up id, whichever delivery of its completion gets here first. It has
/// no `billing_top_ups` row: Stripe's session, not a resumable charge, makes
/// it happen once.
pub async fn credit_checkout_purchase(
    pool: &PgPool,
    organization_id: &str,
    top_up_id: &str,
    amount_cents: i32,
    provider_object_id: &str,
) -> anyhow::Result<bool> {
    let mut transaction = pool.begin().await?;
    let credited: Option<i64> = sqlx::query_scalar(
        r#"INSERT INTO billing_credit_ledger
               (organization_id, entry_kind, amount_nano_eur, idempotency_key, provider_object_id)
           VALUES ($1, 'top_up', $2, $3, $4)
           ON CONFLICT (organization_id, idempotency_key) DO NOTHING
           RETURNING id"#,
    )
    .bind(organization_id)
    .bind(i64::from(amount_cents) * NANO_EUR_PER_CENT)
    .bind(top_up_ledger_key(top_up_id))
    .bind(provider_object_id)
    .fetch_optional(&mut *transaction)
    .await?;
    clear_exhausted_if_funded(&mut transaction, organization_id).await?;
    transaction.commit().await?;
    Ok(credited.is_some())
}

/// The ledger key of a top-up's credit, the same for a charged top-up and a
/// Checkout purchase.
pub(crate) fn top_up_ledger_key(top_up_id: &str) -> String {
    format!("top_up:{top_up_id}")
}

/// Where an organization's credit stands after settling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settlement {
    /// Unlimited, or a positive balance.
    Funded,
    /// The card was charged.
    ToppedUp,
    /// A charge is under way; the next run resumes it.
    Pending,
    /// No credit and no way to get it: no card, top-up off, or a refusal.
    Exhausted,
    /// This deployment does not enforce credit, so nothing was done.
    NotEnforced,
}

/// The largest single charge, as `billing_top_ups` allows: EUR 1,000.
const MAX_CHARGE_CENTS: i64 = 100_000;

/// What one top-up charges: as many whole top-ups as it takes to lift the
/// balance above zero, in one charge (owner, 2026-11-11, #3381): EUR 20
/// top-ups at -EUR 27.14 charge EUR 40. One charge never exceeds EUR 1,000;
/// a deeper balance stays due and the next pass charges again.
pub(crate) fn top_up_charge_cents(balance_nano_eur: i64, top_up_cents: i32) -> i32 {
    let unit = i64::from(top_up_cents.max(1));
    let deficit_cents = balance_nano_eur
        .min(0)
        .unsigned_abs()
        .div_ceil(NANO_EUR_PER_CENT as u64);
    // The smallest number of top-ups whose sum exceeds the deficit.
    let units = i64::try_from(deficit_cents / unit as u64)
        .unwrap_or(i64::MAX)
        .saturating_add(1);
    let most = (MAX_CHARGE_CENTS / unit).max(1);
    i32::try_from(units.min(most) * unit).unwrap_or(top_up_cents)
}

#[derive(Debug, sqlx::FromRow)]
struct OrganizationSettlementState {
    rate_card: String,
    balance_nano_eur: i64,
    has_balance_row: bool,
    allowance_remaining_nano_usd: i64,
    has_active_allowance_row: bool,
    auto_top_up_enabled: bool,
    auto_top_up_cents: i32,
    stripe_customer_id: Option<String>,
    credit_exhausted_at: Option<OffsetDateTime>,
    cloud_activation_pending: bool,
    pending_plan: Option<String>,
    billing_plan: String,
    billing_status: String,
    subscription_status: Option<String>,
}

/// Whether credit settlement must leave an organization alone rather than
/// charging automatic top-up or marking it exhausted.
fn settlement_deferred(org: &OrganizationSettlementState, after_new_card: bool) -> bool {
    if org.cloud_activation_pending {
        return true;
    }
    // Below zero is a real usage deficit and still settles once activated;
    // at $0 with no active allowance, never auto-top-up a pending plan
    // awaiting admin activation, an incomplete/inactive plan subscription, a
    // Pro/Max/Ultra plan whose initial cycle allowance has not been granted
    // yet, or an untouched org woken by a non-usage notification.
    if org.balance_nano_eur == 0 && org.allowance_remaining_nano_usd == 0 {
        if org
            .pending_plan
            .as_deref()
            .is_some_and(|plan| !plan.trim().is_empty())
        {
            return true;
        }
        if matches!(
            org.subscription_status.as_deref(),
            Some("incomplete" | "incomplete_expired" | "canceled" | "unpaid" | "paused")
        ) {
            return true;
        }
        if matches!(org.billing_plan.as_str(), "pro" | "max" | "ultra")
            && !org.has_active_allowance_row
        {
            return true;
        }
        let active_payg = org.billing_plan == "payg" && org.billing_status == "active";
        if !after_new_card && !org.has_balance_row && !org.has_active_allowance_row && !active_payg
        {
            return true;
        }
    }
    false
}

async fn load_settlement_state(
    pool: &PgPool,
    organization_id: &str,
) -> anyhow::Result<Option<OrganizationSettlementState>> {
    Ok(sqlx::query_as(
        r#"SELECT o.rate_card,
                  COALESCE(b.balance_nano_eur, 0) AS balance_nano_eur,
                  b.organization_id IS NOT NULL AS has_balance_row,
                  COALESCE((
                      SELECT GREATEST(a.granted_nano_usd - a.drawn_nano_usd, 0)
                      FROM billing_plan_allowances a
                      WHERE a.organization_id = o.id
                        AND a.period_start <= now()
                        AND a.period_end > now()
                      ORDER BY a.period_end DESC, a.id DESC
                      LIMIT 1
                  ), 0) AS allowance_remaining_nano_usd,
                  EXISTS (
                      SELECT 1
                      FROM billing_plan_allowances a
                      WHERE a.organization_id = o.id
                        AND a.period_start <= now()
                        AND a.period_end > now()
                  ) AS has_active_allowance_row,
                  o.auto_top_up_enabled,
                  o.auto_top_up_cents,
                  o.stripe_customer_id,
                  o.credit_exhausted_at,
                  o.cloud_activated_at IS NULL AS cloud_activation_pending,
                  o.pending_plan,
                  o.billing_plan,
                  o.billing_status,
                  os.status AS subscription_status
           FROM organizations o
           LEFT JOIN billing_credit_balances b ON b.organization_id = o.id
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           WHERE o.id = $1"#,
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?)
}

/// Settles one organization: tops it up from its card when it charges, has
/// no credit and allows it, else records it as exhausted. `after_new_card`
/// tries again even after a recent refusal.
pub async fn settle_organization(
    pool: &PgPool,
    stripe: &crate::stripe_client::StripeHandle,
    enforcement: CreditEnforcement,
    organization_id: &str,
    after_new_card: bool,
) -> anyhow::Result<Settlement> {
    if !enforcement.is_on() {
        return Ok(Settlement::NotEnforced);
    }
    let Some(org) = load_settlement_state(pool, organization_id).await? else {
        return Ok(Settlement::Funded);
    };
    if org.cloud_activation_pending {
        return Ok(Settlement::NotEnforced);
    }
    let pending: Option<(String, i32)> = sqlx::query_as(
        "SELECT id, amount_cents FROM billing_top_ups WHERE organization_id = $1 AND state = 'pending'",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await?;
    let funded = org.rate_card == UNLIMITED_RATE_CARD
        || org.balance_nano_eur > 0
        || org.allowance_remaining_nano_usd > 0;
    if funded {
        let mut transaction = pool.begin().await?;
        clear_exhausted_if_funded(&mut transaction, organization_id).await?;
        transaction.commit().await?;
        if pending.is_none() {
            return Ok(Settlement::Funded);
        }
    }
    if pending.is_none() && settlement_deferred(&org, after_new_card) {
        return Ok(Settlement::NotEnforced);
    }
    let re_exhausted_at = match org.credit_exhausted_at {
        Some(marked_at) if !funded => {
            re_exhausted_at_for_org(pool, organization_id, marked_at).await?
        }
        _ => None,
    };
    let balance = org.balance_nano_eur;
    let auto_top_up = org.auto_top_up_enabled;
    let top_up_cents = org.auto_top_up_cents;
    let customer = org
        .stripe_customer_id
        .filter(|customer| !customer.is_empty());
    let (top_up_id, amount_cents) = match pending {
        Some(pending) => {
            if let (Some(marked_at), Some(_)) = (org.credit_exhausted_at, re_exhausted_at) {
                clear_stale_exhausted_at(pool, organization_id, marked_at).await?;
            }
            pending
        }
        None => {
            let recently_refused: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM billing_top_ups WHERE organization_id = $1 \
                 AND state = 'failed' AND completed_at > now() - interval '24 hours')",
            )
            .bind(organization_id)
            .fetch_one(pool)
            .await?;
            if customer.is_none()
                || !auto_top_up
                || stripe.enabled().is_none()
                || (recently_refused && !after_new_card)
                || !stripe
                    .org_ensure_default_payment_method(pool, organization_id)
                    .await
            {
                match re_exhausted_at {
                    Some(at) => reset_exhausted_at(pool, organization_id, at).await?,
                    None => mark_exhausted(pool, organization_id).await?,
                }
                return Ok(Settlement::Exhausted);
            }
            if let (Some(marked_at), Some(_)) = (org.credit_exhausted_at, re_exhausted_at) {
                clear_stale_exhausted_at(pool, organization_id, marked_at).await?;
            }
            let charge_cents = top_up_charge_cents(balance, top_up_cents);
            let created: Option<String> = sqlx::query_scalar(
                r#"INSERT INTO billing_top_ups (organization_id, amount_cents)
                   VALUES ($1, $2)
                   ON CONFLICT (organization_id) WHERE state = 'pending' DO NOTHING
                   RETURNING id"#,
            )
            .bind(organization_id)
            .bind(charge_cents)
            .fetch_optional(pool)
            .await?;
            match created {
                Some(id) => (id, charge_cents),
                // Another settle created it first; it charges.
                None => return Ok(Settlement::Pending),
            }
        }
    };
    let claim = match claim_top_up(pool, &top_up_id, false).await? {
        Claim::Paying(claim) => claim,
        // Its other payer records how it ends.
        Claim::Busy => return Ok(Settlement::Pending),
        // Another payer has just finished it; the next run reads how.
        Claim::Settled => return Ok(Settlement::Pending),
    };
    let settlement = pay_claimed(
        pool,
        stripe,
        &claim,
        customer,
        organization_id,
        &top_up_id,
        amount_cents,
    )
    .await;
    claim.release().await;
    settlement
}

/// Pays a top-up this caller has claimed and records how it ended.
async fn pay_claimed(
    pool: &PgPool,
    stripe: &crate::stripe_client::StripeHandle,
    claim: &TopUpClaim,
    customer: Option<String>,
    organization_id: &str,
    top_up_id: &str,
    amount_cents: i32,
) -> anyhow::Result<Settlement> {
    let Some(customer) = customer else {
        fail_top_up(pool, top_up_id, None, "no_customer").await?;
        return Ok(Settlement::Exhausted);
    };
    if let Some(owner) = crate::webhook::org_owner_email_by_id(pool, organization_id).await {
        stripe.sync_customer_email(&customer, &owner).await;
    }
    let charged = match claim.paid_invoice(stripe).await {
        Ok(Some(invoice_id)) => Ok(crate::stripe_client::TopUpCharge::Paid { invoice_id }),
        Ok(None) => {
            stripe
                .charge_top_up(
                    &customer,
                    organization_id,
                    top_up_id,
                    i64::from(amount_cents),
                )
                .await
        }
        Err(error) => Err(error),
    };
    match charged {
        Ok(crate::stripe_client::TopUpCharge::Paid { invoice_id }) => {
            complete_top_up(pool, top_up_id, &invoice_id).await?;
            Ok(Settlement::ToppedUp)
        }
        Ok(crate::stripe_client::TopUpCharge::Declined { invoice_id, code }) => {
            fail_top_up(pool, top_up_id, invoice_id.as_deref(), &code).await?;
            Ok(Settlement::Exhausted)
        }
        // Nobody is there to approve it. Its open invoice still credits if
        // it is paid later.
        Ok(crate::stripe_client::TopUpCharge::ActionRequired { invoice_id, .. }) => {
            fail_top_up(
                pool,
                top_up_id,
                Some(&invoice_id),
                crate::stripe_client::AUTHENTICATION_REQUIRED,
            )
            .await?;
            Ok(Settlement::Exhausted)
        }
        Err(error) => {
            tracing::warn!(
                organization_id,
                top_up_id,
                ?error,
                "credit top-up: charge unconfirmed; resuming next run"
            );
            Ok(Settlement::Pending)
        }
    }
}

/// Settles every organization that charges and has no credit, has a charge
/// under way, or was exhausted and is funded again.
pub async fn settle_due(
    pool: &PgPool,
    stripe: &crate::stripe_client::StripeHandle,
    enforcement: CreditEnforcement,
) -> anyhow::Result<usize> {
    if !enforcement.is_on() {
        return Ok(0);
    }
    let organizations = organizations_due(pool).await?;
    let count = organizations.len();
    for organization_id in organizations {
        if let Err(error) =
            settle_organization(pool, stripe, enforcement, &organization_id, false).await
        {
            tracing::error!(organization_id, %error, "credit settlement failed");
        }
    }
    Ok(count)
}

/// The organizations [`settle_due`] settles. Reading them changes nothing, so
/// a test can check one organization is due without settling everyone else's.
async fn organizations_due(pool: &PgPool) -> anyhow::Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        r#"SELECT b.organization_id FROM billing_credit_balances b
           JOIN organizations o ON o.id = b.organization_id
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           WHERE o.rate_card <> 'unlimited' AND b.balance_nano_eur <= 0
             AND o.credit_exhausted_at IS NULL
             AND o.cloud_activated_at IS NOT NULL
             AND (b.balance_nano_eur < 0 OR o.pending_plan IS NULL)
             AND (b.balance_nano_eur < 0
                  OR COALESCE(os.status, '') NOT IN ('incomplete', 'incomplete_expired', 'canceled', 'unpaid', 'paused'))
             AND (b.balance_nano_eur < 0
                  OR o.billing_plan NOT IN ('pro', 'max', 'ultra')
                  OR EXISTS (
                      SELECT 1 FROM billing_plan_allowances a
                      WHERE a.organization_id = o.id
                        AND a.period_start <= now()
                        AND a.period_end > now()))
             AND NOT EXISTS (
                 SELECT 1 FROM billing_plan_allowances a
                 WHERE a.organization_id = o.id
                   AND a.period_start <= now()
                   AND a.period_end > now()
                   AND a.drawn_nano_usd < a.granted_nano_usd)
           UNION
           SELECT a.organization_id FROM billing_plan_allowances a
           JOIN organizations o ON o.id = a.organization_id
           LEFT JOIN billing_credit_balances b ON b.organization_id = o.id
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           WHERE o.rate_card <> 'unlimited'
             AND o.credit_exhausted_at IS NULL
             AND o.cloud_activated_at IS NOT NULL
             AND (COALESCE(b.balance_nano_eur, 0) < 0 OR o.pending_plan IS NULL)
             AND COALESCE(os.status, '') NOT IN ('incomplete', 'incomplete_expired', 'canceled', 'unpaid', 'paused')
             AND a.period_start <= now()
             AND a.period_end > now()
             AND a.drawn_nano_usd >= a.granted_nano_usd
             AND COALESCE(b.balance_nano_eur, 0) <= 0
             AND NOT EXISTS (
                 SELECT 1 FROM billing_plan_allowances other
                 WHERE other.organization_id = o.id
                   AND other.period_start <= now()
                   AND other.period_end > now()
                   AND other.drawn_nano_usd < other.granted_nano_usd)
           UNION
           SELECT t.organization_id FROM billing_top_ups t
           JOIN organizations o ON o.id = t.organization_id
           WHERE t.state = 'pending'
             AND o.cloud_activated_at IS NOT NULL
           UNION
           SELECT o.id FROM organizations o
           LEFT JOIN billing_credit_balances b ON b.organization_id = o.id
           WHERE o.credit_exhausted_at IS NOT NULL
             AND o.cloud_activated_at IS NOT NULL
             AND (COALESCE(b.balance_nano_eur, 0) < 0 OR o.pending_plan IS NULL)
             AND (o.rate_card = 'unlimited' OR COALESCE(b.balance_nano_eur, 0) > 0
                  OR EXISTS (
                      SELECT 1 FROM billing_plan_allowances a
                      WHERE a.organization_id = o.id
                        AND a.period_start <= now()
                        AND a.period_end > now()
                        AND a.drawn_nano_usd < a.granted_nano_usd)
                  -- Balance returned above zero and ran out again before
                  -- settlement cleared credit_exhausted_at (#6523).
                  OR (COALESCE(b.balance_nano_eur, 0) <= 0
                      AND EXISTS (
                          SELECT 1 FROM billing_credit_ledger first
                          WHERE first.organization_id = o.id
                            AND first.created_at > o.credit_exhausted_at
                            AND first.amount_nano_eur > 0)
                      AND EXISTS (
                          SELECT 1
                          FROM (
                              SELECT COALESCE(b.balance_nano_eur, 0)
                                     - COALESCE(
                                         SUM(l.amount_nano_eur) OVER (
                                             ORDER BY l.id DESC
                                             ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                                         ),
                                         0
                                     ) AS balance_after,
                                     l.created_at
                              FROM billing_credit_ledger l
                              WHERE l.organization_id = o.id
                                AND l.id >= (
                                    SELECT MIN(first.id)
                                    FROM billing_credit_ledger first
                                    WHERE first.organization_id = o.id
                                      AND first.created_at > o.credit_exhausted_at
                                      AND first.amount_nano_eur > 0
                                )
                          ) post
                          WHERE post.created_at > o.credit_exhausted_at
                            AND post.balance_after > 0))
                  -- A refused card is tried again a day later. One that was
                  -- never charged (no card) waits for a new card, which
                  -- settles at once, so nothing asks Stripe every minute.
                  -- A charge that went through but left the balance at or
                  -- below zero (it was capped, or usage ran on) charges again.
                  OR (o.auto_top_up_enabled AND o.stripe_customer_id IS NOT NULL
                      AND COALESCE(b.balance_nano_eur, 0) <= 0
                      AND EXISTS (
                          SELECT 1 FROM billing_top_ups t WHERE t.organization_id = o.id
                            AND t.state = 'paid' AND t.completed_at >= o.credit_exhausted_at)
                      AND NOT EXISTS (
                          SELECT 1 FROM billing_top_ups t WHERE t.organization_id = o.id
                            AND t.state = 'failed'
                            AND t.completed_at > now() - interval '24 hours'))
                  OR (o.auto_top_up_enabled AND o.stripe_customer_id IS NOT NULL
                      AND EXISTS (
                          SELECT 1 FROM billing_top_ups t WHERE t.organization_id = o.id
                            AND t.state = 'failed')
                      AND NOT EXISTS (
                          SELECT 1 FROM billing_top_ups t WHERE t.organization_id = o.id
                            AND t.state = 'failed'
                            AND t.completed_at > now() - interval '24 hours')))"#,
    )
    .fetch_all(pool)
    .await?)
}

/// Below this, an organization that nothing will top up hears about it.
pub const LOW_BALANCE_NANO_EUR: i64 = 5 * NANO_EUR_PER_EURO;

const LOW_NOTICE: &str = "credit_low_notice";
const EXHAUSTED_NOTICE: &str = "credit_exhausted_notice";
const STOPPED_NOTICE: &str = "credit_stopped_notice";
/// A send that failed, with the notice's kind in `metadata.kind`. Billing's
/// own retry state, so the Billing page leaves it out (#4087).
pub(crate) const NOTICE_FAILED: &str = "credit_notice_failed";

/// A credit notice email due for an organization (`Low` and `Exhausted` go to
/// the owner; `Stopped` goes to every enabled member of the organization).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreditNotice {
    Low {
        organization_id: String,
        balance_nano_eur: i64,
        /// What automatic top-up charges at €0, in euro cents, when it is on
        /// and the organization has a Stripe customer; `None` otherwise.
        top_up_cents: Option<i32>,
    },
    Exhausted {
        organization_id: String,
    },
    Stopped {
        organization_id: String,
    },
}

/// Who is due a notice. Each is sent once per spell: running out once since
/// `credit_exhausted_at`, and running low once since credit last came in,
/// whether or not automatic top-up is on (#4754): with it, the notice says
/// what top-up charges at €0, and a failed charge still says it ran out.
///
/// After the nth failed send in a spell, the notice waits 2^(n-1) minutes,
/// at most a day, so an address the mail service always rejects costs about
/// a dozen attempts a day, not one a minute (#4087).
pub async fn credit_notices_due(pool: &PgPool) -> anyhow::Result<Vec<CreditNotice>> {
    let exhausted: Vec<String> = sqlx::query_scalar(
        r#"SELECT o.id FROM organizations o
           WHERE o.credit_exhausted_at IS NOT NULL AND o.rate_card <> 'unlimited'
             AND o.cloud_activated_at IS NOT NULL
             AND o.pending_plan IS NULL
             AND NOT EXISTS (
                 SELECT 1 FROM billing_events e
                 WHERE e.org_id = o.id AND e.event_type = $1
                   AND e.created_at >= o.credit_exhausted_at)
             AND NOT EXISTS (
                 SELECT 1 FROM billing_events f
                 WHERE f.org_id = o.id AND f.event_type = $2 AND f.metadata->>'kind' = $1
                   AND f.created_at >= o.credit_exhausted_at
                 HAVING max(f.created_at) + LEAST(
                     power(2, LEAST(count(*) - 1, 11)) * interval '1 minute',
                     interval '1 day') > now())
           ORDER BY o.id"#,
    )
    .bind(EXHAUSTED_NOTICE)
    .bind(NOTICE_FAILED)
    .fetch_all(pool)
    .await?;
    let stopped: Vec<String> = sqlx::query_scalar(
        r#"SELECT o.id FROM organizations o
           WHERE o.credit_exhausted_at IS NOT NULL AND o.rate_card <> 'unlimited'
             AND o.cloud_activated_at IS NOT NULL
             AND o.pending_plan IS NULL
             AND o.deletion_state = 'active'
             AND EXISTS (
                 SELECT 1 FROM environments e
                 WHERE e.org_id = o.id
                   AND e.stop_reason = 'credit'
                   AND e.state_changed_at >= o.credit_exhausted_at
                   AND e.state NOT IN ('destroyed', 'destroying', 'archived'))
             AND NOT EXISTS (
                 SELECT 1 FROM billing_events e
                 WHERE e.org_id = o.id AND e.event_type = $1
                   AND e.created_at >= o.credit_exhausted_at)
             AND NOT EXISTS (
                 SELECT 1 FROM billing_events f
                 WHERE f.org_id = o.id AND f.event_type = $2 AND f.metadata->>'kind' = $1
                   AND f.created_at >= o.credit_exhausted_at
                 HAVING max(f.created_at) + LEAST(
                     power(2, LEAST(count(*) - 1, 11)) * interval '1 minute',
                     interval '1 day') > now())
           ORDER BY o.id"#,
    )
    .bind(STOPPED_NOTICE)
    .bind(NOTICE_FAILED)
    .fetch_all(pool)
    .await?;
    let low: Vec<(String, i64, Option<i32>)> = sqlx::query_as(
        r#"SELECT o.id, b.balance_nano_eur,
                  CASE WHEN o.auto_top_up_enabled AND o.stripe_customer_id IS NOT NULL
                       THEN o.auto_top_up_cents END
           FROM billing_credit_balances b
           JOIN organizations o ON o.id = b.organization_id
           WHERE b.balance_nano_eur > 0 AND b.balance_nano_eur < $1
             AND o.rate_card <> 'unlimited' AND o.credit_exhausted_at IS NULL
             AND o.cloud_activated_at IS NOT NULL
             AND o.pending_plan IS NULL
             AND NOT EXISTS (
                 SELECT 1 FROM billing_plan_allowances a
                 WHERE a.organization_id = o.id
                   AND a.period_start <= now()
                   AND a.period_end > now()
                   AND a.drawn_nano_usd < a.granted_nano_usd)
             AND NOT EXISTS (
                 SELECT 1 FROM billing_events e
                 WHERE e.org_id = o.id AND e.event_type = $2
                   AND e.created_at > COALESCE(
                       (SELECT max(l.created_at) FROM billing_credit_ledger l
                        WHERE l.organization_id = o.id AND l.amount_nano_eur > 0),
                       '-infinity'::timestamptz))
             AND NOT EXISTS (
                 SELECT 1 FROM billing_events f
                 WHERE f.org_id = o.id AND f.event_type = $3 AND f.metadata->>'kind' = $2
                   AND f.created_at > COALESCE(
                       (SELECT max(l.created_at) FROM billing_credit_ledger l
                        WHERE l.organization_id = o.id AND l.amount_nano_eur > 0),
                       '-infinity'::timestamptz)
                 HAVING max(f.created_at) + LEAST(
                     power(2, LEAST(count(*) - 1, 11)) * interval '1 minute',
                     interval '1 day') > now())
           ORDER BY o.id"#,
    )
    .bind(LOW_BALANCE_NANO_EUR)
    .bind(LOW_NOTICE)
    .bind(NOTICE_FAILED)
    .fetch_all(pool)
    .await?;
    Ok(exhausted
        .into_iter()
        .map(|organization_id| CreditNotice::Exhausted { organization_id })
        .chain(
            stopped
                .into_iter()
                .map(|organization_id| CreditNotice::Stopped { organization_id }),
        )
        .chain(
            low.into_iter()
                .map(
                    |(organization_id, balance_nano_eur, top_up_cents)| CreditNotice::Low {
                        organization_id,
                        balance_nano_eur,
                        top_up_cents,
                    },
                ),
        )
        .collect())
}

async fn record_notice(pool: &PgPool, organization_id: &str, kind: &str) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO billing_events (event_type, org_id, currency) VALUES ($1, $2, 'eur')")
        .bind(kind)
        .bind(organization_id)
        .execute(pool)
        .await?;
    Ok(())
}

async fn record_notice_failure(
    pool: &PgPool,
    organization_id: &str,
    kind: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO billing_events (event_type, org_id, currency, metadata) \
         VALUES ($1, $2, 'eur', jsonb_build_object('kind', $3::text))",
    )
    .bind(NOTICE_FAILED)
    .bind(organization_id)
    .bind(kind)
    .execute(pool)
    .await?;
    Ok(())
}

/// Emails each due notice where this deployment enforces credit: low and
/// out-of-credit warnings go to the organization's owner, and the 24-hour
/// credit-stop notice goes to every enabled member of the organization. A
/// failed send is logged and recorded, and is due again after its backoff
/// (`credit_notices_due`).
pub async fn send_credit_notices(
    pool: &PgPool,
    email: &crate::email::EmailClient,
    enforcement: CreditEnforcement,
) -> anyhow::Result<usize> {
    if !enforcement.is_on() || !email.is_configured() {
        return Ok(0);
    }
    let mut sent = 0;
    for notice in credit_notices_due(pool).await? {
        if let CreditNotice::Stopped { organization_id } = &notice {
            let recipients = crate::webhook::org_member_emails_by_id(pool, organization_id).await?;
            if recipients.is_empty() {
                tracing::warn!(
                    organization_id,
                    "credit notice: the organization has no enabled members"
                );
                continue;
            }
            let organization = crate::webhook::organization_for_email(
                pool,
                organization_id,
                "credit stopped notice",
            )
            .await;
            let mut delivered = 0usize;
            for recipient in &recipients {
                match email
                    .send_credit_stopped(
                        recipient,
                        organization.slug.as_deref(),
                        organization.name.as_deref(),
                    )
                    .await
                {
                    Ok(()) => {
                        delivered += 1;
                    }
                    Err(error) => {
                        tracing::error!(
                            organization_id,
                            kind = STOPPED_NOTICE,
                            %error,
                            "credit notice: send failed"
                        );
                    }
                }
            }
            if delivered > 0 {
                record_notice(pool, organization_id, STOPPED_NOTICE).await?;
                sent += delivered;
            } else {
                record_notice_failure(pool, organization_id, STOPPED_NOTICE).await?;
            }
            continue;
        }
        let (organization_id, kind) = match &notice {
            CreditNotice::Low {
                organization_id, ..
            } => (organization_id, LOW_NOTICE),
            CreditNotice::Exhausted { organization_id } => (organization_id, EXHAUSTED_NOTICE),
            CreditNotice::Stopped { .. } => unreachable!("handled above"),
        };
        let Some(owner) = crate::webhook::org_owner_email_by_id(pool, organization_id).await else {
            tracing::warn!(
                organization_id,
                "credit notice: the organization has no owner"
            );
            continue;
        };
        let organization =
            crate::webhook::organization_for_email(pool, organization_id, "credit notice").await;
        let result = match &notice {
            CreditNotice::Low {
                balance_nano_eur,
                top_up_cents,
                ..
            } => {
                email
                    .send_credit_low(
                        &owner,
                        organization.slug.as_deref(),
                        organization.name.as_deref(),
                        balance_nano_eur / NANO_EUR_PER_CENT,
                        top_up_cents.map(i64::from),
                    )
                    .await
            }
            CreditNotice::Exhausted { .. } => {
                email
                    .send_credit_exhausted(
                        &owner,
                        organization.slug.as_deref(),
                        organization.name.as_deref(),
                    )
                    .await
            }
            CreditNotice::Stopped { .. } => unreachable!("handled above"),
        };
        match result {
            Ok(()) => {
                record_notice(pool, organization_id, kind).await?;
                sent += 1;
            }
            Err(error) => {
                tracing::error!(organization_id, kind, %error, "credit notice: send failed");
                record_notice_failure(pool, organization_id, kind).await?;
            }
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGULAR: Rates = Rates {
        cpu_per_vcpu_hour: 50_000_000,
        gvisor_cpu_per_vcpu_hour: 25_000_000,
        reserved_cpu_per_vcpu_hour: 35_000_000,
        confidential_cpu_per_vcpu_hour: 55_000_000,
        memory_per_gib_hour: 16_000_000,
        disk_per_gib_hour: 100_000,
        parked_storage_per_gib_hour: 0,
        snapshot_storage_per_gib_hour: 0,
        gvisor_compute_multiplier_bps: GVISOR_COMPUTE_MULTIPLIER_BPS,
    };
    const HOUR: i64 = 3_600_000_000;

    fn window(cpu: i32, memory: i32, disk: i32, microseconds: i64) -> SessionWindow {
        SessionWindow {
            cpu_millicores: cpu,
            memory_mib: memory,
            disk_gib: disk,
            microseconds,
            paused: false,
            compute_multiplier_bps: BASIS_POINTS_FULL,
            runtime_tier: RuntimeTier::Standard,
        }
    }

    #[test]
    fn gvisor_discounts_compute_by_half_and_keeps_disk_at_full_rate() {
        let gvisor = SessionWindow {
            compute_multiplier_bps: compute_multiplier_bps("gvisor"),
            ..window(2_000, 4_096, 50, HOUR)
        };
        assert_eq!(gvisor.compute_multiplier_bps, GVISOR_COMPUTE_MULTIPLIER_BPS);
        assert_eq!(compute_multiplier_bps("standard"), BASIS_POINTS_FULL);
        assert_eq!(compute_multiplier_bps("confidential"), BASIS_POINTS_FULL);
        // 2 vCPU * 50m * 50% = 50m; 4 GiB * 16m * 50% = 32m; 50 GiB * 100k * 100% = 5m.
        assert_eq!(
            usage_nano_eur(REGULAR, &[gvisor]),
            50_000_000 + 32_000_000 + 5_000_000
        );
    }

    #[test]
    fn a_top_up_charges_whole_top_ups_until_the_balance_is_above_zero() {
        let euros = |cents: i64| cents * NANO_EUR_PER_CENT;
        // At zero or just below, one top-up.
        assert_eq!(top_up_charge_cents(0, 2_000), 2_000);
        assert_eq!(top_up_charge_cents(euros(-1), 2_000), 2_000);
        assert_eq!(top_up_charge_cents(euros(-1_999), 2_000), 2_000);
        // The owner's case: -EUR 27.14 with EUR 20 top-ups charges EUR 40.
        assert_eq!(top_up_charge_cents(euros(-2_714), 2_000), 4_000);
        // Exactly one top-up short still has to end above zero.
        assert_eq!(top_up_charge_cents(euros(-2_000), 2_000), 4_000);
        // A fraction of a cent counts as a cent owed.
        assert_eq!(top_up_charge_cents(euros(-2_000) - 1, 2_000), 4_000);
        // Never more than EUR 1,000 in one charge, in whole top-ups.
        assert_eq!(top_up_charge_cents(euros(-500_000), 2_000), 100_000);
        assert_eq!(top_up_charge_cents(euros(-500_000), 3_000), 99_000);
        assert_eq!(top_up_charge_cents(euros(-500_000), 100_000), 100_000);
    }

    #[test]
    fn a_paused_window_draws_only_its_disk_at_the_storage_rate() {
        let paused = SessionWindow {
            paused: true,
            ..window(2_000, 8_192, 10, HOUR)
        };
        // The storage rate is 0 until an administrator sets one.
        assert_eq!(usage_nano_eur(REGULAR, &[paused]), 0);
        let priced = Rates {
            parked_storage_per_gib_hour: 5_000,
            ..REGULAR
        };
        assert_eq!(usage_nano_eur(priced, &[paused]), 10 * 5_000);
        assert_eq!(
            usage_nano_eur(priced, &[paused, window(2_000, 8_192, 10, HOUR)]),
            10 * 5_000 + 229_000_000
        );
    }

    #[test]
    fn an_hour_of_each_unit_costs_its_rate() {
        assert_eq!(
            usage_nano_eur(REGULAR, &[window(1_000, 0, 0, HOUR)]),
            50_000_000
        );
        assert_eq!(
            usage_nano_eur(REGULAR, &[window(0, 1_024, 0, HOUR)]),
            16_000_000
        );
        assert_eq!(usage_nano_eur(REGULAR, &[window(0, 0, 1, HOUR)]), 100_000);
    }

    #[test]
    fn the_default_sandbox_costs_about_twenty_cents_an_hour() {
        // 2 vCPU, 8 GiB and 10 GiB: $0.229/hr at USD Regular rates.
        let hour = usage_nano_eur(REGULAR, &[window(2_000, 8_192, 10, HOUR)]);
        assert_eq!(hour, 2 * 50_000_000 + 8 * 16_000_000 + 10 * 100_000);
        assert_eq!(hour, 229_000_000);
        // Per second, summed over a minute of windows, it rounds down only
        // once per draw.
        let minute = usage_nano_eur(REGULAR, &[window(2_000, 8_192, 10, 60_000_000)]);
        assert_eq!(minute, 229_000_000 / 60);
        let seconds: Vec<_> = (0..60)
            .map(|_| window(2_000, 8_192, 10, 1_000_000))
            .collect();
        assert_eq!(usage_nano_eur(REGULAR, &seconds), minute);
    }

    #[test]
    fn discounted_and_unlimited_rates_scale_and_nothing_negative_is_charged() {
        let half = Rates {
            cpu_per_vcpu_hour: 25_000_000,
            gvisor_cpu_per_vcpu_hour: 12_500_000,
            reserved_cpu_per_vcpu_hour: 17_500_000,
            confidential_cpu_per_vcpu_hour: 27_500_000,
            memory_per_gib_hour: 8_000_000,
            disk_per_gib_hour: 50_000,
            parked_storage_per_gib_hour: 0,
            snapshot_storage_per_gib_hour: 0,
            gvisor_compute_multiplier_bps: GVISOR_COMPUTE_MULTIPLIER_BPS,
        };
        assert_eq!(
            usage_nano_eur(half, &[window(2_000, 8_192, 10, HOUR)]),
            229_000_000 / 2
        );
        let zero = Rates {
            cpu_per_vcpu_hour: 0,
            gvisor_cpu_per_vcpu_hour: 0,
            reserved_cpu_per_vcpu_hour: 0,
            confidential_cpu_per_vcpu_hour: 0,
            memory_per_gib_hour: 0,
            disk_per_gib_hour: 0,
            parked_storage_per_gib_hour: 0,
            snapshot_storage_per_gib_hour: 0,
            gvisor_compute_multiplier_bps: GVISOR_COMPUTE_MULTIPLIER_BPS,
        };
        assert_eq!(
            usage_nano_eur(zero, &[window(16_000, 32_768, 200, HOUR)]),
            0
        );
        assert_eq!(
            usage_nano_eur(REGULAR, &[window(2_000, 8_192, 10, -HOUR)]),
            0
        );
        assert_eq!(usage_nano_eur(REGULAR, &[window(-2_000, -1, -1, HOUR)]), 0);
        assert_eq!(usage_nano_eur(REGULAR, &[]), 0);
    }

    #[test]
    fn the_largest_sandbox_for_a_year_fits() {
        let year = 365 * 24 * HOUR;
        let amount = usage_nano_eur(REGULAR, &[window(16_000, 32_768, 200, year)]);
        assert_eq!(
            amount,
            365 * 24 * (16 * 50_000_000 + 32 * 16_000_000 + 200 * 100_000)
        );
    }

    #[test]
    fn re_exhausted_at_tracks_return_above_zero_and_second_exhaustion_within_one_tick() {
        let base = OffsetDateTime::parse(
            "2026-11-25T14:21:13Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let at = |secs: i64| base + time::Duration::seconds(secs);
        let eur = |n: i64| n * NANO_EUR_PER_EURO;
        let step = |amount_nano_eur, secs| LedgerStep {
            amount_nano_eur,
            created_at: at(secs),
        };

        // Issue #6523: ran out at 14:21:13, +€4 brought balance to +€3 at
        // 14:31:47 (+634s), then -€4 dropped it to -€1 at 14:32:34 (+681s).
        assert_eq!(
            re_exhausted_at_since(base, eur(-1), &[step(eur(-4), 681), step(eur(4), 634)]),
            Some(at(681))
        );

        // Additional usage after the second exhaustion keeps the start of the
        // second spell, not the later debit.
        assert_eq!(
            re_exhausted_at_since(
                base,
                eur(-3),
                &[step(eur(-2), 700), step(eur(-4), 681), step(eur(4), 634)]
            ),
            Some(at(681))
        );

        // Returning to +€3 and dropping to exact €0 starts a new spell too.
        assert_eq!(
            re_exhausted_at_since(base, 0, &[step(eur(-3), 681), step(eur(4), 634)]),
            Some(at(681))
        );

        // Multiple bounces within one tick take the latest running-out spell.
        assert_eq!(
            re_exhausted_at_since(
                base,
                eur(-1),
                &[
                    step(eur(-4), 681),
                    step(eur(4), 634),
                    step(eur(-2), 300),
                    step(eur(2), 240),
                ]
            ),
            Some(at(681))
        );

        // Partial credit that never reaches above €0 (including exact €0)
        // keeps the first exhaustion time.
        assert_eq!(
            re_exhausted_at_since(base, eur(-7), &[step(eur(20), 240)]),
            None
        );
        assert_eq!(
            re_exhausted_at_since(base, eur(-1), &[step(eur(-1), 300), step(eur(1), 240)]),
            None
        );

        // Still positive: not exhausted.
        assert_eq!(
            re_exhausted_at_since(base, eur(3), &[step(eur(4), 634)]),
            None
        );

        // Out-of-order concurrent transaction timestamp is clamped to at least
        // the credit that ended the prior spell so it is strictly after base.
        assert_eq!(
            re_exhausted_at_since(base, eur(-1), &[step(eur(-4), -3), step(eur(4), 634)]),
            Some(at(634))
        );
    }

    async fn test_pool() -> Option<PgPool> {
        let url = match std::env::var("DATABASE_URL") {
            Ok(url) if !url.is_empty() => url,
            _ => {
                eprintln!("DATABASE_URL unset; skipping the credit metering database flow");
                return None;
            }
        };
        Some(
            sqlx::postgres::PgPoolOptions::new()
                .max_connections(4)
                .connect(&url)
                .await
                .expect("connect credit metering test database"),
        )
    }

    struct Fixture {
        organization_id: String,
        user_id: String,
    }

    async fn seed(pool: &PgPool, rate_card: &str) -> Fixture {
        let namespace: String = sqlx::query_scalar("SELECT gen_random_uuid()::text")
            .fetch_one(pool)
            .await
            .unwrap();
        let fixture = Fixture {
            organization_id: format!("org_credit_{namespace}"),
            user_id: format!("u_credit_{namespace}"),
        };
        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&fixture.user_id)
            .bind(format!("{namespace}@example.test"))
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, rate_card) \
             VALUES ($1, 'Credit', $2, $3, $4)",
        )
        .bind(&fixture.organization_id)
        .bind(format!("credit-{}", &namespace[..8]))
        .bind(&fixture.user_id)
        .bind(rate_card)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) \
             VALUES ($1, $1, 'Preset', 'ready', '{}'::jsonb)",
        )
        .bind(&fixture.organization_id)
        .execute(pool)
        .await
        .unwrap();
        fixture
    }

    /// A session of the default size that started `ago` and, when `ended`
    /// is set, ended that long ago.
    async fn session(pool: &PgPool, fixture: &Fixture, name: &str, ago: &str, ended: Option<&str>) {
        let environment_id = format!("{}-{name}", fixture.organization_id);
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, preset_id, project_spec) \
             VALUES ($1, $2, $3, 'sandbox', $2, '{}'::jsonb)",
        )
        .bind(&environment_id)
        .bind(&fixture.organization_id)
        .bind(&fixture.user_id)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sandbox_running_sessions \
               (id, environment_id, organization_id, runtime_uid, runtime_name, \
                runtime_namespace, cpu_millicores, memory_mib, disk_gib, started_at, \
                last_observed_at, ended_at) \
             VALUES ($1, $1, $2, $1, $1, 'ns', 2000, 8192, 10, \
                     now() - $3::interval, now(), now() - $4::interval)",
        )
        .bind(&environment_id)
        .bind(&fixture.organization_id)
        .bind(ago)
        .bind(ended)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn ledger(pool: &PgPool, fixture: &Fixture) -> Vec<(String, i64, Option<String>)> {
        sqlx::query_as(
            "SELECT entry_kind, amount_nano_eur, rate_card FROM billing_credit_ledger \
             WHERE organization_id = $1 ORDER BY id",
        )
        .bind(&fixture.organization_id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn cleanup(pool: &PgPool, fixture: Fixture) {
        for table in ["environments", "environment_presets"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE org_id = $1"
            )))
            .bind(&fixture.organization_id)
            .execute(pool)
            .await
            .unwrap();
        }
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&fixture.organization_id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&fixture.user_id)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn db_draw_charges_each_second_once_at_the_organizations_card() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        // One hour ended half an hour ago, and one still running for an hour.
        session(&pool, &fixture, "ended", "90 minutes", Some("30 minutes")).await;
        session(&pool, &fixture, "open", "1 hour", None).await;

        let first = draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();
        // Two hours of the default sandbox: the open one was last observed an
        // hour after it started.
        assert_eq!(first, 2 * 61_000_000);
        let entries = ledger(&pool, &fixture).await;
        assert_eq!(
            entries,
            [("usage".to_owned(), -first, Some("regular".to_owned()))]
        );
        let balance: i64 = sqlx::query_scalar(
            "SELECT balance_nano_eur FROM billing_credit_balances WHERE organization_id = $1",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(balance, -first);

        // The ended session is done, and the open one has no new observation.
        let second = draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();
        assert_eq!(second, 0);
        let due: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_running_sessions WHERE organization_id = $1 \
             AND (ended_at IS NULL OR credit_drawn_through < ended_at)",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(due, 1);
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_a_paused_session_draws_only_its_disk_at_the_storage_rate() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        session(&pool, &fixture, "running", "1 hour", None).await;
        session(&pool, &fixture, "paused", "1 hour", None).await;
        sqlx::query("UPDATE sandbox_running_sessions SET rate_kind = 'paused' WHERE id = $1")
            .bind(format!("{}-paused", fixture.organization_id))
            .execute(&pool)
            .await
            .unwrap();
        let rate: i64 = sqlx::query_scalar(
            "SELECT parked_storage_nano_eur_per_gib_hour FROM billing_rate_cards \
             WHERE rate_card = 'regular'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let drawn = draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();
        // An hour of the default sandbox running, and an hour of its 10 GiB
        // paused, at the card's storage rate.
        assert_eq!(drawn, 61_000_000 + 10 * rate);
        let undrawn: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_running_sessions WHERE organization_id = $1 \
             AND credit_drawn_through IS DISTINCT FROM last_observed_at",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(undrawn, 0, "the paused session is drawn through too");

        // Its hours count its disk and no vCPU or memory.
        let (cpu, memory, disk) = crate::metering::aggregate_monthly_usage(
            &pool,
            &fixture.organization_id,
            OffsetDateTime::now_utc() - time::Duration::days(1),
            "standard",
        )
        .await
        .unwrap();
        let near = |value: f64, wanted: f64| (value - wanted).abs() < 0.01;
        assert!(
            near(cpu, 2.0) && near(memory, 8.0) && near(disk, 20.0),
            "{cpu} {memory} {disk}"
        );
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_a_hibernated_session_draws_only_its_disk_at_the_storage_rate() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        session(&pool, &fixture, "running", "1 hour", None).await;
        session(&pool, &fixture, "hibernated", "1 hour", None).await;
        sqlx::query("UPDATE sandbox_running_sessions SET rate_kind = 'hibernated' WHERE id = $1")
            .bind(format!("{}-hibernated", fixture.organization_id))
            .execute(&pool)
            .await
            .unwrap();
        let rate: i64 = sqlx::query_scalar(
            "SELECT parked_storage_nano_eur_per_gib_hour FROM billing_rate_cards \
             WHERE rate_card = 'regular'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let drawn = draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();
        // An hour running + an hour hibernated at 10 GiB (only disk at parked storage rate).
        assert_eq!(drawn, 61_000_000 + 10 * rate);
        let undrawn: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_running_sessions WHERE organization_id = $1 \
             AND credit_drawn_through IS DISTINCT FROM last_observed_at",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(undrawn, 0, "the hibernated session is drawn through too");

        // Its hours count its disk and no vCPU or memory.
        let (cpu, memory, disk) = crate::metering::aggregate_monthly_usage(
            &pool,
            &fixture.organization_id,
            OffsetDateTime::now_utc() - time::Duration::days(1),
            "standard",
        )
        .await
        .unwrap();
        let near = |value: f64, wanted: f64| (value - wanted).abs() < 0.01;
        assert!(
            near(cpu, 2.0) && near(memory, 8.0) && near(disk, 20.0),
            "{cpu} {memory} {disk}"
        );
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_ready_snapshots_accrue_at_snapshot_storage_rate_and_stop_on_delete_or_failure() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        let unlimited_fixture = seed(&pool, "unlimited").await;
        let gib = 1_i64 << 30;

        let (orig_parked, orig_snapshot): (i64, i64) = sqlx::query_as(
            "SELECT parked_storage_nano_eur_per_gib_hour, \
                    snapshot_storage_nano_eur_per_gib_hour \
             FROM billing_rate_cards WHERE rate_card = 'regular'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let rate_a: i64 = 150_000;
        let rate_b: i64 = 240_000;
        sqlx::query(
            "UPDATE billing_rate_cards \
             SET snapshot_storage_nano_eur_per_gib_hour = $1 \
             WHERE rate_card = 'regular'",
        )
        .bind(rate_a)
        .execute(&pool)
        .await
        .unwrap();

        // Ready 20 GiB snapshot (1h old), plus capturing and failed snapshots that must accrue 0.
        let ready_id = format!("{}-snap-ready", fixture.organization_id);
        let capturing_id = format!("{}-snap-capturing", fixture.organization_id);
        let failed_id = format!("{}-snap-failed", fixture.organization_id);
        let unlim_id = format!("{}-snap-unlim", unlimited_fixture.organization_id);
        sqlx::query(
            "INSERT INTO hosted_snapshots \
                (id, org_id, created_by, source_environment_id, name, state, failure_code, \
                 size_bytes, created_at, updated_at, credit_drawn_through) \
             VALUES \
                ($1, $2, $3, 'env-gone', 'snap-ready', 'ready', NULL, $4, \
                 now() - interval '1 hour', now() - interval '1 hour', now() - interval '1 hour'), \
                ($5, $2, $3, 'env-gone', 'snap-capturing', 'capturing', NULL, $4, \
                 now() - interval '1 hour', now() - interval '1 hour', NULL), \
                ($6, $2, $3, 'env-gone', 'snap-failed', 'failed', 'capture_failed', $4, \
                 now() - interval '1 hour', now() - interval '1 hour', NULL), \
                ($7, $8, $9, 'env-gone', 'snap-unlim', 'ready', NULL, $4, \
                 now() - interval '1 hour', now() - interval '1 hour', now() - interval '1 hour')",
        )
        .bind(&ready_id)
        .bind(&fixture.organization_id)
        .bind(&fixture.user_id)
        .bind(20 * gib)
        .bind(&capturing_id)
        .bind(&failed_id)
        .bind(&unlim_id)
        .bind(&unlimited_fixture.organization_id)
        .bind(&unlimited_fixture.user_id)
        .execute(&pool)
        .await
        .unwrap();

        // First draw via draw_due_usage (no sandbox sessions exist for this org).
        let summary = draw_due_usage(&pool).await.unwrap();
        assert!(summary.organizations >= 2);
        let balance_after_first: i64 = sqlx::query_scalar(
            "SELECT balance_nano_eur FROM billing_credit_balances WHERE organization_id = $1",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        // 20 GiB total minus 10 GiB free allowance = 10 GiB billable * 1h * 150_000 = 1_500_000.
        let expected_first = (20 - SNAPSHOT_STORAGE_FREE_GIB) * rate_a;
        assert!(
            (-balance_after_first - expected_first).abs() < 20_000,
            "expected ~{expected_first}, got {}",
            -balance_after_first
        );

        // Unlimited org drew 0, but its watermark moved forward.
        let unlim_entries = ledger(&pool, &unlimited_fixture).await;
        assert!(unlim_entries.is_empty());
        let unlim_wm: OffsetDateTime =
            sqlx::query_scalar("SELECT credit_drawn_through FROM hosted_snapshots WHERE id = $1")
                .bind(&unlim_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            (OffsetDateTime::now_utc() - unlim_wm).whole_seconds().abs() < 10,
            "unlimited snapshot watermark must still advance"
        );

        // Change snapshot_storage independently from parked_storage and backdate watermark 1h.
        sqlx::query(
            "UPDATE billing_rate_cards \
             SET snapshot_storage_nano_eur_per_gib_hour = $1 \
             WHERE rate_card = 'regular'",
        )
        .bind(rate_b)
        .execute(&pool)
        .await
        .unwrap();
        let current_parked: i64 = sqlx::query_scalar(
            "SELECT parked_storage_nano_eur_per_gib_hour FROM billing_rate_cards \
             WHERE rate_card = 'regular'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(current_parked, orig_parked);

        sqlx::query(
            "UPDATE hosted_snapshots \
             SET credit_drawn_through = now() - interval '1 hour' \
             WHERE id = $1",
        )
        .bind(&ready_id)
        .execute(&pool)
        .await
        .unwrap();
        let second = draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();
        let expected_second = (20 - SNAPSHOT_STORAGE_FREE_GIB) * rate_b;
        assert!(
            (second - expected_second).abs() < 20_000,
            "expected ~{expected_second} at updated rate, got {second}"
        );

        // Transitioning to deleting (and then deleting) stops accrual immediately.
        sqlx::query(
            "UPDATE hosted_snapshots \
             SET state = 'deleting', credit_drawn_through = now() - interval '1 hour' \
             WHERE id = $1",
        )
        .bind(&ready_id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            draw_organization(&pool, &fixture.organization_id)
                .await
                .unwrap(),
            0
        );

        sqlx::query("DELETE FROM hosted_snapshots WHERE org_id IN ($1, $2)")
            .bind(&fixture.organization_id)
            .bind(&unlimited_fixture.organization_id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            draw_organization(&pool, &fixture.organization_id)
                .await
                .unwrap(),
            0
        );

        // Restore original regular rate card value before cleanup.
        sqlx::query(
            "UPDATE billing_rate_cards \
             SET snapshot_storage_nano_eur_per_gib_hour = $1 \
             WHERE rate_card = 'regular'",
        )
        .bind(orig_snapshot)
        .execute(&pool)
        .await
        .unwrap();
        cleanup(&pool, fixture).await;
        cleanup(&pool, unlimited_fixture).await;
    }

    /// The fixture's sessions were last observed `minutes` after they started.
    async fn observe(pool: &PgPool, fixture: &Fixture, minutes: i32) {
        sqlx::query(
            "UPDATE sandbox_running_sessions \
             SET last_observed_at = started_at + make_interval(mins => $2) \
             WHERE organization_id = $1",
        )
        .bind(&fixture.organization_id)
        .bind(minutes)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn db_a_session_closed_at_its_last_observation_draws_what_metering_counts() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        // Started two hours ago, and last seen an hour after that (#3898).
        session(&pool, &fixture, "open", "2 hours", None).await;
        observe(&pool, &fixture, 60).await;
        draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();

        // The sweep finds its Sandbox gone and closes it when it was last
        // observed, so metering counts that one hour.
        sqlx::query(
            "UPDATE sandbox_running_sessions \
             SET ended_at = last_observed_at, end_reason = 'controller_lost_track' \
             WHERE organization_id = $1",
        )
        .bind(&fixture.organization_id)
        .execute(&pool)
        .await
        .unwrap();
        draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();

        let balance: i64 = sqlx::query_scalar(
            "SELECT balance_nano_eur FROM billing_credit_balances WHERE organization_id = $1",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(balance, -61_000_000);
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_an_open_session_draws_through_its_last_observation_then_its_end() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        session(&pool, &fixture, "open", "2 hours", None).await;
        let draw = || draw_organization(&pool, &fixture.organization_id);

        observe(&pool, &fixture, 60).await;
        assert_eq!(draw().await.unwrap(), 61_000_000);
        // No new observation, nothing more to draw.
        assert_eq!(draw().await.unwrap(), 0);
        // Heartbeats resume: the time since the last draw is drawn, once.
        observe(&pool, &fixture, 90).await;
        assert_eq!(draw().await.unwrap(), 61_000_000 / 2);
        assert_eq!(draw().await.unwrap(), 0);

        // A close later than the last observation draws through the close.
        sqlx::query(
            "UPDATE sandbox_running_sessions SET ended_at = started_at + interval '2 hours' \
             WHERE organization_id = $1",
        )
        .bind(&fixture.organization_id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(draw().await.unwrap(), 61_000_000 / 2);
        assert_eq!(draw().await.unwrap(), 0);
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_concurrent_draws_never_charge_a_second_twice() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        session(&pool, &fixture, "ended", "2 hours", Some("1 hour")).await;
        let (left, right) = tokio::join!(
            draw_organization(&pool, &fixture.organization_id),
            draw_organization(&pool, &fixture.organization_id),
        );
        let (left, right) = (left.unwrap(), right.unwrap());
        assert_eq!(left + right, 61_000_000, "{left} {right}");
        assert_eq!(ledger(&pool, &fixture).await.len(), 1);
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_unlimited_is_never_charged_and_a_switch_charges_from_the_switch() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "unlimited").await;
        session(&pool, &fixture, "open", "3 hours", None).await;
        assert_eq!(
            draw_organization(&pool, &fixture.organization_id)
                .await
                .unwrap(),
            0
        );
        assert!(ledger(&pool, &fixture).await.is_empty());

        // After a switch to Regular with a 30% per-org discount, the next draw
        // covers only the time observed since the Unlimited draw, which is none.
        sqlx::query(
            "UPDATE organizations SET rate_card = 'regular', usage_discount_bps = 3000 WHERE id = $1",
        )
        .bind(&fixture.organization_id)
        .execute(&pool)
        .await
        .unwrap();
        let since = draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();
        assert_eq!(since, 0);
        // An hour on Regular with 30% discount costs 70% of Regular.
        sqlx::query(
            "UPDATE sandbox_running_sessions \
             SET credit_drawn_through = now() - interval '1 hour', last_observed_at = now() \
             WHERE organization_id = $1",
        )
        .bind(&fixture.organization_id)
        .execute(&pool)
        .await
        .unwrap();
        let drawn = draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();
        assert_eq!(drawn, (61_000_000 * 7) / 10);
        let entries = ledger(&pool, &fixture).await;
        assert_eq!(
            entries.last(),
            Some(&("usage".to_owned(), -drawn, Some("regular".to_owned())))
        );
        assert!(
            entries
                .iter()
                .all(|entry| entry.2.as_deref() == Some("regular"))
        );
        cleanup(&pool, fixture).await;
    }

    async fn balance(pool: &PgPool, fixture: &Fixture) -> i64 {
        sqlx::query_scalar(
            "SELECT COALESCE((SELECT balance_nano_eur FROM billing_credit_balances \
             WHERE organization_id = $1), 0)",
        )
        .bind(&fixture.organization_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn exhausted(pool: &PgPool, fixture: &Fixture) -> bool {
        sqlx::query_scalar(
            "SELECT credit_exhausted_at IS NOT NULL FROM organizations WHERE id = $1",
        )
        .bind(&fixture.organization_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn db_only_an_owner_changes_automatic_top_up_and_each_change_is_audited() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        let user = codewire_server_core::auth::AuthUser {
            user_id: fixture.user_id.clone(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let change = |enabled, cents| {
            crate::overview::update_auto_top_up(
                &pool,
                &user,
                &fixture.organization_id,
                enabled,
                cents,
            )
        };
        let audited = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM audit_logs \
                 WHERE action = 'organization.billing.auto_top_up' \
                 AND metadata->>'organization_id' = $1",
            )
            .bind(&fixture.organization_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        // Not a member yet: the organization stays hidden.
        change(false, 1000).await.unwrap_err();
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) \
             VALUES (gen_random_uuid()::text, $1, $2, 'owner')",
        )
        .bind(&fixture.organization_id)
        .bind(&fixture.user_id)
        .execute(&pool)
        .await
        .unwrap();
        change(true, 499).await.unwrap_err();
        change(true, 100_001).await.unwrap_err();
        assert_eq!(audited().await, 0);

        assert_eq!(change(false, 1000).await.unwrap(), (false, 1000));
        assert_eq!(audited().await, 1);
        // The same values again change nothing, so nothing is audited.
        assert_eq!(change(false, 1000).await.unwrap(), (false, 1000));
        assert_eq!(audited().await, 1);
        assert_eq!(change(true, 2000).await.unwrap(), (true, 2000));
        assert_eq!(audited().await, 2);
        sqlx::query("DELETE FROM org_members WHERE org_id = $1")
            .bind(&fixture.organization_id)
            .execute(&pool)
            .await
            .unwrap();
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_each_notice_is_due_once_per_spell() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        let organization_id = fixture.organization_id.clone();
        let due = || async {
            credit_notices_due(&pool)
                .await
                .unwrap()
                .into_iter()
                .filter(|notice| match notice {
                    CreditNotice::Low {
                        organization_id: id,
                        ..
                    }
                    | CreditNotice::Exhausted {
                        organization_id: id,
                    }
                    | CreditNotice::Stopped {
                        organization_id: id,
                    } => id == &organization_id,
                })
                .collect::<Vec<_>>()
        };
        let adjust = |key: &'static str, amount: i64| {
            let (pool, organization_id) = (pool.clone(), organization_id.clone());
            async move {
                sqlx::query(
                    "INSERT INTO billing_credit_ledger \
                     (organization_id, entry_kind, amount_nano_eur, idempotency_key, \
                      actor_user_id, reason) VALUES ($1, 'adjustment', $2, $3, 'test', 'test')",
                )
                .bind(&organization_id)
                .bind(amount)
                .bind(key)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        assert!(due().await.is_empty(), "no credit yet means nothing is low");

        // Plenty, then low with top-up on and a customer: due, saying what
        // top-up charges at €0 (#4754).
        adjust("plenty", 6 * NANO_EUR_PER_EURO).await;
        assert!(due().await.is_empty());
        adjust("spend", -2 * NANO_EUR_PER_EURO).await;
        sqlx::query(
            "UPDATE organizations SET stripe_customer_id = 'cus_notice_' || id WHERE id = $1",
        )
        .bind(&organization_id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            due().await,
            [CreditNotice::Low {
                organization_id: organization_id.clone(),
                balance_nano_eur: 4 * NANO_EUR_PER_EURO,
                top_up_cents: Some(2_000),
            }]
        );

        // Top-up off: due once, whatever the balance does next.
        sqlx::query("UPDATE organizations SET auto_top_up_enabled = false WHERE id = $1")
            .bind(&organization_id)
            .execute(&pool)
            .await
            .unwrap();
        let low = CreditNotice::Low {
            organization_id: organization_id.clone(),
            balance_nano_eur: 4 * NANO_EUR_PER_EURO,
            top_up_cents: None,
        };
        assert_eq!(due().await, [low]);
        record_notice(&pool, &organization_id, LOW_NOTICE)
            .await
            .unwrap();
        assert!(due().await.is_empty());

        // New credit starts a new spell: low again later is due again.
        adjust("back", NANO_EUR_PER_EURO / 2).await;
        assert_eq!(due().await.len(), 1);
        record_notice(&pool, &organization_id, LOW_NOTICE)
            .await
            .unwrap();

        // Running out is due once, and replaces the low notice.
        adjust("gone", -5 * NANO_EUR_PER_EURO).await;
        mark_exhausted(&pool, &organization_id).await.unwrap();
        let exhausted = CreditNotice::Exhausted {
            organization_id: organization_id.clone(),
        };
        assert_eq!(due().await, std::slice::from_ref(&exhausted));
        record_notice(&pool, &organization_id, EXHAUSTED_NOTICE)
            .await
            .unwrap();
        assert!(due().await.is_empty());

        // Running out again, after credit came back, is due again.
        sqlx::query("UPDATE organizations SET credit_exhausted_at = now() WHERE id = $1")
            .bind(&organization_id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(due().await, [exhausted]);

        // Unlimited hears nothing.
        sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
            .bind(&organization_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(due().await.is_empty());
        sqlx::query("DELETE FROM billing_events WHERE org_id = $1")
            .bind(&organization_id)
            .execute(&pool)
            .await
            .unwrap();
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_a_failed_notice_waits_longer_after_each_failure_and_a_day_at_most() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        let organization_id = fixture.organization_id.clone();
        let due = || async {
            credit_notices_due(&pool)
                .await
                .unwrap()
                .into_iter()
                .any(|notice| {
                    notice
                        == CreditNotice::Exhausted {
                            organization_id: organization_id.clone(),
                        }
                })
        };
        // Moves every recorded failure back by `ago`.
        let age = |ago: &'static str| {
            let (pool, organization_id) = (pool.clone(), organization_id.clone());
            async move {
                sqlx::query(
                    "UPDATE billing_events SET created_at = created_at - $2::interval \
                     WHERE org_id = $1 AND event_type = $3",
                )
                .bind(&organization_id)
                .bind(ago)
                .bind(NOTICE_FAILED)
                .execute(&pool)
                .await
                .unwrap();
            }
        };
        mark_exhausted(&pool, &organization_id).await.unwrap();
        // The spell starts before the failures that age into it.
        sqlx::query(
            "UPDATE organizations SET credit_exhausted_at = now() - interval '3 days' \
             WHERE id = $1",
        )
        .bind(&organization_id)
        .execute(&pool)
        .await
        .unwrap();
        assert!(due().await);

        // The first failure waits a minute.
        record_notice_failure(&pool, &organization_id, EXHAUSTED_NOTICE)
            .await
            .unwrap();
        assert!(!due().await);
        age("61 seconds").await;
        assert!(due().await);

        // The second waits two.
        record_notice_failure(&pool, &organization_id, EXHAUSTED_NOTICE)
            .await
            .unwrap();
        age("61 seconds").await;
        assert!(!due().await);
        age("60 seconds").await;
        assert!(due().await);

        // A failed low notice is another kind and doesn't count.
        record_notice_failure(&pool, &organization_id, LOW_NOTICE)
            .await
            .unwrap();
        assert!(due().await);

        // However many failures, the wait is at most a day.
        for _ in 0..20 {
            record_notice_failure(&pool, &organization_id, EXHAUSTED_NOTICE)
                .await
                .unwrap();
        }
        age("23 hours").await;
        assert!(!due().await);
        age("61 minutes").await;
        assert!(due().await);

        // A new spell starts again at once.
        sqlx::query("UPDATE organizations SET credit_exhausted_at = now() WHERE id = $1")
            .bind(&organization_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(due().await);

        sqlx::query("DELETE FROM billing_events WHERE org_id = $1")
            .bind(&organization_id)
            .execute(&pool)
            .await
            .unwrap();
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn with_enforcement_off_no_notice_is_even_looked_for() {
        // Never connected: looking would fail.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(100))
            .connect_lazy("postgres://codewire@127.0.0.1:1/codewire")
            .unwrap();
        let email = crate::email::EmailClient::disabled();
        assert_eq!(
            send_credit_notices(&pool, &email, CreditEnforcement::Off)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn with_enforcement_off_settling_does_nothing_at_all() {
        // Neither the database nor Stripe is reachable, so anything but
        // returning at once would fail.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(100))
            .connect_lazy("postgres://codewire@127.0.0.1:1/codewire")
            .unwrap();
        let stripe = crate::stripe_client::StripeHandle::for_test("http://127.0.0.1:1");
        assert_eq!(
            settle_due(&pool, &stripe, CreditEnforcement::Off)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            settle_organization(&pool, &stripe, CreditEnforcement::Off, "org", true)
                .await
                .unwrap(),
            Settlement::NotEnforced
        );
        settle_due(&pool, &stripe, CreditEnforcement::On)
            .await
            .unwrap_err();
    }

    #[tokio::test]
    async fn db_with_enforcement_off_an_empty_balance_with_a_card_is_left_alone() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let stripe = crate::stripe_client::StripeHandle::for_test("http://127.0.0.1:1");
        let fixture = seed(&pool, "regular").await;
        session(&pool, &fixture, "ended", "2 hours", Some("1 hour")).await;
        draw_organization(&pool, &fixture.organization_id)
            .await
            .unwrap();
        assert!(balance(&pool, &fixture).await < 0);
        sqlx::query("UPDATE organizations SET stripe_customer_id = 'cus_off_' || id WHERE id = $1")
            .bind(&fixture.organization_id)
            .execute(&pool)
            .await
            .unwrap();

        settle_due(&pool, &stripe, CreditEnforcement::Off)
            .await
            .unwrap();
        let top_ups: i64 =
            sqlx::query_scalar("SELECT count(*) FROM billing_top_ups WHERE organization_id = $1")
                .bind(&fixture.organization_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(top_ups, 0);
        assert!(!exhausted(&pool, &fixture).await);

        // The same organization with enforcement on is marked out of credit:
        // the unreachable Stripe cannot confirm a card.
        assert_eq!(
            settle_organization(
                &pool,
                &stripe,
                CreditEnforcement::On,
                &fixture.organization_id,
                false
            )
            .await
            .unwrap(),
            Settlement::Exhausted
        );
        assert!(exhausted(&pool, &fixture).await);
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_a_paid_top_up_that_left_the_balance_below_zero_is_due_again() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        // Out of credit with a card and top-up on, then one EUR 20 top-up
        // paid that did not cover the usage (the owner's Dev walk, #3381).
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'adjustment', $2, 'deficit', 'test', 'usage beyond the balance')",
        )
        .bind(&fixture.organization_id)
        .bind(-2_714 * NANO_EUR_PER_CENT)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE organizations SET credit_exhausted_at = now() - interval '1 hour', \
             stripe_customer_id = 'cus_deficit_' || id, auto_top_up_enabled = true WHERE id = $1",
        )
        .bind(&fixture.organization_id)
        .execute(&pool)
        .await
        .unwrap();
        let top_up: String = sqlx::query_scalar(
            "INSERT INTO billing_top_ups (organization_id, amount_cents) VALUES ($1, 2000) \
             RETURNING id",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            complete_top_up(&pool, &top_up, &format!("in_{top_up}"))
                .await
                .unwrap()
        );
        assert_eq!(balance(&pool, &fixture).await, -714 * NANO_EUR_PER_CENT);
        assert!(exhausted(&pool, &fixture).await);
        assert!(
            organizations_due(&pool)
                .await
                .unwrap()
                .contains(&fixture.organization_id),
            "a charged but still exhausted organization is settled again"
        );

        // With automatic top-up off it waits for the owner instead.
        sqlx::query("UPDATE organizations SET auto_top_up_enabled = false WHERE id = $1")
            .bind(&fixture.organization_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !organizations_due(&pool)
                .await
                .unwrap()
                .contains(&fixture.organization_id)
        );
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_top_ups_credit_once_and_a_refusal_or_no_card_exhausts() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let stripe = crate::stripe_client::StripeHandle::default();
        let fixture = seed(&pool, "regular").await;
        // Another organization out of credit at the same time, as other tests'
        // fixtures are while this one runs (#4098).
        let bystander = seed(&pool, "regular").await;
        for organization in [&fixture, &bystander] {
            session(&pool, organization, "ended", "2 hours", Some("1 hour")).await;
            draw_organization(&pool, &organization.organization_id)
                .await
                .unwrap();
            assert!(balance(&pool, organization).await < 0);
        }
        // Usage overran: the sweep finds the organization, and with no card,
        // settling it records the exhaustion. Only this organization is
        // settled: settling every due one would change other tests' fixtures.
        assert!(
            organizations_due(&pool)
                .await
                .unwrap()
                .contains(&fixture.organization_id)
        );
        assert_eq!(
            settle_organization(
                &pool,
                &stripe,
                CreditEnforcement::On,
                &fixture.organization_id,
                false
            )
            .await
            .unwrap(),
            Settlement::Exhausted
        );
        assert!(exhausted(&pool, &fixture).await);
        assert!(!exhausted(&pool, &bystander).await);
        cleanup(&pool, bystander).await;

        // A pending top-up whose charge cannot be confirmed stays pending.
        let top_up: String = sqlx::query_scalar(
            "INSERT INTO billing_top_ups (organization_id, amount_cents) VALUES ($1, 2000) \
             RETURNING id",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE organizations SET stripe_customer_id = 'cus_test_' || id WHERE id = $1",
        )
        .bind(&fixture.organization_id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            settle_organization(
                &pool,
                &stripe,
                CreditEnforcement::On,
                &fixture.organization_id,
                false
            )
            .await
            .unwrap(),
            Settlement::Pending
        );

        // Its invoice is paid (here, by the webhook): EUR 20 once, and the
        // organization is no longer exhausted once the balance is positive.
        let before = balance(&pool, &fixture).await;
        let invoice = format!("in_{top_up}");
        assert!(complete_top_up(&pool, &top_up, &invoice).await.unwrap());
        assert!(!complete_top_up(&pool, &top_up, &invoice).await.unwrap());
        assert_eq!(
            balance(&pool, &fixture).await,
            before + 20 * NANO_EUR_PER_EURO
        );
        assert!(!exhausted(&pool, &fixture).await);
        assert_eq!(
            settle_organization(
                &pool,
                &stripe,
                CreditEnforcement::On,
                &fixture.organization_id,
                false
            )
            .await
            .unwrap(),
            Settlement::Funded
        );

        // A refused charge leaves a funded organization as it was: a refused
        // one-time purchase is not running out.
        let refused: String = sqlx::query_scalar(
            "INSERT INTO billing_top_ups (organization_id, amount_cents) VALUES ($1, 2000) \
             RETURNING id",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        fail_top_up(&pool, &refused, None, "card_declined")
            .await
            .unwrap();
        assert!(balance(&pool, &fixture).await > 0);
        assert!(!exhausted(&pool, &fixture).await);

        // A refused charge exhausts an organization with no credit.
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'adjustment', $2, 'spent', 'test', 'usage beyond the balance')",
        )
        .bind(&fixture.organization_id)
        .bind(-20 * NANO_EUR_PER_EURO)
        .execute(&pool)
        .await
        .unwrap();
        assert!(balance(&pool, &fixture).await <= 0);
        let refused: String = sqlx::query_scalar(
            "INSERT INTO billing_top_ups (organization_id, amount_cents) VALUES ($1, 2000) \
             RETURNING id",
        )
        .bind(&fixture.organization_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        fail_top_up(
            &pool,
            &refused,
            Some(&format!("in_{refused}")),
            "Insufficient Funds",
        )
        .await
        .unwrap();
        let state: (String, Option<String>) =
            sqlx::query_as("SELECT state, failure_code FROM billing_top_ups WHERE id = $1")
                .bind(&refused)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            state,
            ("failed".to_owned(), Some("insufficientfunds".to_owned()))
        );
        assert!(exhausted(&pool, &fixture).await);

        // Unlimited is never exhausted.
        sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
            .bind(&fixture.organization_id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            settle_organization(
                &pool,
                &stripe,
                CreditEnforcement::On,
                &fixture.organization_id,
                false
            )
            .await
            .unwrap(),
            Settlement::Funded
        );
        assert!(!exhausted(&pool, &fixture).await);
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_waiting_pending_plan_and_incomplete_orgs_are_excluded_from_due_and_notices() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        let org = fixture.organization_id.clone();

        // Give the org a $0 balance row (grant + offset) so it would otherwise
        // match `billing_credit_balances.balance_nano_eur <= 0`.
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'grant', $2, 'zero-grant', 'test', 'seed'), \
                    ($1, 'adjustment', $3, 'zero-offset', 'test', 'seed')",
        )
        .bind(&org)
        .bind(2 * NANO_EUR_PER_EURO)
        .bind(-2 * NANO_EUR_PER_EURO)
        .execute(&pool)
        .await
        .unwrap();

        // 1. Unactivated org (cloud_activated_at IS NULL): excluded from both
        //    organizations_due and credit_notices_due even if exhausted.
        sqlx::query(
            "UPDATE organizations \
                SET cloud_activated_at = NULL, pending_plan = 'pro', credit_exhausted_at = now() \
              WHERE id = $1",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        assert!(!organizations_due(&pool).await.unwrap().contains(&org));
        assert!(
            !credit_notices_due(&pool)
                .await
                .unwrap()
                .iter()
                .any(|notice| match notice {
                    CreditNotice::Low {
                        organization_id, ..
                    }
                    | CreditNotice::Exhausted { organization_id }
                    | CreditNotice::Stopped { organization_id } => organization_id == &org,
                })
        );

        // 2. Activated org that still has pending_plan = 'pro': still excluded.
        sqlx::query(
            "UPDATE organizations SET cloud_activated_at = now(), credit_exhausted_at = NULL \
              WHERE id = $1",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        assert!(!organizations_due(&pool).await.unwrap().contains(&org));

        // 3. Pending plan cleared, but Pro subscription is incomplete (3DS pending):
        //    excluded from organizations_due at $0 balance.
        sqlx::query(
            "INSERT INTO org_subscriptions (org_id, plan, status, cancel_at_period_end, updated_at) \
             VALUES ($1, 'pro', 'incomplete', false, now()) \
             ON CONFLICT (org_id) DO UPDATE SET plan = 'pro', status = 'incomplete', updated_at = now()",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE organizations SET pending_plan = NULL WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        assert!(!organizations_due(&pool).await.unwrap().contains(&org));

        // 3b. Active Pro/Max/Ultra org awaiting initial cycle allowance:
        //     excluded from organizations_due at $0 until the row lands.
        for plan in ["ultra", "max", "pro"] {
            sqlx::query("UPDATE org_subscriptions SET plan = $2, status = 'active', updated_at = now() WHERE org_id = $1")
                .bind(&org)
                .bind(plan)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("UPDATE organizations SET billing_plan = $2, billing_status = 'active' WHERE id = $1")
                .bind(&org)
                .bind(plan)
                .execute(&pool)
                .await
                .unwrap();
            assert!(
                !organizations_due(&pool).await.unwrap().contains(&org),
                "{plan}"
            );
        }

        // 4. Active Pro org with remaining $100 allowance: excluded from due and
        //    low-credit notices even if prepaid credit is $2 (< $5).
        let now = OffsetDateTime::now_utc();
        crate::plan_subscriptions::grant_cycle_allowance(
            &pool,
            &org,
            "pro",
            now - time::Duration::hours(1),
            now + time::Duration::days(29),
            100_000_000_000,
            &format!("in_due_test_{org}"),
        )
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'grant', $2, 'small-prepaid', 'test', 'seed')",
        )
        .bind(&org)
        .bind(2 * NANO_EUR_PER_EURO)
        .execute(&pool)
        .await
        .unwrap();
        assert!(!organizations_due(&pool).await.unwrap().contains(&org));
        assert!(
            !credit_notices_due(&pool)
                .await
                .unwrap()
                .iter()
                .any(|notice| match notice {
                    CreditNotice::Low {
                        organization_id, ..
                    }
                    | CreditNotice::Exhausted { organization_id }
                    | CreditNotice::Stopped { organization_id } => organization_id == &org,
                }),
            "low prepaid credit must not alert while active plan allowance remains"
        );

        // 5. Once both the $100 allowance and prepaid credit reach $0, the org
        //    IS due for automatic top-up spillover.
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'adjustment', $2, 'drain-prepaid', 'test', 'seed')",
        )
        .bind(&org)
        .bind(-2 * NANO_EUR_PER_EURO)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE billing_plan_allowances SET drawn_nano_usd = granted_nano_usd WHERE organization_id = $1",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            organizations_due(&pool).await.unwrap().contains(&org),
            "active Pro org with exhausted allowance and $0 credit must be due for spillover"
        );

        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_balance_returning_and_running_out_within_one_tick_resets_exhausted_at() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let stripe = crate::stripe_client::StripeHandle::default();
        let fixture = seed(&pool, "regular").await;
        let org = fixture.organization_id.clone();
        sqlx::query("UPDATE organizations SET auto_top_up_enabled = false WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        let adjust = |key: &'static str, amount: i64| {
            let (pool, org) = (pool.clone(), org.clone());
            async move {
                sqlx::query_scalar::<_, OffsetDateTime>(
                    "INSERT INTO billing_credit_ledger \
                     (organization_id, entry_kind, amount_nano_eur, idempotency_key, \
                      actor_user_id, reason) \
                     VALUES ($1, 'adjustment', $2, $3, 'test', 'test') \
                     RETURNING created_at",
                )
                .bind(&org)
                .bind(amount)
                .bind(key)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        let exhausted_at = || {
            let (pool, org) = (pool.clone(), org.clone());
            async move {
                sqlx::query_scalar::<_, Option<OffsetDateTime>>(
                    "SELECT credit_exhausted_at FROM organizations WHERE id = $1",
                )
                .bind(&org)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };

        // 1. First running-out: balance drops to -€1 and settlement marks it.
        adjust("first-out", -NANO_EUR_PER_EURO).await;
        assert_eq!(
            settle_organization(&pool, &stripe, CreditEnforcement::On, &org, false)
                .await
                .unwrap(),
            Settlement::Exhausted
        );
        let first_exhausted_at = exhausted_at().await.expect("first exhaustion recorded");
        record_notice(&pool, &org, EXHAUSTED_NOTICE).await.unwrap();
        assert!(
            !credit_notices_due(&pool)
                .await
                .unwrap()
                .contains(&CreditNotice::Exhausted {
                    organization_id: org.clone(),
                })
        );

        // 2. Within one billing tick (no settle in between), +€4 brings the
        //    balance to +€3 and -€4 drains it back to -€1 (#6523).
        adjust("return-positive", 4 * NANO_EUR_PER_EURO).await;
        let second_drop_at = adjust("second-out", -4 * NANO_EUR_PER_EURO).await;
        assert_eq!(balance(&pool, &fixture).await, -NANO_EUR_PER_EURO);
        assert!(second_drop_at > first_exhausted_at);

        // Even before the next tick settles, re-exhaustion lookup and
        // organizations_due recognize the new spell.
        assert_eq!(
            re_exhausted_at_for_org(&pool, &org, first_exhausted_at)
                .await
                .unwrap(),
            Some(second_drop_at)
        );
        assert!(
            organizations_due(&pool).await.unwrap().contains(&org),
            "re-exhausted org must be due on the next billing tick"
        );

        // Settling moves credit_exhausted_at to the second running-out time,
        // stops marking the org as due, and makes a new exhausted notice due.
        assert_eq!(
            settle_organization(&pool, &stripe, CreditEnforcement::On, &org, false)
                .await
                .unwrap(),
            Settlement::Exhausted
        );
        assert_eq!(exhausted_at().await, Some(second_drop_at));
        assert!(
            !organizations_due(&pool).await.unwrap().contains(&org),
            "org must no longer be due once the new exhausted time is recorded"
        );
        assert_eq!(
            settle_organization(&pool, &stripe, CreditEnforcement::On, &org, false)
                .await
                .unwrap(),
            Settlement::Exhausted
        );
        assert_eq!(exhausted_at().await, Some(second_drop_at));
        assert!(
            credit_notices_due(&pool)
                .await
                .unwrap()
                .contains(&CreditNotice::Exhausted {
                    organization_id: org.clone(),
                }),
            "second running-out spell must trigger a new exhausted notice"
        );

        // 3. Partial credit that never lifts the balance above €0 keeps the
        //    recorded running-out time unchanged.
        adjust("deeper-deficit", -4 * NANO_EUR_PER_EURO).await;
        adjust("partial-credit", 2 * NANO_EUR_PER_EURO).await;
        assert_eq!(balance(&pool, &fixture).await, -3 * NANO_EUR_PER_EURO);
        assert_eq!(
            re_exhausted_at_for_org(&pool, &org, second_drop_at)
                .await
                .unwrap(),
            None
        );
        assert!(!organizations_due(&pool).await.unwrap().contains(&org));
        assert_eq!(
            settle_organization(&pool, &stripe, CreditEnforcement::On, &org, false)
                .await
                .unwrap(),
            Settlement::Exhausted
        );
        assert_eq!(exhausted_at().await, Some(second_drop_at));

        // 4. Credit returning above €0 right before draw_organization draws
        //    usage back below €0 clears the stale mark before debiting, so
        //    the next settlement records a fresh timestamp.
        adjust("fund-before-draw", 3_050_000_000).await;
        assert_eq!(balance(&pool, &fixture).await, 50_000_000);
        session(&pool, &fixture, "drain", "2 hours", Some("1 hour")).await;
        let drawn = draw_organization(&pool, &org).await.unwrap();
        assert_eq!(drawn, 61_000_000);
        assert!(balance(&pool, &fixture).await < 0);
        assert_eq!(
            exhausted_at().await,
            None,
            "draw_organization must clear stale credit_exhausted_at while funded before debiting"
        );
        assert!(organizations_due(&pool).await.unwrap().contains(&org));
        assert_eq!(
            settle_organization(&pool, &stripe, CreditEnforcement::On, &org, false)
                .await
                .unwrap(),
            Settlement::Exhausted
        );
        let third_exhausted_at = exhausted_at().await.expect("third exhaustion recorded");
        assert!(third_exhausted_at > second_drop_at);

        sqlx::query("DELETE FROM billing_events WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        cleanup(&pool, fixture).await;
    }

    #[tokio::test]
    async fn db_credit_stop_notice_emails_every_enabled_member_once_per_spell() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        let org = fixture.organization_id.clone();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let member_id = format!("user_credit_member_{suffix}");
        let disabled_id = format!("user_credit_disabled_{suffix}");
        let owner_email = format!("owner-{suffix}@example.test");
        let member_email = format!("member-{suffix}@example.test");
        let disabled_email = format!("disabled-{suffix}@example.test");

        sqlx::query("UPDATE users SET email = $2, enabled = true WHERE id = $1")
            .bind(&fixture.user_id)
            .bind(&owner_email)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, email, enabled) VALUES ($1, $2, true)")
            .bind(&member_id)
            .bind(&member_email)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO users (id, email, enabled) VALUES ($1, $2, false)")
            .bind(&disabled_id)
            .bind(&disabled_email)
            .execute(&pool)
            .await
            .unwrap();
        for (user_id, role) in [
            (fixture.user_id.as_str(), "owner"),
            (member_id.as_str(), "member"),
            (disabled_id.as_str(), "member"),
        ] {
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role) \
                 VALUES (gen_random_uuid()::text, $1, $2, $3)",
            )
            .bind(&org)
            .bind(user_id)
            .bind(role)
            .execute(&pool)
            .await
            .unwrap();
        }

        // Exhausted 25 hours ago, but no Sandbox has been stopped for credit yet.
        sqlx::query(
            "UPDATE organizations SET credit_exhausted_at = now() - interval '25 hours' \
             WHERE id = $1",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        record_notice(&pool, &org, EXHAUSTED_NOTICE).await.unwrap();
        assert!(
            !credit_notices_due(&pool)
                .await
                .unwrap()
                .contains(&CreditNotice::Stopped {
                    organization_id: org.clone(),
                }),
            "no credit-stop notice before a Sandbox is actually stopped for credit"
        );

        // Once the reconciler marks a Sandbox stopped for credit in this spell,
        // the credit-stop notice becomes due and emails every enabled member.
        let env_id = format!("env_credit_stop_{suffix}");
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, preset_id, state, \
             desired_state, stop_reason, state_changed_at, project_spec) \
             VALUES ($1, $2, $3, 'sandbox', $2, 'stopped', 'stopped', 'credit', now(), '{}'::jsonb)",
        )
        .bind(&env_id)
        .bind(&org)
        .bind(&fixture.user_id)
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            credit_notices_due(&pool)
                .await
                .unwrap()
                .contains(&CreditNotice::Stopped {
                    organization_id: org.clone(),
                }),
            "credit-stop notice must be due after a Sandbox is stopped for credit"
        );

        let (email, outbox) = crate::email::EmailClient::recording();
        send_credit_notices(&pool, &email, CreditEnforcement::On)
            .await
            .unwrap();
        let mut sent_to: Vec<String> = outbox
            .sent()
            .into_iter()
            .filter(|m| m.subject.contains("Sandboxes were stopped"))
            .map(|m| m.to)
            .collect();
        sent_to.sort();
        let mut expected = vec![owner_email.clone(), member_email.clone()];
        expected.sort();
        assert_eq!(
            sent_to, expected,
            "every enabled member (owner + member), and never disabled members, must receive the credit-stop email"
        );

        // Already sent for this spell: not due again.
        assert!(
            !credit_notices_due(&pool)
                .await
                .unwrap()
                .contains(&CreditNotice::Stopped {
                    organization_id: org.clone(),
                }),
            "credit-stop notice must be sent only once per exhaustion spell"
        );

        // A later exhaustion spell does not trigger from the older spell's stopped Sandbox.
        sqlx::query(
            "UPDATE environments SET state_changed_at = now() - interval '2 hours' WHERE id = $1",
        )
        .bind(&env_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE organizations SET credit_exhausted_at = now() WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !credit_notices_due(&pool)
                .await
                .unwrap()
                .contains(&CreditNotice::Stopped {
                    organization_id: org.clone(),
                }),
            "a prior spell's stopped Sandbox must not trigger a new spell's credit-stop notice"
        );

        for table in ["org_members", "billing_events"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE org_id = $1"
            )))
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        }
        for user_id in [&member_id, &disabled_id] {
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .unwrap();
        }
        cleanup(&pool, fixture).await;
    }

    #[test]
    fn snapshot_storage_usage_prices_exact_gib_hours_and_discounts_cleanly() {
        let gib = 1_i64 << 30;
        let rate = 120_000;
        assert_eq!(
            snapshot_storage_usage_nano_eur(
                rate,
                &[SnapshotWindow {
                    size_bytes: 20 * gib,
                    microseconds: HOUR,
                }]
            ),
            20 * rate
        );
        // Two half-hour windows sum before rounding down once.
        let half_hour = HOUR / 2;
        assert_eq!(
            snapshot_storage_usage_nano_eur(
                101,
                &[
                    SnapshotWindow {
                        size_bytes: gib,
                        microseconds: half_hour,
                    },
                    SnapshotWindow {
                        size_bytes: gib,
                        microseconds: half_hour,
                    },
                ]
            ),
            101
        );
        // Zero/negative inputs never produce a negative charge.
        assert_eq!(
            snapshot_storage_usage_nano_eur(
                0,
                &[SnapshotWindow {
                    size_bytes: gib,
                    microseconds: HOUR
                }]
            ),
            0
        );
        assert_eq!(
            snapshot_storage_usage_nano_eur(
                -rate,
                &[SnapshotWindow {
                    size_bytes: gib,
                    microseconds: HOUR
                }]
            ),
            0
        );
        assert_eq!(
            snapshot_storage_usage_nano_eur(
                rate,
                &[SnapshotWindow {
                    size_bytes: -gib,
                    microseconds: HOUR
                }]
            ),
            0
        );
        assert_eq!(
            snapshot_storage_usage_nano_eur(
                rate,
                &[SnapshotWindow {
                    size_bytes: gib,
                    microseconds: -HOUR
                }]
            ),
            0
        );
        assert_eq!(snapshot_storage_usage_nano_eur(rate, &[]), 0);

        let discounted = Rates {
            snapshot_storage_per_gib_hour: 200_000,
            ..REGULAR
        }
        .with_discount_bps(3_000);
        assert_eq!(discounted.snapshot_storage_per_gib_hour, 140_000);
    }

    #[test]
    fn snapshot_storage_free_allowance_waives_first_10_gib_and_bills_overage() {
        let gib = 1_i64 << 30;
        // $0.08/GiB-month at 730 hours/month.
        let rate = 109_589;

        // 10 GiB single snapshot or two 5 GiB snapshots are completely free.
        assert_eq!(
            snapshot_storage_usage_with_free_allowance_nano_eur(
                rate,
                SNAPSHOT_STORAGE_FREE_BYTES,
                &[SnapshotInterval {
                    size_bytes: 10 * gib,
                    from_micros: 0,
                    to_micros: HOUR,
                }]
            ),
            0
        );
        assert_eq!(
            snapshot_storage_usage_with_free_allowance_nano_eur(
                rate,
                SNAPSHOT_STORAGE_FREE_BYTES,
                &[
                    SnapshotInterval {
                        size_bytes: 5 * gib,
                        from_micros: 0,
                        to_micros: HOUR,
                    },
                    SnapshotInterval {
                        size_bytes: 5 * gib,
                        from_micros: 0,
                        to_micros: HOUR,
                    },
                ]
            ),
            0
        );

        // 20 GiB for 1 hour bills only the 10 GiB above the free allowance.
        assert_eq!(
            snapshot_storage_usage_with_free_allowance_nano_eur(
                rate,
                SNAPSHOT_STORAGE_FREE_BYTES,
                &[SnapshotInterval {
                    size_bytes: 20 * gib,
                    from_micros: 0,
                    to_micros: HOUR,
                }]
            ),
            10 * rate
        );

        // Staggered overlap: 8 GiB for [0, 1h] + 6 GiB added at 30m -> [0, 30m] is 8 GiB (free),
        // [30m, 1h] is 14 GiB (4 GiB billable for 0.5h = 2 GiB-hours).
        let half_hour = HOUR / 2;
        assert_eq!(
            snapshot_storage_usage_with_free_allowance_nano_eur(
                rate,
                SNAPSHOT_STORAGE_FREE_BYTES,
                &[
                    SnapshotInterval {
                        size_bytes: 8 * gib,
                        from_micros: 0,
                        to_micros: HOUR,
                    },
                    SnapshotInterval {
                        size_bytes: 6 * gib,
                        from_micros: half_hour,
                        to_micros: HOUR,
                    },
                ]
            ),
            2 * rate
        );

        // 11 GiB for a full 730-hour month bills 1 GiB-month = ~$0.08 ($0.07999997).
        assert_eq!(
            snapshot_storage_usage_with_free_allowance_nano_eur(
                rate,
                SNAPSHOT_STORAGE_FREE_BYTES,
                &[SnapshotInterval {
                    size_bytes: 11 * gib,
                    from_micros: 0,
                    to_micros: 730 * HOUR,
                }]
            ),
            79_999_970
        );
    }

    #[test]
    fn four_tier_hourly_pricing_matches_rate_schedule() {
        let regular = Rates {
            cpu_per_vcpu_hour: 10_000_000,
            gvisor_cpu_per_vcpu_hour: 5_000_000,
            reserved_cpu_per_vcpu_hour: 35_000_000,
            confidential_cpu_per_vcpu_hour: 55_000_000,
            memory_per_gib_hour: 5_000_000,
            disk_per_gib_hour: 100_000,
            parked_storage_per_gib_hour: 0,
            snapshot_storage_per_gib_hour: 0,
            gvisor_compute_multiplier_bps: GVISOR_COMPUTE_MULTIPLIER_BPS,
        };
        let hour = |cpu_millicores: i32, runtime_tier: RuntimeTier| {
            usage_nano_eur(
                regular,
                &[SessionWindow {
                    cpu_millicores,
                    memory_mib: 8 * 1024,
                    disk_gib: 120,
                    microseconds: 3_600_000_000,
                    paused: false,
                    compute_multiplier_bps: BASIS_POINTS_FULL,
                    runtime_tier,
                }],
            )
        };
        // 2 vCPU / 8 GiB / 120 GiB
        assert_eq!(hour(2_000, RuntimeTier::Gvisor), 62_000_000);
        assert_eq!(hour(2_000, RuntimeTier::Standard), 72_000_000);
        assert_eq!(hour(2_000, RuntimeTier::Reserved), 122_000_000);
        assert_eq!(hour(2_000, RuntimeTier::Confidential), 162_000_000);
        // 4 vCPU / 8 GiB / 120 GiB
        assert_eq!(hour(4_000, RuntimeTier::Gvisor), 72_000_000);
        assert_eq!(hour(4_000, RuntimeTier::Standard), 92_000_000);
        assert_eq!(hour(4_000, RuntimeTier::Reserved), 192_000_000);
        assert_eq!(hour(4_000, RuntimeTier::Confidential), 272_000_000);
    }

    #[test]
    fn runtime_tier_all_round_trips_closed_label_set() {
        assert_eq!(
            RuntimeTier::ALL
                .iter()
                .map(|tier| tier.as_str())
                .collect::<Vec<_>>(),
            vec!["standard", "gvisor", "reserved", "confidential"]
        );
        for tier in RuntimeTier::ALL {
            assert_eq!(RuntimeTier::parse(tier.as_str()), tier);
        }
    }

    #[test]
    fn record_draw_metrics_tracks_billed_seconds_and_drawn_nano_eur_by_tier() {
        expose_metrics();
        let regular = Rates {
            cpu_per_vcpu_hour: 10_000_000,
            gvisor_cpu_per_vcpu_hour: 5_000_000,
            reserved_cpu_per_vcpu_hour: 35_000_000,
            confidential_cpu_per_vcpu_hour: 55_000_000,
            memory_per_gib_hour: 5_000_000,
            disk_per_gib_hour: 100_000,
            parked_storage_per_gib_hour: 50_000,
            snapshot_storage_per_gib_hour: 50_000,
            gvisor_compute_multiplier_bps: GVISOR_COMPUTE_MULTIPLIER_BPS,
        };
        let gvisor_secs_before = billed_sandbox_seconds_metric()
            .with_label_values(&["gvisor"])
            .get();
        let gvisor_eur_before = usage_drawn_nano_eur_metric()
            .with_label_values(&["gvisor"])
            .get();
        let standard_secs_before = billed_sandbox_seconds_metric()
            .with_label_values(&["standard"])
            .get();
        let standard_eur_before = usage_drawn_nano_eur_metric()
            .with_label_values(&["standard"])
            .get();

        let windows = [
            SessionWindow {
                cpu_millicores: 2_000,
                memory_mib: 8 * 1024,
                disk_gib: 120,
                microseconds: 3_600_000_000,
                paused: false,
                compute_multiplier_bps: BASIS_POINTS_FULL,
                runtime_tier: RuntimeTier::Gvisor,
            },
            SessionWindow {
                cpu_millicores: 2_000,
                memory_mib: 8 * 1024,
                disk_gib: 120,
                microseconds: 1_800_000_000,
                paused: true,
                compute_multiplier_bps: BASIS_POINTS_FULL,
                runtime_tier: RuntimeTier::Standard,
            },
        ];

        record_draw_metrics(regular, "regular", &windows);

        let gvisor_secs_delta = billed_sandbox_seconds_metric()
            .with_label_values(&["gvisor"])
            .get()
            - gvisor_secs_before;
        let gvisor_eur_delta = usage_drawn_nano_eur_metric()
            .with_label_values(&["gvisor"])
            .get()
            - gvisor_eur_before;
        let standard_secs_delta = billed_sandbox_seconds_metric()
            .with_label_values(&["standard"])
            .get()
            - standard_secs_before;
        let standard_eur_delta = usage_drawn_nano_eur_metric()
            .with_label_values(&["standard"])
            .get()
            - standard_eur_before;

        assert!((gvisor_secs_delta - 3600.0).abs() < 1e-6);
        assert_eq!(gvisor_eur_delta, 62_000_000);
        // Paused standard windows contribute parked storage charge but 0 running seconds.
        assert!((standard_secs_delta - 0.0).abs() < 1e-6);
        assert_eq!(standard_eur_delta, 3_000_000);

        // Unlimited card still records running seconds, never drawn nano-EUR.
        let gvisor_secs_mid = billed_sandbox_seconds_metric()
            .with_label_values(&["gvisor"])
            .get();
        let gvisor_eur_mid = usage_drawn_nano_eur_metric()
            .with_label_values(&["gvisor"])
            .get();
        record_draw_metrics(regular, UNLIMITED_RATE_CARD, &windows[..1]);
        assert!(
            (billed_sandbox_seconds_metric()
                .with_label_values(&["gvisor"])
                .get()
                - gvisor_secs_mid
                - 3600.0)
                .abs()
                < 1e-6
        );
        assert_eq!(
            usage_drawn_nano_eur_metric()
                .with_label_values(&["gvisor"])
                .get(),
            gvisor_eur_mid
        );
    }

    #[test]
    fn per_environment_usage_and_spend_ceiling_threshold_enforcement() {
        let rates = Rates {
            cpu_per_vcpu_hour: 40_000_000,
            gvisor_cpu_per_vcpu_hour: 20_000_000,
            reserved_cpu_per_vcpu_hour: 80_000_000,
            confidential_cpu_per_vcpu_hour: 80_000_000,
            memory_per_gib_hour: 10_000_000,
            disk_per_gib_hour: 100_000,
            parked_storage_per_gib_hour: 0,
            snapshot_storage_per_gib_hour: 109_589,
            gvisor_compute_multiplier_bps: GVISOR_COMPUTE_MULTIPLIER_BPS,
        };
        let running = SessionWindow {
            cpu_millicores: 2_000,
            memory_mib: 4_096,
            disk_gib: 100,
            microseconds: 3_600_000_000, // 1 hour
            paused: false,
            compute_multiplier_bps: BASIS_POINTS_FULL,
            runtime_tier: RuntimeTier::Standard,
        };
        let paused = SessionWindow {
            paused: true,
            ..running
        };
        let per_env = per_environment_usage_nano_usd(
            rates,
            "regular",
            &[("env_b", running), ("env_a", running), ("env_a", paused)],
        );
        // 2 vCPU * 40M + 4 GiB * 10M + 100 GiB * 100k = 130_000_000 nano-USD;
        // paused disk is $0 (parked_storage_per_gib_hour == 0).
        assert_eq!(
            per_env,
            vec![
                ("env_a".to_owned(), 130_000_000),
                ("env_b".to_owned(), 130_000_000),
            ]
        );
        assert!(
            per_environment_usage_nano_usd(rates, UNLIMITED_RATE_CARD, &[("env_a", running)])
                .is_empty()
        );

        assert!(!spend_ceiling_exceeded(130_000_000, None));
        assert!(!spend_ceiling_exceeded(130_000_000, Some(0)));
        assert!(!spend_ceiling_exceeded(129_999_999, Some(130_000_000)));
        assert!(spend_ceiling_exceeded(130_000_000, Some(130_000_000)));
        assert!(spend_ceiling_exceeded(130_000_001, Some(130_000_000)));
    }

    #[tokio::test]
    async fn db_spend_ceiling_marks_budget_exceeded_and_emits_audit_event_once() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user = format!("user_budget_{suffix}");
        let org = format!("org_budget_{suffix}");
        let env_id = format!("env_budget_{suffix}");
        let session_id = format!("sess_budget_{suffix}");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user)
            .bind(format!("{user}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, rate_card) \
             VALUES ($1, $1, $2, $3, 'regular')",
        )
        .bind(&org)
        .bind(format!("budget-{}", &suffix[..8]))
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) \
             VALUES ($1, $1, 'Preset', 'ready', '{}'::jsonb)",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, preset_id, state, \
             desired_state, project_spec, max_cost_nano_usd, budget_action) \
             VALUES ($1, $2, $3, 'sandbox', $2, 'running', 'started', '{}'::jsonb, 1000, 'stop')",
        )
        .bind(&env_id)
        .bind(&org)
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sandbox_running_sessions \
             (id, organization_id, environment_id, runtime_type, runtime_uid, runtime_name, \
              runtime_namespace, cpu_millicores, memory_mib, disk_gib, started_at, last_observed_at) \
             VALUES ($1, $2, $3, 'kubernetes', $1, $1, 'default', 2000, 4096, 120, \
                     now() - interval '10 minutes', now())",
        )
        .bind(&session_id)
        .bind(&org)
        .bind(&env_id)
        .execute(&pool)
        .await
        .unwrap();

        let drawn = draw_organization(&pool, &org).await.unwrap();
        assert!(drawn > 1000, "expected drawn > 1000, got {drawn}");

        let (cum_cost, exceeded_at): (i64, Option<OffsetDateTime>) = sqlx::query_as(
            "SELECT cumulative_cost_nano_usd, budget_exceeded_at FROM environments WHERE id = $1",
        )
        .bind(&env_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(cum_cost >= 1000);
        assert!(exceeded_at.is_some());

        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs \
             WHERE action = 'budget_exceeded' AND metadata->>'environment_id' = $1",
        )
        .bind(&env_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 1);

        // Second metering tick must not emit a duplicate audit event.
        sqlx::query(
            "UPDATE sandbox_running_sessions SET last_observed_at = now() + interval '1 minute' WHERE id = $1",
        )
        .bind(&session_id)
        .execute(&pool)
        .await
        .unwrap();
        let _ = draw_organization(&pool, &org).await.unwrap();
        let audit_count_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs \
             WHERE action = 'budget_exceeded' AND metadata->>'environment_id' = $1",
        )
        .bind(&env_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit_count_after, 1);

        sqlx::query("DELETE FROM audit_logs WHERE metadata->>'environment_id' = $1")
            .bind(&env_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&user)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn db_spend_ceiling_enforced_even_when_no_running_sessions_due() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user = format!("user_budget_idle_{suffix}");
        let org = format!("org_budget_idle_{suffix}");
        let env_id = format!("env_budget_idle_{suffix}");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user)
            .bind(format!("{user}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, rate_card) \
             VALUES ($1, $1, $2, $3, 'regular')",
        )
        .bind(&org)
        .bind(format!("budget-idle-{}", &suffix[..8]))
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) \
             VALUES ($1, $1, 'Preset', 'ready', '{}'::jsonb)",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, preset_id, state, \
             desired_state, project_spec, max_cost_nano_usd, cumulative_cost_nano_usd, budget_action) \
             VALUES ($1, $2, $3, 'sandbox', $2, 'running', 'started', '{}'::jsonb, 1000, 1000, 'stop')",
        )
        .bind(&env_id)
        .bind(&org)
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();

        let drawn = draw_organization(&pool, &org).await.unwrap();
        assert_eq!(drawn, 0);

        let exceeded_at: Option<OffsetDateTime> =
            sqlx::query_scalar("SELECT budget_exceeded_at FROM environments WHERE id = $1")
                .bind(&env_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            exceeded_at.is_some(),
            "spend ceiling must be stamped even when no running sessions are due"
        );

        sqlx::query("DELETE FROM audit_logs WHERE metadata->>'environment_id' = $1")
            .bind(&env_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&user)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn db_draw_organization_locks_environments_before_sessions_preventing_destroy_deadlock() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let org = format!("synthetic-deadlock-org-{suffix}");
        let user = format!("synthetic-deadlock-user-{suffix}");
        let env_id = format!("synthetic-deadlock-env-{suffix}");
        let session_id = format!("synthetic-deadlock-sess-{suffix}");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user)
            .bind(format!("{user}@example.invalid"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, rate_card) \
             VALUES ($1, 'Deadlock Org', $2, $3, 'regular')",
        )
        .bind(&org)
        .bind(format!("deadlock-{}", &suffix[..8]))
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) \
             VALUES ($1, $1, 'Preset', 'ready', '{}'::jsonb)",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, preset_id, state, \
             desired_state, project_spec) \
             VALUES ($1, $2, $3, 'sandbox', $2, 'running', 'started', '{}'::jsonb)",
        )
        .bind(&env_id)
        .bind(&org)
        .bind(&user)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sandbox_running_sessions \
             (id, organization_id, environment_id, runtime_type, runtime_uid, runtime_name, \
              runtime_namespace, cpu_millicores, memory_mib, disk_gib, started_at, last_observed_at) \
             VALUES ($1, $2, $3, 'kubernetes', $1, $1, 'default', 2000, 4096, 120, \
                     now() - interval '10 minutes', now())",
        )
        .bind(&session_id)
        .bind(&org)
        .bind(&env_id)
        .execute(&pool)
        .await
        .unwrap();

        // Hold the exact `environments` lock that `request_destroy_inner` takes
        // first, then start `draw_organization` concurrently. Because
        // `draw_organization` must lock `environments` before
        // `sandbox_running_sessions`, it blocks on `environments` while this
        // transaction updates `sandbox_running_sessions` and commits — never
        // deadlocking with Postgres 40P01.
        let mut destroy_tx = pool.begin().await.unwrap();
        let locked_env: String = sqlx::query_scalar(
            "SELECT id FROM environments WHERE id = $1 AND NOT protected FOR NO KEY UPDATE",
        )
        .bind(&env_id)
        .fetch_one(&mut *destroy_tx)
        .await
        .unwrap();
        assert_eq!(locked_env, env_id);

        let draw_pool = pool.clone();
        let draw_org = org.clone();
        let draw_task = tokio::spawn(async move { draw_organization(&draw_pool, &draw_org).await });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            sqlx::query(
                r#"UPDATE sandbox_running_sessions
                      SET ended_at = COALESCE(ended_at, last_observed_at),
                          end_reason = COALESCE(end_reason, 'environment_destroyed'),
                          updated_at = NOW()
                    WHERE environment_id = $1
                      AND ended_at IS NULL"#,
            )
            .bind(&env_id)
            .execute(&mut *destroy_tx),
        )
        .await
        .expect("destroy session close must not block on draw_organization")
        .expect("destroy session close must not 40P01 deadlock");
        destroy_tx.commit().await.unwrap();

        let drawn = tokio::time::timeout(std::time::Duration::from_secs(5), draw_task)
            .await
            .expect("draw_organization must finish once destroy commits")
            .expect("draw_organization task must not panic")
            .expect("draw_organization must not fail with 40P01 deadlock");
        assert!(drawn > 0);

        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&user)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[test]
    fn settlement_deferred_never_defers_negative_balance_with_pending_plan() {
        let base = OrganizationSettlementState {
            rate_card: "regular".to_owned(),
            balance_nano_eur: -1_000_000,
            has_balance_row: true,
            allowance_remaining_nano_usd: 0,
            has_active_allowance_row: false,
            auto_top_up_enabled: true,
            auto_top_up_cents: 2_000,
            stripe_customer_id: Some("cus_test".to_owned()),
            credit_exhausted_at: None,
            cloud_activation_pending: false,
            pending_plan: Some("payg".to_owned()),
            billing_plan: "payg".to_owned(),
            billing_status: "active".to_owned(),
            subscription_status: None,
        };
        assert!(
            !settlement_deferred(&base, false),
            "activated org with negative balance must not defer settlement when pending_plan is set"
        );
        assert!(
            !settlement_deferred(&base, true),
            "activated org with negative balance must not defer settlement after new card"
        );

        let zero_balance_during_activation = OrganizationSettlementState {
            balance_nano_eur: 0,
            pending_plan: Some("pro".to_owned()),
            ..base
        };
        assert!(
            settlement_deferred(&zero_balance_during_activation, false),
            "activated org at $0 balance with pending_plan still defers during activation window"
        );
    }

    #[tokio::test]
    async fn db_settle_organization_marks_exhausted_for_activated_org_with_negative_balance_and_pending_plan()
     {
        let Some(pool) = test_pool().await else {
            return;
        };
        let fixture = seed(&pool, "regular").await;
        let org = fixture.organization_id.clone();

        // Simulate an activated org with negative balance and a stale pending_plan.
        sqlx::query(
            "UPDATE organizations \
                SET cloud_activated_at = now(), \
                    pending_plan = 'payg', \
                    billing_plan = 'payg', \
                    billing_status = 'active', \
                    credit_exhausted_at = NULL \
              WHERE id = $1",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'adjustment', $2, 'neg-pending-plan-test', 'test', 'seed')",
        )
        .bind(&org)
        .bind(-5 * NANO_EUR_PER_EURO)
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            organizations_due(&pool).await.unwrap().contains(&org),
            "activated org with negative balance must remain due even if pending_plan is set"
        );

        let stripe = crate::stripe_client::StripeHandle::from_env();
        let outcome = settle_organization(&pool, &stripe, CreditEnforcement::On, &org, false)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            Settlement::Exhausted,
            "activated org with negative balance and no auto-top-up card must be marked exhausted"
        );
        assert!(
            exhausted(&pool, &fixture).await,
            "credit_exhausted_at must be set so 24-hour exhaustion shutdown triggers"
        );

        cleanup(&pool, fixture).await;
    }
}
