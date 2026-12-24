//! Leader-gated background loop polling `metal-v2` worker telemetry (#8552):
//!
//! 1. Evaluates correlated host-side telemetry via [`AntiAbuseScorer`] and
//!    enforces throttle/quarantine containment through `RuntimeDriver`.
//! 2. Exports host-measured VM telemetry snapshots into eligible organizations'
//!    OTLP/HTTP pipelines (`#7761`) via [`enqueue_vm_telemetry_to_org_otel`] /
//!    [`super::metal_telemetry::vm_telemetry_to_otel_metrics`].
//!
//! Strictly dormant when `MetalDriver` is not configured, fail-closed on
//! missing/ineligible OTel configuration or invalid anti-abuse policy mode,
//! and bounded in memory across both tracked VMs and cached org exporters.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use codewire_orchestration_core::runtime::metal::{
    AbusePolicyMode, AbuseScoreInput, AbuseVerdict, AntiAbuseScorer, ContainmentAction,
    DEFAULT_TELEMETRY_POLL_INTERVAL, EgressAbuseSignals, OrgTrustTier, VmTelemetrySnapshot,
};
use codewire_orchestration_core::runtime::{RuntimeDriver, RuntimeLifecycle};
use codewire_protected_store::secret_envelope::EncryptedTenantSecret;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::exporter::{
    CircuitBreakerState, OrgOtelBatcherConfig, OrgOtelExportHandle, spawn_org_otel_batcher,
};
use super::metal_telemetry::enqueue_vm_telemetry_to_org_otel;
use super::otlp_wire::OtelResourceContext;
use super::transport::OtelHttpClient;
use super::{decrypt_org_otel_header, resolve_org_otel_plan_eligibility};
use crate::worker::loops::Leadership;
use crate::worker::secrets::SecretStore;

/// Environment variable selecting the [`AntiAbuseScorer`] enforcement posture.
/// Defaults fail-closed to `observe_only`.
pub const CW_METAL_ANTI_ABUSE_MODE_ENV: &str = "CW_METAL_ANTI_ABUSE_MODE";

/// Upper bound on tracked per-VM delta state in memory.
pub const MAX_TRACKED_VMS: usize = 4_096;

/// Upper bound on live per-organization OTLP batcher handles cached by the loop.
pub const MAX_CACHED_ORG_EXPORTERS: usize = 1_024;

/// Parse [`CW_METAL_ANTI_ABUSE_MODE_ENV`] fail-closed into [`AbusePolicyMode`].
pub fn parse_abuse_policy_mode(raw: Option<&str>) -> AbusePolicyMode {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None | Some("observe_only") => AbusePolicyMode::ObserveOnly,
        Some("enforce_throttle") => AbusePolicyMode::EnforceThrottle,
        Some("enforce_full") => AbusePolicyMode::EnforceFull,
        Some(other) => {
            tracing::warn!(
                mode = %other,
                env = CW_METAL_ANTI_ABUSE_MODE_ENV,
                "unrecognized metal-v2 anti-abuse policy mode; failing closed to observe_only"
            );
            AbusePolicyMode::ObserveOnly
        }
    }
}

/// Build an [`AntiAbuseScorer`] from environment configuration.
pub fn anti_abuse_scorer_from_env() -> AntiAbuseScorer {
    let raw = std::env::var(CW_METAL_ANTI_ABUSE_MODE_ENV).ok();
    AntiAbuseScorer::with_mode(parse_abuse_policy_mode(raw.as_deref()))
}

/// Summary counters returned by one telemetry poll + score + export pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MetalTelemetryTickSummary {
    pub polled_vms: usize,
    pub scored_vms: usize,
    pub observe_alerts: usize,
    pub containment_actions: usize,
    pub otel_metrics_enqueued: usize,
}

/// Minimal runtime surface required by [`MetalTelemetryProcessor`].
#[async_trait]
pub trait MetalTelemetryRuntime: Send + Sync {
    async fn list_metal_telemetry(&self) -> anyhow::Result<Vec<VmTelemetrySnapshot>>;
    async fn evaluate_and_contain_metal_vm(
        &self,
        environment_id: &str,
        scorer: &AntiAbuseScorer,
        input: &AbuseScoreInput,
    ) -> anyhow::Result<AbuseVerdict>;
}

#[async_trait]
impl MetalTelemetryRuntime for dyn RuntimeDriver {
    async fn list_metal_telemetry(&self) -> anyhow::Result<Vec<VmTelemetrySnapshot>> {
        RuntimeLifecycle::list_metal_telemetry(self).await
    }

    async fn evaluate_and_contain_metal_vm(
        &self,
        environment_id: &str,
        scorer: &AntiAbuseScorer,
        input: &AbuseScoreInput,
    ) -> anyhow::Result<AbuseVerdict> {
        RuntimeLifecycle::evaluate_and_contain_metal_vm(self, environment_id, scorer, input).await
    }
}

/// Lookup abstraction for per-organization OTLP metrics export handles.
#[async_trait]
pub trait OrgOtelSinkProvider: Send + Sync {
    /// Return a non-blocking OTLP export handle for `org_id` when the org is
    /// eligible and has metrics export enabled; `Ok(None)` fails closed.
    async fn metrics_handle_for_org(
        &mut self,
        org_id: &str,
    ) -> anyhow::Result<Option<OrgOtelExportHandle>>;

    /// Drop cached handles for organizations no longer hosting active VMs.
    fn retain_orgs(&mut self, active_org_ids: &HashSet<String>);
}

struct TrackedVmState {
    previous: VmTelemetrySnapshot,
    sustained_high_cpu_secs: u64,
}

/// Stateful processor driving one poll/score/export tick of `metal-v2` VM telemetry.
pub struct MetalTelemetryProcessor {
    scorer: AntiAbuseScorer,
    tracked: HashMap<String, TrackedVmState>,
}

impl MetalTelemetryProcessor {
    pub fn new(scorer: AntiAbuseScorer) -> Self {
        Self {
            scorer,
            tracked: HashMap::new(),
        }
    }

    pub fn tracked_vm_count(&self) -> usize {
        self.tracked.len()
    }

    /// Poll all configured `metal-v2` worker nodes, export snapshots into
    /// eligible organizations' OTLP pipelines, and evaluate [`AntiAbuseScorer`].
    pub async fn process_tick<R: MetalTelemetryRuntime + ?Sized, S: OrgOtelSinkProvider>(
        &mut self,
        runtime: &R,
        sinks: &mut S,
    ) -> anyhow::Result<MetalTelemetryTickSummary> {
        let snapshots = runtime.list_metal_telemetry().await?;
        let mut summary = MetalTelemetryTickSummary {
            polled_vms: snapshots.len(),
            ..Default::default()
        };

        let active_vm_ids: HashSet<String> = snapshots.iter().map(|s| s.vm_id.clone()).collect();
        let active_org_ids: HashSet<String> = snapshots
            .iter()
            .filter(|s| !s.organization_id.is_empty())
            .map(|s| s.organization_id.clone())
            .collect();
        self.tracked
            .retain(|vm_id, _| active_vm_ids.contains(vm_id));
        sinks.retain_orgs(&active_org_ids);

        for snap in snapshots {
            if !snap.organization_id.is_empty() {
                match sinks.metrics_handle_for_org(&snap.organization_id).await {
                    Ok(Some(handle)) => {
                        summary.otel_metrics_enqueued = summary
                            .otel_metrics_enqueued
                            .saturating_add(enqueue_vm_telemetry_to_org_otel(&handle, &snap));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        tracing::debug!(
                            org_id = %snap.organization_id,
                            %error,
                            "skipping org OTLP export for metal-v2 VM telemetry (fail-closed)"
                        );
                    }
                }
            }

            if let Some(prev_state) = self.tracked.get_mut(&snap.vm_id) {
                let provisional = AbuseScoreInput::from_snapshots(
                    &prev_state.previous,
                    &snap,
                    prev_state.sustained_high_cpu_secs,
                    EgressAbuseSignals::default(),
                    false,
                    OrgTrustTier::Payg,
                );
                let sustained_high_cpu_secs = if provisional.cpu_utilization_ratio() >= 0.90 {
                    prev_state
                        .sustained_high_cpu_secs
                        .saturating_add(provisional.window_secs)
                } else {
                    0
                };
                let input = AbuseScoreInput::from_snapshots(
                    &prev_state.previous,
                    &snap,
                    sustained_high_cpu_secs,
                    EgressAbuseSignals::default(),
                    false,
                    OrgTrustTier::Payg,
                );
                prev_state.previous = snap.clone();
                prev_state.sustained_high_cpu_secs = sustained_high_cpu_secs;

                let verdict = self.scorer.evaluate(&input);
                summary.scored_vms = summary.scored_vms.saturating_add(1);

                match verdict.effective_action {
                    ContainmentAction::None => {}
                    ContainmentAction::ObserveAlert => {
                        summary.observe_alerts = summary.observe_alerts.saturating_add(1);
                        tracing::warn!(
                            vm_id = %snap.vm_id,
                            environment_id = %snap.environment_id,
                            organization_id = %snap.organization_id,
                            score = verdict.score,
                            reasons = ?verdict.reasons,
                            recommended = ?verdict.recommended_action,
                            "metal-v2 anti-abuse scorer alert (observe-only)"
                        );
                    }
                    ContainmentAction::Throttle { .. } if snap.throttled => {}
                    ContainmentAction::Quarantine { .. } if snap.quarantined => {}
                    ContainmentAction::Throttle { .. } | ContainmentAction::Quarantine { .. } => {
                        match runtime
                            .evaluate_and_contain_metal_vm(
                                &snap.environment_id,
                                &self.scorer,
                                &input,
                            )
                            .await
                        {
                            Ok(applied) => {
                                summary.containment_actions =
                                    summary.containment_actions.saturating_add(1);
                                tracing::warn!(
                                    vm_id = %snap.vm_id,
                                    environment_id = %snap.environment_id,
                                    organization_id = %snap.organization_id,
                                    score = applied.score,
                                    reasons = ?applied.reasons,
                                    action = ?applied.effective_action,
                                    "metal-v2 anti-abuse containment applied"
                                );
                            }
                            Err(error) => {
                                tracing::warn!(
                                    vm_id = %snap.vm_id,
                                    environment_id = %snap.environment_id,
                                    %error,
                                    "metal-v2 anti-abuse containment call failed"
                                );
                            }
                        }
                    }
                }
            } else if self.tracked.len() < MAX_TRACKED_VMS {
                self.tracked.insert(
                    snap.vm_id.clone(),
                    TrackedVmState {
                        previous: snap,
                        sustained_high_cpu_secs: 0,
                    },
                );
            }
        }

        Ok(summary)
    }
}

#[derive(Debug, sqlx::FromRow)]
struct OrgOtelMetricsConfigRow {
    slug: String,
    otel_export_enabled: bool,
    enabled: bool,
    metrics_enabled: bool,
    endpoint_url: String,
    consecutive_failures: i32,
    circuit_open_until: Option<OffsetDateTime>,
    updated_at: OffsetDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgOtelHeaderRow {
    header_name: String,
    header_name_lower: String,
    dek_id: String,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    format: i16,
}

struct CachedOrgExporter {
    updated_at: OffsetDateTime,
    handle: OrgOtelExportHandle,
}

/// Postgres + OpenBao-backed [`OrgOtelSinkProvider`] for production telemetry export.
pub struct PgOrgOtelSinkProvider {
    pool: PgPool,
    secrets: Arc<SecretStore>,
    client: OtelHttpClient,
    deployment_env: String,
    exporters: HashMap<String, CachedOrgExporter>,
}

impl PgOrgOtelSinkProvider {
    pub fn new(
        pool: PgPool,
        secrets: Arc<SecretStore>,
        client: OtelHttpClient,
        deployment_env: String,
    ) -> Self {
        Self {
            pool,
            secrets,
            client,
            deployment_env,
            exporters: HashMap::new(),
        }
    }

    async fn load_decrypted_headers(
        &self,
        org_id: &str,
    ) -> anyhow::Result<Vec<(String, Zeroizing<String>)>> {
        let rows: Vec<OrgOtelHeaderRow> = sqlx::query_as(
            r#"SELECT header_name, header_name_lower, dek_id, ciphertext, nonce, format
                 FROM org_otel_headers
                WHERE org_id = $1
                ORDER BY header_name_lower ASC"#,
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await?;

        let mut decrypted = Vec::with_capacity(rows.len());
        for row in rows {
            let dek = self.secrets.unwrap_org_dek(org_id, &row.dek_id).await?;
            let envelope = EncryptedTenantSecret {
                ciphertext: row.ciphertext,
                nonce: row.nonce,
                format: row.format,
            };
            let bytes = decrypt_org_otel_header(&dek, org_id, &row.header_name_lower, &envelope)?;
            let value = String::from_utf8(bytes.to_vec())
                .map_err(|_| anyhow::anyhow!("stored OTLP header is not valid UTF-8"))?;
            decrypted.push((row.header_name, Zeroizing::new(value)));
        }
        Ok(decrypted)
    }
}

#[async_trait]
impl OrgOtelSinkProvider for PgOrgOtelSinkProvider {
    async fn metrics_handle_for_org(
        &mut self,
        org_id: &str,
    ) -> anyhow::Result<Option<OrgOtelExportHandle>> {
        let row: Option<OrgOtelMetricsConfigRow> = sqlx::query_as(
            r#"SELECT o.slug,
                      o.otel_export_enabled,
                      c.enabled,
                      c.metrics_enabled,
                      c.endpoint_url,
                      c.consecutive_failures,
                      c.circuit_open_until,
                      c.updated_at
                 FROM organizations o
                 JOIN org_otel_configs c ON c.org_id = o.id
                WHERE o.id = $1
                  AND o.deletion_state = 'active'
                  AND o.suspended_at IS NULL"#,
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            self.exporters.remove(org_id);
            return Ok(None);
        };
        if !row.otel_export_enabled || !row.enabled || !row.metrics_enabled {
            self.exporters.remove(org_id);
            return Ok(None);
        }

        let eligibility = resolve_org_otel_plan_eligibility(&self.pool, org_id)
            .await
            .map_err(|err| anyhow::anyhow!("resolve org OTel eligibility: {err:?}"))?;
        if !eligibility.eligible {
            self.exporters.remove(org_id);
            return Ok(None);
        }

        if let Some(existing) = self.exporters.get(org_id)
            && existing.updated_at == row.updated_at
        {
            return Ok(Some(existing.handle.clone()));
        }

        if !self.exporters.contains_key(org_id) && self.exporters.len() >= MAX_CACHED_ORG_EXPORTERS
        {
            return Ok(None);
        }

        let headers = self.load_decrypted_headers(org_id).await?;
        let batcher_cfg = OrgOtelBatcherConfig::new(
            row.endpoint_url,
            headers,
            OtelResourceContext {
                org_id: org_id.to_owned(),
                org_slug: row.slug,
                deployment_env: self.deployment_env.clone(),
            },
        );
        let initial_breaker = CircuitBreakerState {
            consecutive_failures: row.consecutive_failures,
            circuit_open_until: row.circuit_open_until,
        };
        let log_org_id = org_id.to_owned();
        let handle = spawn_org_otel_batcher(
            self.client.clone(),
            batcher_cfg,
            initial_breaker,
            move |signal, outcome, breaker| {
                if !outcome.ok {
                    tracing::debug!(
                        org_id = %log_org_id,
                        ?signal,
                        http_status = outcome.http_status,
                        consecutive_failures = breaker.consecutive_failures,
                        "org OTLP metal telemetry batch delivery failed"
                    );
                }
            },
        );
        self.exporters.insert(
            org_id.to_owned(),
            CachedOrgExporter {
                updated_at: row.updated_at,
                handle: handle.clone(),
            },
        );
        Ok(Some(handle))
    }

    fn retain_orgs(&mut self, active_org_ids: &HashSet<String>) {
        self.exporters
            .retain(|org_id, _| active_org_ids.contains(org_id));
    }
}

/// Spawn the leader-gated, drain-aware `metal-v2` telemetry scoring and OTLP
/// export loop. Strictly dormant when `runtime.has_metal_driver()` is `false`.
pub fn spawn_metal_telemetry_loop(
    runtime: Arc<dyn RuntimeDriver>,
    pool: PgPool,
    secrets: Arc<SecretStore>,
    leadership: Arc<Leadership>,
    drain_token: CancellationToken,
) {
    if !runtime.has_metal_driver() {
        return;
    }

    let reserved_hosts = secrets.reserved_hosts().deployment_host_patterns();
    let client = match OtelHttpClient::new(reserved_hosts) {
        Ok(client) => client,
        Err(error) => {
            tracing::warn!(
                %error,
                "failed to initialize OTLP client for metal-v2 telemetry loop; loop disabled"
            );
            return;
        }
    };
    let deployment_env =
        std::env::var("CODEWIRE_DEPLOYMENT_ENV").unwrap_or_else(|_| "cloud".to_owned());
    let scorer = anti_abuse_scorer_from_env();
    tracing::info!(
        mode = ?scorer.mode,
        interval_secs = DEFAULT_TELEMETRY_POLL_INTERVAL.as_secs(),
        "starting leader-gated metal-v2 telemetry, anti-abuse scorer, and OTLP export loop"
    );

    tokio::spawn(async move {
        let mut processor = MetalTelemetryProcessor::new(scorer);
        let mut sinks = PgOrgOtelSinkProvider::new(pool, secrets, client, deployment_env);
        let mut interval = tokio::time::interval(DEFAULT_TELEMETRY_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = drain_token.cancelled() => break,
                _ = interval.tick() => {
                    let Some(_pass) = leadership.pass() else {
                        continue;
                    };
                    if let Err(error) = processor.process_tick(runtime.as_ref(), &mut sinks).await {
                        tracing::warn!(
                            %error,
                            "metal-v2 telemetry/anti-abuse/OTLP poll tick failed"
                        );
                    }
                }
            }
        }
    });
}

#[cfg(test)]
#[path = "metal_telemetry_loop_tests.rs"]
mod tests;
