//! Short-TTL, bounded, positive-only cache of verified local `MetalDriver`
//! claim state (`VmRecord` + inline interception decision) (#8109).
//!
//! Security invariants:
//! - Populated ONLY from `claim_with_details` (after exact `vm_id`,
//!   `claim_uid`, `environment_id`, and `organization_id` verification) or from
//!   a live `cw-metal-worker` `POST /v1/attest` / `GET /v1/vms/{vm_id}`
//!   response whose `vm_id` matches the requested VM.
//! - Only settled `VmPhase::Running` VMs with non-empty `pod_uid`, `node_name`,
//!   and non-unspecified `virtual_ip` are cached; `Creating`, `Paused`,
//!   `Migrating`, `Stopped`, `Fenced`, `Terminated`, and missing VMs are never
//!   cached.
//! - Every entry has a bounded capacity (`MAX_VERIFIED_CLAIM_ENTRIES`) and
//!   short TTL (`VERIFIED_CLAIM_TTL`).
//! - `attested_pod_live` always bypasses the cache and reconciles live state.
//! - Explicit invalidation on teardown, stop/suspend/resume, migration,
//!   quarantine, resize/replace, and admission refusal immediately evicts the
//!   cached entry so revoked or replaced VMs fail closed.

use std::collections::HashMap;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_types::types::{
    AttestRequest, AttestResponse, AttestTokenKind, VmPhase, VmRecord,
};
use codewire_server_core::pod_identity::VerifiedPodIdentity;

use super::MetalDriver;
use super::MetalTraceExt as _;
use crate::runtime::{MemberFacts, Placement};

/// Short TTL for verified local `metal-v2` claim state entries, matching
/// `POD_METADATA_CACHE_TTL` in the Kubernetes attestation cache.
pub(super) const VERIFIED_CLAIM_TTL: Duration = Duration::from_secs(12);
/// Strict upper bound on cached `metal-v2` claim entries (`O(1)` memory).
pub(super) const MAX_VERIFIED_CLAIM_ENTRIES: usize = 2048;

#[derive(Clone, Debug)]
struct VerifiedClaimEntry {
    record: VmRecord,
    /// Interception decision from the control-plane `SignedInlineBinding` when
    /// this VM was claimed with `inline_bound == true`.
    inline_interception: Option<bool>,
    cached_until: Instant,
}

#[derive(Default)]
pub(super) struct VerifiedClaimCache {
    entries: HashMap<String, VerifiedClaimEntry>,
}

fn is_cacheable_record(record: &VmRecord) -> bool {
    record.phase == VmPhase::Running
        && !record.vm_id.is_empty()
        && !record.pod_uid().is_empty()
        && !record.node_name.is_empty()
        && !record.virtual_ip.is_unspecified()
}

impl VerifiedClaimCache {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub(super) fn get(&mut self, vm_id: &str, now: Instant) -> Option<(VmRecord, Option<bool>)> {
        let expired = self
            .entries
            .get(vm_id)
            .is_some_and(|entry| entry.cached_until <= now);
        if expired {
            self.entries.remove(vm_id);
            return None;
        }
        self.entries
            .get(vm_id)
            .map(|entry| (entry.record.clone(), entry.inline_interception))
    }

    pub(super) fn get_by_environment(
        &mut self,
        environment_id: &str,
        now: Instant,
    ) -> Option<VmRecord> {
        let mut expired_key = None;
        let mut found = None;
        for (vm_id, entry) in &self.entries {
            if entry.record.environment_id == environment_id {
                if entry.cached_until <= now {
                    expired_key = Some(vm_id.clone());
                } else {
                    found = Some(entry.record.clone());
                }
                break;
            }
        }
        if let Some(key) = expired_key {
            self.entries.remove(&key);
        }
        found
    }

    /// Inserts or refreshes a verified `VmRecord`. Returns the effective
    /// `inline_interception` decision stored for the VM (preserving a prior
    /// claim-time decision only when `pod_uid` and `claim_uid` still match).
    pub(super) fn insert(
        &mut self,
        record: VmRecord,
        inline_interception: Option<bool>,
        now: Instant,
    ) -> Option<bool> {
        if !is_cacheable_record(&record) {
            self.entries.remove(&record.vm_id);
            return None;
        }
        let effective_inline = match inline_interception {
            Some(decided) => Some(decided),
            None => self.entries.get(&record.vm_id).and_then(|existing| {
                (existing.cached_until > now
                    && existing.record.pod_uid() == record.pod_uid()
                    && existing.record.claim_uid == record.claim_uid)
                    .then_some(existing.inline_interception)
                    .flatten()
            }),
        };
        if !self.entries.contains_key(&record.vm_id)
            && self.entries.len() >= MAX_VERIFIED_CLAIM_ENTRIES
        {
            self.entries.retain(|_, entry| entry.cached_until > now);
            if self.entries.len() >= MAX_VERIFIED_CLAIM_ENTRIES
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.cached_until)
                    .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(
            record.vm_id.clone(),
            VerifiedClaimEntry {
                record,
                inline_interception: effective_inline,
                cached_until: now + VERIFIED_CLAIM_TTL,
            },
        );
        effective_inline
    }

    pub(super) fn invalidate_vm(&mut self, vm_id: &str) {
        self.entries.remove(vm_id);
    }

    pub(super) fn invalidate_pod_uid(&mut self, pod_uid: &str) {
        self.entries.retain(|_, entry| {
            entry.record.pod_uid() != pod_uid && entry.record.claim_uid != pod_uid
        });
    }

    pub(super) fn invalidate_environment(&mut self, environment_id: &str) {
        self.entries
            .retain(|_, entry| entry.record.environment_id != environment_id);
    }
}

impl MetalDriver {
    /// Records verified local claim state after `POST /v1/vms` only when the
    /// returned `VmRecord` exactly matches the expected VM ID, claim UID,
    /// environment ID, and organization ID. Evicts and refuses to cache on any
    /// mismatch (strictly fail-closed).
    pub(super) fn record_verified_claim(
        &self,
        record: &VmRecord,
        expected_vm_id: &str,
        expected_claim_uid: &str,
        expected_env_id: &str,
        expected_org_id: &str,
        inline_interception: Option<bool>,
    ) {
        let matches = record.vm_id == expected_vm_id
            && record.claim_uid == expected_claim_uid
            && record.environment_id == expected_env_id
            && record.organization_id == expected_org_id
            && is_cacheable_record(record);
        let mut guard = self
            .verified_claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !matches {
            guard.invalidate_vm(expected_vm_id);
            return;
        }
        guard.insert(record.clone(), inline_interception, Instant::now());
    }

    pub(super) fn invalidate_verified_claim(&self, vm_id: &str) {
        self.verified_claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invalidate_vm(vm_id);
    }

    pub(super) fn invalidate_verified_pod_uid(&self, pod_uid: &str) {
        self.verified_claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invalidate_pod_uid(pod_uid);
    }

    pub(super) fn invalidate_verified_environment(&self, environment_id: &str) {
        self.verified_claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invalidate_environment(environment_id);
    }

    pub(super) fn update_verified_claim_from_live(&self, record: &VmRecord) -> Option<bool> {
        let record_inline = record
            .inline_bound
            .then_some(record.inline_interception)
            .flatten();
        self.verified_claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(record.clone(), record_inline, Instant::now())
    }

    pub(super) fn authoritative_epoch_for(&self, vm_id: &str) -> Option<u64> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let committed = self
            .committed_epochs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id, now);
        let overlay_epoch = self
            .overlay
            .lookup_by_vm(vm_id)
            .map(|entry| entry.active_epoch);
        match (committed, overlay_epoch) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub(super) fn record_committed_epoch(&self, vm_id: &str, epoch: u64) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        self.committed_epochs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(vm_id.to_owned(), epoch, now);
    }

    fn verify_record_epoch(&self, vm_id: &str, record: &VmRecord) -> anyhow::Result<()> {
        if matches!(record.phase, VmPhase::Fenced | VmPhase::Terminated) {
            bail!(
                "metal VM {vm_id} is in phase {} and cannot be attested",
                record.phase.as_str()
            );
        }
        if let Some(auth_epoch) = self.authoritative_epoch_for(vm_id)
            && record.migration_epoch < auth_epoch
        {
            bail!(
                "stale migration_epoch {} for metal VM {vm_id} (authoritative epoch is {auth_epoch})",
                record.migration_epoch
            );
        }
        if let Some(route) = self.overlay.lookup_by_vm(vm_id)
            && (record.migration_epoch < route.active_epoch || record.node_name != route.owner_node)
        {
            bail!(
                "metal VM {vm_id} on node {:?} (epoch {}) does not match authoritative overlay owner {:?} (epoch {})",
                record.node_name,
                record.migration_epoch,
                route.owner_node,
                route.active_epoch
            );
        }
        Ok(())
    }

    pub(super) fn lookup_verified_claim(&self, vm_id: &str) -> Option<(VmRecord, Option<bool>)> {
        let found = self
            .verified_claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id, Instant::now())?;
        if self.verify_record_epoch(vm_id, &found.0).is_err() {
            self.invalidate_verified_claim(vm_id);
            return None;
        }
        Some(found)
    }

    async fn post_attest_on(
        &self,
        node_name: &str,
        vm_id: &str,
        token: &str,
        token_kind: AttestTokenKind,
        presented_epoch: Option<u64>,
    ) -> anyhow::Result<Result<AttestResponse, reqwest::StatusCode>> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!("{}/v1/attest", ep.base_url.trim_end_matches('/'));
        let resp = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&AttestRequest {
                vm_id: vm_id.to_owned(),
                daemon_token: token.to_owned(),
                token_kind,
                presented_epoch,
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Ok(Err(status));
        }
        let attested: AttestResponse =
            resp.json().await.with_context(|| format!("decode {url}"))?;
        if attested.record.vm_id != vm_id {
            self.invalidate_verified_claim(vm_id);
            bail!(
                "metal worker returned mismatched vm_id {:?} for attested VM {vm_id:?}",
                attested.record.vm_id
            );
        }
        if let Err(err) = self.verify_record_epoch(vm_id, &attested.record) {
            self.invalidate_verified_claim(vm_id);
            self.forget_vm_endpoint(vm_id);
            return Err(err);
        }
        let _ = self.update_verified_claim_from_live(&attested.record);
        Ok(Ok(attested))
    }

    /// Attest a VM's scoped daemon, egress, or sandbox-api token directly
    /// against its owning `cw-metal-worker` node.
    ///
    /// Uses `placement_index` to send `POST /v1/attest` directly without a
    /// redundant pre-attest `GET /v1/vms/{vm_id}` round trip. Auth refusals
    /// (`401`/`403`) and stale-epoch refusals (`409`) fail closed immediately;
    /// only `404 Not Found` forgets the stale placement and rescans workers.
    pub(super) async fn attest_vm_token_direct(
        &self,
        vm_id: &str,
        token: &str,
        token_kind: AttestTokenKind,
    ) -> anyhow::Result<AttestResponse> {
        let presented_epoch =
            super::parse_metal_v2_token_with_epoch(token.trim()).and_then(|(_, _, epoch)| epoch);
        if let Some(presented) = presented_epoch
            && let Some(auth_epoch) = self.authoritative_epoch_for(vm_id)
            && presented < auth_epoch
        {
            self.invalidate_verified_claim(vm_id);
            bail!(
                "presented migration_epoch {presented} for metal VM {vm_id} is stale (authoritative epoch {auth_epoch})"
            );
        }
        if let Some(cached_node) = self.endpoint_for_vm(vm_id) {
            match self
                .post_attest_on(&cached_node, vm_id, token, token_kind, presented_epoch)
                .await
            {
                Ok(Ok(attested)) => return Ok(attested),
                Ok(Err(reqwest::StatusCode::NOT_FOUND)) => {
                    self.forget_vm_endpoint(vm_id);
                }
                Ok(Err(status)) => {
                    self.invalidate_verified_claim(vm_id);
                    bail!("POST /v1/attest rejected for metal VM {vm_id}: {status}");
                }
                Err(err) if self.endpoints.len() == 1 => return Err(err),
                Err(_) => {
                    self.forget_vm_endpoint(vm_id);
                }
            }
        }
        let (node_name, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        match self
            .post_attest_on(&node_name, vm_id, token, token_kind, presented_epoch)
            .await?
        {
            Ok(attested) => Ok(attested),
            Err(status) => {
                self.invalidate_verified_claim(vm_id);
                bail!("POST /v1/attest rejected for metal VM {vm_id}: {status}")
            }
        }
    }

    pub(super) async fn attested_pod_cached(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        if let Some((record, inline_interception)) = self.lookup_verified_claim(name) {
            return Ok(Some(Self::record_to_member_facts_with_inline(
                &Placement::new(namespace),
                &record,
                inline_interception,
            )));
        }
        self.attested_pod_live_impl(namespace, name).await
    }

    pub(super) async fn attested_pod_live_impl(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        let Some((_, rec)) = self.find_vm(name).await? else {
            self.invalidate_verified_claim(name);
            return Ok(None);
        };
        if matches!(
            rec.phase,
            VmPhase::Stopped | VmPhase::Fenced | VmPhase::Terminated
        ) || self.verify_record_epoch(name, &rec).is_err()
        {
            self.invalidate_verified_claim(name);
            return Ok(None);
        }
        let inline_interception = self.update_verified_claim_from_live(&rec);
        Ok(Some(Self::record_to_member_facts_with_inline(
            &Placement::new(namespace),
            &rec,
            inline_interception,
        )))
    }

    pub(super) async fn attested_member_cached(
        &self,
        identity: &VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        if let Some((record, inline_interception)) = self.lookup_verified_claim(identity.pod_name())
        {
            if record.pod_uid() == identity.pod_uid() {
                return Ok(Some(Self::record_to_member_facts_with_inline(
                    &Placement::new(identity.namespace()),
                    &record,
                    inline_interception,
                )));
            }
            // Incarnation rotated or mismatched: evict stale entry and check live.
            self.invalidate_verified_claim(identity.pod_name());
        }
        self.attested_pod_live_impl(identity.namespace(), identity.pod_name())
            .await
    }
}
