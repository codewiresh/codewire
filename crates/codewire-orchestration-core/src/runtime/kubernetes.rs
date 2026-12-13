//! The agent-sandbox driver: each method is one call on a [`SandboxClient`]
//! for the placement's namespace, which does no I/O to build, and reads what
//! comes back into the driver's own types.

mod access;
mod attestation;
mod attestation_cache;
mod confidential_hosts;
mod evidence;
pub mod members;
mod network_policy_flight;
pub mod observation;
mod own_mode;
pub mod pools;
pub mod rendering;
mod suspension;
pub(crate) mod warm_pool_cache;
pub mod warm_pools;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use codewire_server_core::pod_identity::{
    KubernetesPodIdentityVerifier, PodIdentityError, PodIdentityPurpose, VerifiedPodIdentity,
    bearer_token_digest, exact_token_digest,
};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, DynamicObject};

use super::{
    CaptureKind, CaptureStage, ClaimCreated, ClaimRef, ClearingOpts, ClearingProgress,
    FailedLiveResize, Incarnation, Isolation, KeptSnapshot, MemberFacts, MemberReplacement,
    NamedNetworkPolicy, NetworkPolicyFacts, Pick, Placement, PoolBornClaim, PoolPass, PoolState,
    RenderingIntent, ResizeState, RuntimeAttestation, RuntimeClaims, RuntimeDriver, RuntimeFacts,
    RuntimeLifecycle, RuntimeMember, RuntimeObservation, RuntimeObservations, RuntimePools,
    RuntimeProbe, RuntimeResize, RuntimeSnapshots, RuntimeStorage, RuntimeTeardown,
    ScaledDownRuntime, VerifiedChain, VolumeGrowth, VolumeIdentity, VolumeMode, VolumeRef,
    WantedPool, WantedPools, WorkspaceVolume,
};
#[cfg(test)]
use super::{ClaimReadiness, ExecTarget};
use crate::sandbox::client::SandboxClient;
#[cfg(test)]
use crate::sandbox::host_keys::HostKeyStore;
use crate::sandbox::snapshots::{
    clearing_capture_volume_name, kept_capture_name, raw_capture_name,
};
#[cfg(test)]
use crate::sandbox::snapshots::{clearing_volume_name, kept_snapshot_name, raw_snapshot_name};
use crate::sandbox::template::render_sandbox_template;
use crate::sandbox::template::{
    CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY, KATA_COCO_INIT_DATA_ANNOTATION_KEY,
    RUNTIME_PROFILE_CONFIDENTIAL, TemplateOpts, confidential_init_data,
};
use crate::sandbox::warm_pool::pool_revision;
use crate::sandbox::{ClaimOpts, shadow_warm_pool_name};
use rendering::KubernetesRenderConfig;
use sha2::{Digest as _, Sha256};

const WORKSPACE_DAEMON_PORT: u16 = crate::sandbox::template::WORKSPACE_DAEMON_PORT as u16;

pub struct KubernetesDriver {
    client: kube::Client,
    /// The deployment-wide half of every rendering (#3628 PR 8b).
    rendering: Arc<KubernetesRenderConfig>,
    /// What earlier pool passes remembered, by placement.
    pool_memory: Mutex<BTreeMap<String, warm_pools::LoopState>>,
    /// Pre-attested warm-pool member cache and short-TTL cluster metadata cache.
    warm_pool_cache: Arc<warm_pool_cache::WarmPoolCache>,
    /// Short-TTL positive-only cache for verified Pod SA TokenReview identities
    /// and settled Pod metadata shared across BindWorkspace and EgressService.
    attestation_cache: Arc<attestation_cache::PodAttestationCache>,
    /// Singleflight `NetworkPolicy` lists + static direct-warm policy cache.
    network_policy_flight: Arc<network_policy_flight::NetworkPolicyFlight>,
    /// TokenReview at the workspace-binding audience, and nothing else.
    binding_reviewer: KubernetesPodIdentityVerifier,
    /// TokenReview of cw-egress calling `EgressService` (#4000).
    egress_node_reviewer: KubernetesPodIdentityVerifier,
    /// TokenReview of a guest's forwarded egress token (#4000).
    egress_guest_reviewer: KubernetesPodIdentityVerifier,
    /// TokenReview of the credential service reporting credential uses
    /// (#6189).
    credential_service_reviewer: KubernetesPodIdentityVerifier,
    /// TokenReview of the coordinator reporting tailnet client access (#6189).
    coordinator_reviewer: KubernetesPodIdentityVerifier,
}

impl KubernetesDriver {
    pub fn shared(
        client: kube::Client,
        rendering: KubernetesRenderConfig,
    ) -> Arc<dyn RuntimeDriver> {
        Arc::new(Self::new(client, rendering))
    }

    pub(crate) fn new(client: kube::Client, rendering: KubernetesRenderConfig) -> Self {
        let reviewer = |purpose| KubernetesPodIdentityVerifier::new(Some(client.clone()), purpose);
        Self {
            rendering: Arc::new(rendering),
            binding_reviewer: reviewer(PodIdentityPurpose::WorkspaceBinding),
            egress_node_reviewer: reviewer(PodIdentityPurpose::EgressNode),
            egress_guest_reviewer: reviewer(PodIdentityPurpose::Egress),
            credential_service_reviewer: reviewer(PodIdentityPurpose::CredentialService),
            coordinator_reviewer: reviewer(PodIdentityPurpose::Coordinator),
            client,
            pool_memory: Mutex::default(),
            warm_pool_cache: Arc::default(),
            attestation_cache: Arc::default(),
            network_policy_flight: Arc::default(),
        }
    }

    /// The workspace PVC the cache resolved for this observation's Sandbox,
    /// when the cached entry names the same Sandbox UID the live chain read
    /// verified (#6790). Only a pool member's first bind uses it.
    fn attach_cached_pvc(&self, namespace: &str, observation: &mut RuntimeObservation) {
        if !observation.bind_ready
            || !crate::sandbox::warm_pool::is_warm_pool_name(&observation.pool)
        {
            return;
        }
        let Some(sandbox_name) = observation.runtime.name.as_deref() else {
            return;
        };
        if let Some(cached) =
            self.warm_pool_cache
                .member(namespace, &observation.pool, sandbox_name)
            && cached.sandbox_uid == observation.chain.runtime_uid()
        {
            observation.pre_attested_pvc = Some(cached.pvc);
        }
    }

    fn spawn_pool_refresh(&self, placement: &Placement, wanted: &WantedPool) {
        let Ok(desired) = warm_pools::render_pool(&self.rendering, &placement.namespace, wanted)
        else {
            return;
        };
        if !self
            .warm_pool_cache
            .begin_refresh(&placement.namespace, &desired.objects.name)
        {
            return;
        }
        let cache = self.warm_pool_cache.clone();
        let client = self.client.clone();
        let namespace = placement.namespace.clone();
        let direct_udp_lb_ip = self
            .rendering
            .direct_udp_lb_enabled
            .then(|| self.rendering.direct_udp_lb_ip.clone());
        tokio::spawn(async move {
            if let Err(error) = warm_pool_cache::refresh_pool(
                &cache,
                &client,
                &namespace,
                &desired.objects,
                direct_udp_lb_ip.as_deref(),
            )
            .await
            {
                tracing::debug!(pool = %desired.objects.name, error = %error, "warm pool cache refresh failed");
            }
        });
    }

    fn sandbox_client(&self, placement: &Placement) -> SandboxClient {
        let client = SandboxClient::new(self.client.clone(), &placement.namespace);
        match self.rendering.standard_runtime.as_ref() {
            Some(runtime) => client.with_standard_runtime_image(runtime.runtime_image()),
            None => client,
        }
    }

    /// The options `intent` renders from here.
    fn render(&self, intent: &RenderingIntent) -> anyhow::Result<TemplateOpts> {
        self.rendering.environment(intent)
    }
}

/// A measured runtime is a confidential one with persistent storage, which
/// is exactly what confidential storage authorizes init data for.
fn is_measured(rendering: &TemplateOpts) -> bool {
    rendering.runtime_profile_spec().profile == RUNTIME_PROFILE_CONFIDENTIAL
        && rendering.disk_gib > 0
}

/// The guard on every write of a runtime's bootstrap (B2c): a measured
/// runtime is written only when its own init data is the one confidential
/// storage authorized, and any other runtime only without an authorization.
/// It runs before anything is written, so a configuration that changed
/// between authorizing and writing is refused rather than published.
fn check_authorized(rendering: &TemplateOpts, authorized: Option<&[u8; 32]>) -> anyhow::Result<()> {
    match (is_measured(rendering), authorized) {
        (false, None) => Ok(()),
        (false, Some(_)) => {
            anyhow::bail!("only a measured confidential runtime has authorized init data")
        }
        (true, None) => {
            anyhow::bail!("a measured confidential runtime needs its authorized init data")
        }
        (true, Some(authorized)) => {
            let own = Sha256::digest(confidential_init_data(rendering)?.as_bytes());
            anyhow::ensure!(
                own.as_slice() == authorized.as_slice(),
                "the measured runtime differs from the init data confidential storage authorized"
            );
            Ok(())
        }
    }
}

#[async_trait]
impl RuntimePools for KubernetesDriver {
    async fn pool_state(
        &self,
        placement: &Placement,
        pool: &WantedPool,
        intent: &RenderingIntent,
    ) -> anyhow::Result<PoolState> {
        let Ok(desired) = warm_pools::render_pool(&self.rendering, &placement.namespace, pool)
        else {
            return Ok(PoolState::Unrenderable);
        };
        let rendering = self.render(intent)?;
        let own = pool_revision(&render_sandbox_template(&placement.namespace, &rendering)["spec"]);
        if own != desired.objects.revision {
            return Ok(PoolState::RenderingDiffers);
        }
        if self.warm_pool_cache.claimable(
            &placement.namespace,
            &desired.objects.name,
            &desired.objects.revision,
        ) {
            return Ok(PoolState::Claimable {
                pool: desired.objects.name,
            });
        }
        let state = pools::pool_state(&self.sandbox_client(placement), &desired.objects).await?;
        if matches!(state, PoolState::Claimable { .. }) {
            self.spawn_pool_refresh(placement, pool);
        }
        Ok(state)
    }

    fn try_reserve_inline_warm_slot(
        &self,
        placement: &Placement,
        pool: &WantedPool,
        intent: &RenderingIntent,
    ) -> Option<String> {
        let desired = warm_pools::render_pool(&self.rendering, &placement.namespace, pool).ok()?;
        let rendering = self.render(intent).ok()?;
        let own = pool_revision(&render_sandbox_template(&placement.namespace, &rendering)["spec"]);
        if own != desired.objects.revision {
            return None;
        }
        self.warm_pool_cache
            .reserve_slot(
                &placement.namespace,
                &desired.objects.name,
                &desired.objects.revision,
            )
            .then_some(desired.objects.name)
    }

    fn consume_pre_attested_member(
        &self,
        placement: &Placement,
        pool_name: &str,
        sandbox_name: &str,
    ) {
        self.warm_pool_cache
            .consume(&placement.namespace, pool_name, sandbox_name);
    }

    fn trigger_warm_pool_cache_refresh(&self, placement: &Placement, pool: &WantedPool) {
        self.spawn_pool_refresh(placement, pool);
    }

    async fn pool_birth(
        &self,
        placement: &Placement,
        pool: &WantedPool,
        observation: &RuntimeObservation,
    ) -> Result<(), String> {
        pools::pool_birth(&self.rendering, &placement.namespace, pool, observation)
    }

    async fn confidential_hosts(&self, _placement: &Placement) -> Option<u32> {
        // Nodes are cluster-wide: every placement shares them.
        confidential_hosts::count(&self.client).await
    }

    async fn keep_pools(
        &self,
        placement: &Placement,
        wanted: &WantedPools,
    ) -> anyhow::Result<PoolPass> {
        let namespace = placement.namespace.as_str();
        // Only the leader's loop keeps pools, so passes never overlap: the
        // memory is taken out for the pass and put back after it.
        let mut memory = self
            .pool_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(namespace)
            .unwrap_or_default();
        let pass = match warm_pools::render(&self.rendering, namespace, wanted) {
            Ok(rendered) => {
                warm_pools::reconcile_once(&self.client, namespace, &rendered, &mut memory).await
            }
            Err(error) => Err(error),
        };
        self.pool_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(namespace.to_owned(), memory);
        pass
    }

    fn forget_pool_memory(&self) {
        self.pool_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    async fn rotating_pools(
        &self,
        placement: &Placement,
        wanted: &WantedPools,
    ) -> anyhow::Result<Vec<WantedPool>> {
        let rendered = warm_pools::render(&self.rendering, &placement.namespace, wanted)?;
        let rotating =
            warm_pools::rotating_pools(&self.client, &placement.namespace, &rendered).await?;
        Ok(rendered
            .pools
            .iter()
            .zip(&wanted.pools)
            .filter(|(desired, _)| {
                rotating
                    .iter()
                    .any(|pool| pool.objects.name == desired.objects.name)
            })
            .map(|(_, pool)| pool.clone())
            .collect())
    }

    async fn warm_pools(&self, placement: &Placement, pools: &[WantedPool]) -> anyhow::Result<()> {
        let rendered = pools
            .iter()
            .map(|pool| warm_pools::render_pool(&self.rendering, &placement.namespace, pool))
            .collect::<anyhow::Result<Vec<_>>>()?;
        warm_pools::warm_pools(&self.client, &placement.namespace, &rendered).await
    }
}

#[async_trait]
impl RuntimeClaims for KubernetesDriver {
    async fn ensure_placement(&self, placement: &Placement) -> anyhow::Result<()> {
        warm_pool_cache::ensure_namespace_verified_with(
            &self.warm_pool_cache,
            &placement.namespace,
            || async { self.sandbox_client(placement).ensure_namespace().await },
        )
        .await
    }

    async fn prepare_cold_claim(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        claim: &ClaimOpts,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        let mut rendering = self.render(intent)?;
        anyhow::ensure!(
            claim.template_ref == rendering.name,
            "claim template does not match environment-scoped daemon template"
        );
        check_authorized(&rendering, authorized)?;
        let client = self.sandbox_client(placement);
        let template = rendering.name.clone();
        let shadow_pool = if claim.warm_pool_ref.is_empty() {
            shadow_warm_pool_name(&template)
        } else {
            claim.warm_pool_ref.clone()
        };
        client
            .ensure_cold_claim_template(&mut rendering)
            .await
            .context("template")?;
        if let Err(error) = client
            .ensure_shadow_pool(&shadow_pool, &template, &rendering.environment_id)
            .await
        {
            // The pool's error is the one that counts.
            let _ = client.delete_sandbox_template(&template).await;
            return Err(error.context("shadow pool"));
        }
        Ok(())
    }

    async fn claim(
        &self,
        placement: &Placement,
        claim: &ClaimOpts,
        pick: &Pick,
    ) -> anyhow::Result<ClaimRef> {
        Ok(self.claim_with_details(placement, claim, pick).await?.claim)
    }

    async fn claim_with_details(
        &self,
        placement: &Placement,
        claim: &ClaimOpts,
        pick: &Pick,
    ) -> anyhow::Result<ClaimCreated> {
        let mut opts = claim.clone();
        if let Pick::Pool(pool) = pick {
            // A pool Claim names only the pool, whose template is its own.
            opts.warm_pool_ref = pool.clone();
            opts.template_ref = pool.clone();
        }
        let (name, uid, resource_version, freshly_created) = self
            .sandbox_client(placement)
            .create_sandbox_claim_details(&placement.namespace, &opts)
            .await?;
        Ok(ClaimCreated {
            claim: ClaimRef {
                placement: placement.clone(),
                environment_id: opts.environment_id,
                organization_id: opts.org_id,
                operation_generation: opts.operation_generation,
                name,
                uid,
            },
            resource_version,
            freshly_created,
        })
    }

    async fn bridge_adopted_member(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        runtime_uid: &str,
    ) -> anyhow::Result<()> {
        let rendering = self.render(intent)?;
        self.sandbox_client(placement)
            .ensure_warm_member_bridge(&rendering, runtime_uid)
            .await
    }

    async fn pool_born_claim(
        &self,
        placement: &Placement,
        environment_id: &str,
        claim_uid: &str,
    ) -> anyhow::Result<Option<PoolBornClaim>> {
        self.sandbox_client(placement)
            .pool_born_claim(environment_id, claim_uid)
            .await
    }

    async fn withdraw_pool_born_claim(
        &self,
        placement: &Placement,
        environment_id: &str,
        observed: &PoolBornClaim,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let client = self.sandbox_client(placement);
        self.attestation_cache
            .invalidate_environment(Some(&placement.namespace), environment_id);
        // A never-bound member never had a warm-member bridge (#2434);
        // removing any name-addressed residue keeps a cold re-claim from
        // inheriting one.
        client.delete_warm_member_bridge(environment_id).await?;
        let res = client
            .delete_pool_born_claim(environment_id, observed, timeout)
            .await;
        self.attestation_cache
            .invalidate_environment(Some(&placement.namespace), environment_id);
        res
    }
}

#[async_trait]
impl RuntimeAttestation for KubernetesDriver {
    async fn review_member_credential(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        let purpose = PodIdentityPurpose::WorkspaceBinding;
        let digest = bearer_token_digest(headers, purpose).ok();
        self.attestation_cache
            .coalesce_token_review(purpose, digest, None, || {
                self.binding_reviewer.authenticate(headers)
            })
            .await
    }

    async fn review_member_credential_live(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        self.binding_reviewer.authenticate(headers).await
    }

    async fn attested_member(
        &self,
        identity: &VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.attestation_cache
            .coalesce_member_lookup(identity, || {
                attestation::member(&self.client, identity.namespace(), identity.pod_name())
            })
            .await
    }

    async fn attested_member_live(
        &self,
        identity: &VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        let live =
            attestation::member(&self.client, identity.namespace(), identity.pod_name()).await?;
        self.attestation_cache.observe_live_pod(
            identity.namespace(),
            identity.pod_name(),
            live.as_ref(),
        );
        Ok(live)
    }

    async fn review_egress_node(
        &self,
        headers: &axum::http::HeaderMap,
        namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        let purpose = PodIdentityPurpose::EgressNode;
        let digest = bearer_token_digest(headers, purpose).ok();
        self.attestation_cache
            .coalesce_token_review(purpose, digest, Some(namespace), || {
                self.egress_node_reviewer
                    .authenticate_in(headers, namespace)
            })
            .await
    }

    async fn review_credential_service(
        &self,
        headers: &axum::http::HeaderMap,
        namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        self.credential_service_reviewer
            .authenticate_in(headers, namespace)
            .await
    }

    async fn review_coordinator(
        &self,
        headers: &axum::http::HeaderMap,
        namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        self.coordinator_reviewer
            .authenticate_in(headers, namespace)
            .await
    }

    async fn review_egress_guest(
        &self,
        token: &str,
        namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        let purpose = PodIdentityPurpose::Egress;
        let digest = exact_token_digest(token, purpose).ok();
        self.attestation_cache
            .coalesce_token_review(purpose, digest, Some(namespace), || {
                self.egress_guest_reviewer
                    .authenticate_token_in(token, namespace)
            })
            .await
    }

    async fn attested_pod(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.attestation_cache
            .coalesce_pod_lookup(namespace, name, || {
                attestation::member(&self.client, namespace, name)
            })
            .await
    }

    async fn attested_pod_live(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        let live = attestation::member(&self.client, namespace, name).await?;
        self.attestation_cache
            .observe_live_pod(namespace, name, live.as_ref());
        Ok(live)
    }

    fn invalidate_pod_attestation(&self, pod_uid: &str) {
        self.attestation_cache.invalidate_pod_uid(pod_uid);
    }

    fn invalidate_pod_name_attestation(&self, namespace: &str, pod_name: &str) {
        self.attestation_cache.invalidate_pod(namespace, pod_name);
    }

    fn observe_patched_direct_pod_attestation(
        &self,
        expected: &super::DirectPodAttestationExpectation<'_>,
        facts: &MemberFacts,
    ) {
        self.attestation_cache
            .observe_patched_direct_pod(expected, facts);
    }

    fn invalidate_environment_attestation(&self, namespace: Option<&str>, environment_id: &str) {
        self.attestation_cache
            .invalidate_environment(namespace, environment_id);
    }

    async fn workspace_network_policies(
        &self,
        namespace: &str,
    ) -> anyhow::Result<Vec<NamedNetworkPolicy>> {
        self.network_policy_flight
            .list_workspace_policies(&self.client, namespace)
            .await
    }

    fn rendered_template_network_policy(
        &self,
        isolation: Isolation,
        template_ref_hash: &str,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.rendering
            .template_network_policy(isolation, template_ref_hash)
            .map(attestation::rendered_network_policy)
            .transpose()
    }

    fn rendered_direct_warm_pool_network_policy(
        &self,
        isolation: Isolation,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.network_policy_flight
            .direct_pool_policy(&self.rendering, isolation)
    }

    fn rendered_direct_warm_claimed_network_policy(
        &self,
        isolation: Isolation,
        runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.network_policy_flight
            .direct_claimed_policy(&self.rendering, isolation, runtime_class)
    }

    fn rendered_workspace_network_policy(
        &self,
        namespace: &str,
        environment_id: &str,
        isolation: Isolation,
        runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.rendering
            .workspace_network_policy_for_runtime_class(
                namespace,
                environment_id,
                isolation,
                runtime_class,
            )
            .map(attestation::rendered_network_policy)
            .transpose()
    }

    fn rendered_warm_member_bridge(
        &self,
        namespace: &str,
        environment_id: &str,
        isolation: Isolation,
        sandbox_uid: &str,
        runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.rendering
            .warm_member_bridge_for_runtime_class(
                namespace,
                environment_id,
                isolation,
                sandbox_uid,
                runtime_class,
            )?
            .map(attestation::rendered_network_policy)
            .transpose()
    }

    async fn attested_runtime(
        &self,
        placement: &Placement,
        name: &str,
    ) -> anyhow::Result<Option<RuntimeFacts>> {
        attestation::runtime(&self.client, &placement.namespace, name).await
    }

    async fn member_transport_zone(&self, member: &MemberFacts) -> anyhow::Result<Option<String>> {
        if let Some(node_name) = member.node_name.as_deref().filter(|name| !name.is_empty()) {
            if let Some(cached) = self.warm_pool_cache.transport_zone(node_name) {
                return Ok(cached);
            }
            let zone = attestation::transport_zone(&self.client, member).await?;
            self.warm_pool_cache
                .record_transport_zone(node_name, zone.clone());
            return Ok(zone);
        }
        Ok(None)
    }

    async fn direct_udp_endpoints(&self, placement: &Placement, env_id: &str) -> Vec<String> {
        warm_pool_cache::direct_udp(&self.warm_pool_cache, &self.client, placement, env_id).await
    }

    fn direct_udp_endpoint_deferred(&self, placement: &Placement, env_id: &str) -> bool {
        self.warm_pool_cache
            .is_direct_udp_endpoint_deferred(&placement.namespace, env_id)
    }
}

#[async_trait]
impl RuntimeObservations for KubernetesDriver {
    async fn observe(&self, claim: &ClaimRef) -> anyhow::Result<RuntimeObservation> {
        let runtime = self
            .sandbox_client(&claim.placement)
            .read_bindable_runtime(&suspension::claim_opts(claim), &claim.name, &claim.uid)
            .await?;
        let mut obs = observation::observation(&claim.uid, runtime)?;
        self.attach_cached_pvc(&claim.placement.namespace, &mut obs);
        Ok(obs)
    }

    async fn observe_known(
        &self,
        claim: &ClaimRef,
        runtime_name: &str,
    ) -> anyhow::Result<RuntimeObservation> {
        let runtime = self
            .sandbox_client(&claim.placement)
            .read_bindable_runtime_with_hint(
                &suspension::claim_opts(claim),
                &claim.name,
                &claim.uid,
                runtime_name,
            )
            .await?;
        let mut obs = observation::observation(&claim.uid, runtime)?;
        self.attach_cached_pvc(&claim.placement.namespace, &mut obs);
        Ok(obs)
    }

    async fn observe_after_adoption(
        &self,
        claim: &ClaimRef,
        resource_version: Option<&str>,
        fallback: Duration,
    ) -> anyhow::Result<Option<RuntimeObservation>> {
        let client = self.sandbox_client(&claim.placement);
        let Some(adopted_claim) = client
            .wait_for_claim_adoption(&claim.name, resource_version, fallback)
            .await
        else {
            return Ok(None);
        };
        let runtime = client
            .read_bindable_runtime_from_claim(
                adopted_claim,
                &suspension::claim_opts(claim),
                &claim.name,
                &claim.uid,
            )
            .await?;
        let mut obs = observation::observation(&claim.uid, runtime)?;
        self.attach_cached_pvc(&claim.placement.namespace, &mut obs);
        Ok(Some(obs))
    }

    async fn observe_member(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.sandbox_client(placement)
            .get_workspace_pod(member_name)
            .await?
            .as_ref()
            .map(observation::member_facts)
            .transpose()
    }

    async fn current_member_facts(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<MemberFacts> {
        let pod = self
            .sandbox_client(placement)
            .current_workspace_pod_object(environment_id)
            .await?;
        observation::member_facts(&pod)
    }

    async fn workspace_volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
    ) -> anyhow::Result<WorkspaceVolume> {
        let anchor = crate::sandbox::client::WorkspacePvcAnchor {
            claim_name: volume.claim_name.clone(),
            claim_uid: volume.claim_uid.clone(),
            recorded_pvc_name: volume.recorded_pvc_name.clone(),
            recorded_pvc_uid: volume.recorded_pvc_uid.clone(),
        };
        Ok(self
            .sandbox_client(placement)
            .resolve_anchored_workspace_pvc(&anchor)
            .await?
            .map_or(WorkspaceVolume::VolumeLess, |(_, pvc)| pvc))
    }

    async fn wait_member_change(
        &self,
        placement: &Placement,
        observation: &RuntimeObservation,
        poll: Duration,
        fallback: Duration,
    ) {
        // The wait reads the observed incarnation's name, UID and revision.
        let mut observed = Pod::default();
        observed.metadata.name = observation.member.name.clone();
        observed.metadata.uid = observation.member.uid.clone();
        observed.metadata.resource_version =
            Some(observation.member_revision.clone()).filter(|revision| !revision.is_empty());
        self.sandbox_client(placement)
            .wait_for_workspace_pod_revision(&observed, poll, fallback)
            .await;
    }

    async fn wait_claim_change(
        &self,
        placement: &Placement,
        observation: &RuntimeObservation,
        fallback: Duration,
    ) {
        // The wait reads the observed claim's name and revision.
        let observed = DynamicObject {
            types: None,
            metadata: ObjectMeta {
                name: Some(observation.claim_name.clone()),
                resource_version: Some(observation.claim_revision.clone())
                    .filter(|revision| !revision.is_empty()),
                ..ObjectMeta::default()
            },
            data: serde_json::Value::Null,
        };
        self.sandbox_client(placement)
            .wait_for_claim_change(&observed, fallback)
            .await;
    }

    async fn wait_runtime_identity(
        &self,
        claim: &ClaimRef,
        chain: &VerifiedChain,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.sandbox_client(&claim.placement)
            .wait_for_claim_runtime_identity_parallel(
                &suspension::claim_opts(claim),
                &claim.name,
                &claim.uid,
                chain.observation(),
                timeout,
            )
            .await
    }

    async fn repin_daemon_image(
        &self,
        placement: &Placement,
        environment_id: &str,
        support_image: &str,
    ) -> anyhow::Result<()> {
        self.check_made_before_hosted_egress(placement, environment_id)
            .await?;
        self.sandbox_client(placement)
            .repin_daemon_image(environment_id, support_image)
            .await
    }

    async fn mark_vm_state_existing(
        &self,
        placement: &Placement,
        runtime: &RuntimeFacts,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .mark_vm_state_existing(&runtime.json)
            .await
    }

    async fn set_vm_restore_generation(
        &self,
        placement: &Placement,
        environment_id: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .set_vm_restore_generation(environment_id, generation)
            .await
    }

    async fn set_claim_vm_restore_generation(
        &self,
        placement: &Placement,
        claim_name: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .set_vm_restore_generation_named(claim_name, generation)
            .await
    }

    async fn delete_refused_member(
        &self,
        placement: &Placement,
        member: &Incarnation,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .delete_workspace_pod_if_uid(&member.name, &member.uid)
            .await
    }

    async fn volume_created_at(
        &self,
        placement: &Placement,
        probe: &RuntimeProbe,
    ) -> anyhow::Result<Option<k8s_openapi::jiff::Timestamp>> {
        self.sandbox_client(placement)
            .workspace_volume_created_at(&probe.workspace_pvc_name)
            .await
    }
}

#[async_trait]
impl RuntimeLifecycle for KubernetesDriver {
    fn check_rendering(&self, intent: &RenderingIntent) -> anyhow::Result<()> {
        self.render(intent).map(drop)
    }

    fn check_runtime_profile(&self, intent: &RenderingIntent) -> Result<(), String> {
        self.rendering.check_runtime_profile(intent)
    }

    fn measured_init_data(&self, intent: &RenderingIntent) -> anyhow::Result<Option<String>> {
        let rendering = self.render(intent)?;
        if !is_measured(&rendering) {
            return Ok(None);
        }
        confidential_init_data(&rendering).map(Some)
    }

    async fn probe(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.sandbox_client(placement)
            .probe_environment(environment_id)
            .await
    }

    async fn probe_known(
        &self,
        placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.sandbox_client(placement)
            .probe_environment_with_hint(environment_id, known_member)
            .await
    }

    async fn probe_claim(
        &self,
        placement: &Placement,
        _environment_id: &str,
        claim_name: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.sandbox_client(placement)
            .probe_named_sandbox_claim(claim_name)
            .await
    }

    async fn list_members(&self, placement: &Placement) -> anyhow::Result<Vec<RuntimeMember>> {
        let client = self.sandbox_client(placement);
        if !crate::sandbox::direct_pool::direct_pods_enabled() {
            let sandboxes = client.list_sandboxes().await?;
            return Ok(sandboxes.iter().map(members::runtime_member).collect());
        }
        let pods_api: Api<Pod> = Api::namespaced(self.client.clone(), &placement.namespace);
        let direct_selector = kube::api::ListParams::default().labels(&format!(
            "{}=workspace,{}",
            crate::sandbox::LABEL_TYPE,
            crate::sandbox::LABEL_ENV_ID
        ));
        let (sandboxes, direct_pods) = tokio::try_join!(client.list_sandboxes(), async {
            pods_api
                .list(&direct_selector)
                .await
                .map_err(anyhow::Error::from)
        })?;
        let mut out: Vec<RuntimeMember> = sandboxes.iter().map(members::runtime_member).collect();
        out.extend(
            direct_pods
                .items
                .iter()
                .filter_map(members::direct_pod_runtime_member),
        );
        Ok(out)
    }

    async fn members(
        &self,
        placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<Vec<Incarnation>> {
        suspension::source_restart_pods(
            &self.sandbox_client(placement),
            environment_id,
            known_member,
        )
        .await
    }

    async fn scale_down(&self, claim: &ClaimRef) -> anyhow::Result<()> {
        self.attestation_cache
            .invalidate_environment(Some(&claim.placement.namespace), &claim.environment_id);
        let res = self
            .sandbox_client(&claim.placement)
            .suspend_workspace(&suspension::claim_opts(claim), &claim.name, &claim.uid)
            .await;
        self.attestation_cache
            .invalidate_environment(Some(&claim.placement.namespace), &claim.environment_id);
        res
    }

    async fn wait_scaled_down(
        &self,
        claim: &ClaimRef,
        known_member: &str,
        previous: &[Incarnation],
        timeout: Duration,
    ) -> anyhow::Result<ScaledDownRuntime> {
        suspension::wait_for_workspace_suspension(
            &self.sandbox_client(&claim.placement),
            claim,
            known_member,
            previous,
            timeout,
        )
        .await
    }

    async fn reconcile_identity(&self, claim: &ClaimRef) -> anyhow::Result<()> {
        self.sandbox_client(&claim.placement)
            .reconcile_claim_runtime_identity(
                &suspension::claim_opts(claim),
                &claim.name,
                &claim.uid,
            )
            .await
    }

    async fn scale_up(
        &self,
        claim: &ClaimRef,
        suspended: &ScaledDownRuntime,
        support_image: &str,
    ) -> anyhow::Result<()> {
        self.check_made_before_hosted_egress(&claim.placement, &claim.environment_id)
            .await?;
        self.sandbox_client(&claim.placement)
            .set_replicas_for_identity(
                &suspension::claim_opts(claim),
                &claim.name,
                &claim.uid,
                suspended,
                1,
                support_image,
            )
            .await
    }

    async fn wait_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .wait_for_ready(environment_id, timeout)
            .await
    }

    async fn wait_claim_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        claim_name: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .wait_for_ready_named(environment_id, claim_name, timeout)
            .await
    }

    async fn delete_incarnation(
        &self,
        placement: &Placement,
        claim_name: &str,
        known_member: &str,
        recorded_pvc_name: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.attestation_cache
            .invalidate_pod(&placement.namespace, known_member);
        let res = self
            .sandbox_client(placement)
            .delete_incarnation_resources(claim_name, known_member, recorded_pvc_name, timeout)
            .await;
        self.attestation_cache
            .invalidate_pod(&placement.namespace, known_member);
        res
    }

    async fn placement_exists(&self, placement: &Placement) -> anyhow::Result<bool> {
        self.sandbox_client(placement).namespace_exists().await
    }

    async fn tear_down(
        &self,
        placement: &Placement,
        teardown: &RuntimeTeardown<'_>,
    ) -> anyhow::Result<()> {
        self.attestation_cache
            .invalidate_environment(Some(&placement.namespace), teardown.environment_id);
        if !teardown.known_member.trim().is_empty() {
            self.attestation_cache
                .invalidate_pod(&placement.namespace, teardown.known_member);
        }
        let res = self
            .sandbox_client(placement)
            .delete_environment_resources_with_recorded_storage(
                teardown.environment_id,
                teardown.known_member,
                teardown.per_environment_template,
                teardown.prove_confidential_storage_absent,
                teardown.recorded_volume_uid,
                teardown.timeout,
            )
            .await;
        self.attestation_cache
            .invalidate_environment(Some(&placement.namespace), teardown.environment_id);
        if !teardown.known_member.trim().is_empty() {
            self.attestation_cache
                .invalidate_pod(&placement.namespace, teardown.known_member);
        }
        res
    }

    async fn current_member(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        self.sandbox_client(placement)
            .get_workspace_pod_identity(environment_id)
            .await
    }

    async fn member_name(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String> {
        self.sandbox_client(placement)
            .get_pod_name(environment_id)
            .await
    }

    async fn member_named(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        self.sandbox_client(placement)
            .get_workspace_pod_identity_by_name(member_name)
            .await
    }

    async fn scale_down_current(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()> {
        self.attestation_cache
            .invalidate_environment(Some(&placement.namespace), environment_id);
        // A suspend re-pins nothing, so it names no image.
        let res = self
            .sandbox_client(placement)
            .set_replicas(environment_id, 0, "")
            .await;
        self.attestation_cache
            .invalidate_environment(Some(&placement.namespace), environment_id);
        res
    }

    async fn scale_up_current(
        &self,
        placement: &Placement,
        environment_id: &str,
        support_image: &str,
    ) -> anyhow::Result<()> {
        self.check_made_before_hosted_egress(placement, environment_id)
            .await?;
        self.sandbox_client(placement)
            .set_replicas(environment_id, 1, support_image)
            .await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
    async fn replace_member(
        &self,
        placement: &Placement,
        environment_id: &str,
        member: &Incarnation,
        support_image: &str,
    ) -> anyhow::Result<MemberReplacement> {
        self.check_made_before_hosted_egress(placement, environment_id)
            .await?;
        self.sandbox_client(placement)
            .replace_workspace_pod_if_uid(environment_id, &member.name, &member.uid, support_image)
            .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn wait_replacement(
        &self,
        placement: &Placement,
        previous: &Incarnation,
        timeout: Duration,
    ) -> anyhow::Result<Incarnation> {
        self.sandbox_client(placement)
            .wait_for_replacement_workspace_pod(&previous.name, &previous.uid, timeout)
            .await
    }

    async fn terminal_member(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        self.sandbox_client(placement)
            .workspace_pod_replacement_candidate(environment_id)
            .await
    }

    async fn publish_measured_runtime(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_name: &str,
        intent: &RenderingIntent,
        authorized: &[u8; 32],
    ) -> anyhow::Result<String> {
        let rendering = self.render(intent)?;
        anyhow::ensure!(
            is_measured(&rendering),
            "only a measured confidential runtime is published"
        );
        check_authorized(&rendering, Some(authorized))?;
        self.sandbox_client(placement)
            .reconcile_per_environment_runtime(environment_id, member_name, &rendering)
            .await
    }

    async fn wait_measured_runtime(
        &self,
        placement: &Placement,
        member: &Incarnation,
        measured: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let annotation_key = if self
            .rendering
            .confidential_cw_runtime_catalog_sha256
            .is_some()
        {
            CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY
        } else {
            KATA_COCO_INIT_DATA_ANNOTATION_KEY
        };
        self.sandbox_client(placement)
            .wait_for_workspace_pod_annotation(
                &member.name,
                &member.uid,
                annotation_key,
                measured,
                timeout,
            )
            .await
    }

    async fn refresh_bootstrap(
        &self,
        claim: &ClaimRef,
        intent: &RenderingIntent,
        suspended: &ScaledDownRuntime,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        let rendering = self
            .render_start(&claim.placement, intent, authorized)
            .await?;
        self.sandbox_client(&claim.placement)
            .reconcile_workspace_bootstrap(&rendering, &claim.name, &claim.uid, suspended)
            .await
    }
}

#[async_trait]
impl RuntimeResize for KubernetesDriver {
    async fn resize_state(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<ResizeState> {
        self.sandbox_client(placement)
            .workspace_pod_resize_state(environment_id)
            .await
    }

    async fn set_desired_size(
        &self,
        placement: &Placement,
        environment_id: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        disk_gb: i32,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .apply_resize_desired_state(environment_id, cpu_millicores, memory_mb, disk_gb)
            .await
    }

    async fn resize_in_place(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_uid: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        timeout: Duration,
    ) -> anyhow::Result<ResizeState> {
        self.sandbox_client(placement)
            .resize_workspace_pod_in_place(
                environment_id,
                member_uid,
                cpu_millicores,
                memory_mb,
                timeout,
            )
            .await
    }

    async fn settle_failed_resize(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_uid: &str,
        previous: (i32, i32),
        requested: (i32, i32),
        timeout: Duration,
    ) -> FailedLiveResize {
        self.sandbox_client(placement)
            .settle_failed_live_resize(environment_id, member_uid, previous, requested, timeout)
            .await
    }
}

#[async_trait]
impl RuntimeStorage for KubernetesDriver {
    async fn volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
    ) -> anyhow::Result<VolumeIdentity> {
        self.sandbox_client(placement)
            .workspace_storage(volume)
            .await
    }

    async fn check_volume_growth(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<VolumeIdentity> {
        self.sandbox_client(placement)
            .require_workspace_storage_resize(volume, disk_gb)
            .await
    }

    async fn grow_volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .apply_workspace_storage_resize(volume, disk_gb)
            .await
            .map(|_| ())
    }

    async fn wait_volume_growth(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<VolumeGrowth> {
        self.sandbox_client(placement)
            .wait_for_workspace_storage_resize(volume, disk_gb, timeout)
            .await
    }

    async fn wait_volume_capacity(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .wait_for_workspace_storage_capacity(volume, disk_gb, timeout)
            .await
    }
}

#[async_trait]
impl RuntimeSnapshots for KubernetesDriver {
    #[tracing::instrument(level = "debug", skip_all, fields(capture_id = %capture_id, kind = ?kind))]
    async fn snapshot_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        source_mode: VolumeMode,
        snapshot_class: &str,
    ) -> anyhow::Result<super::SnapshotCreateOutcome> {
        self.sandbox_client(placement)
            .ensure_volume_snapshot(
                &raw_capture_name(kind, capture_id),
                capture_id,
                &source.pvc_name,
                snapshot_class,
                Some(source_mode),
            )
            .await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(capture_id = %capture_id, kind = ?kind))]
    async fn keep_cleared_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        snapshot_class: &str,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .ensure_volume_snapshot(
                &kept_capture_name(kind, capture_id),
                capture_id,
                &clearing_capture_volume_name(kind, capture_id),
                snapshot_class,
                None,
            )
            .await
            .map(|_| ())
    }

    #[tracing::instrument(level = "debug", skip_all, fields(capture_id = %capture_id, kind = ?kind))]
    async fn keep_direct_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        snapshot_class: &str,
    ) -> anyhow::Result<super::SnapshotCreateOutcome> {
        self.sandbox_client(placement)
            .ensure_volume_snapshot(
                &kept_capture_name(kind, capture_id),
                capture_id,
                &source.pvc_name,
                snapshot_class,
                Some(VolumeMode::StandardVmLiveCheckpoint),
            )
            .await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(capture_id = %capture_id, kind = ?kind))]
    async fn wait_snapshot_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        stage: CaptureStage,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        let name = match stage {
            CaptureStage::Raw => raw_capture_name(kind, capture_id),
            CaptureStage::Kept => kept_capture_name(kind, capture_id),
        };
        self.sandbox_client(placement)
            .wait_for_volume_snapshot(&name, timeout)
            .await
    }

    async fn raw_snapshot_mode_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<VolumeMode> {
        self.sandbox_client(placement)
            .raw_capture_volume_mode(kind, capture_id)
            .await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(snapshot_id = %opts.snapshot_id, kind = ?opts.kind))]
    async fn start_clearing(
        &self,
        placement: &Placement,
        opts: &ClearingOpts<'_>,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .ensure_clearing_sandbox(opts)
            .await
    }

    async fn clearing_progress_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<ClearingProgress> {
        self.sandbox_client(placement)
            .clearing_capture_progress(kind, capture_id)
            .await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(capture_id = %capture_id, kind = ?kind))]
    async fn stop_clearing_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .stop_clearing_capture_pod(kind, capture_id, timeout)
            .await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(capture_id = %capture_id, kind = ?kind))]
    async fn delete_capture_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        kept: KeptSnapshot,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .delete_capture_objects_for(kind, capture_id, kept, timeout)
            .await
    }
}

#[cfg(test)]
#[path = "kubernetes/measurement_tests.rs"]
mod measurement_tests;

#[cfg(test)]
#[path = "kubernetes/claim_readiness_tests.rs"]
mod claim_readiness_tests;

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, Response, StatusCode};
    use serde_json::json;

    use super::*;

    /// A driver over an API server that has nothing, and the requests it saw.
    fn driver_over_empty_cluster() -> (Arc<dyn RuntimeDriver>, Arc<Mutex<Vec<String>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let seen = seen.clone();
            async move {
                let path = request.uri().path().to_string();
                seen.lock()
                    .unwrap()
                    .push(format!("{} {path}", request.method()));
                let (status, body) = if request.uri().query().is_some() {
                    let empty_list =
                        json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": []});
                    (StatusCode::OK, empty_list)
                } else {
                    let not_found = json!({"apiVersion": "v1", "kind": "Status",
                        "status": "Failure", "reason": "NotFound", "code": 404});
                    (StatusCode::NOT_FOUND, not_found)
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(service, "the-default-namespace");
        (
            KubernetesDriver::shared(client, Default::default()),
            requests,
        )
    }

    const ENV: &str = "8f0c3a52-6b1e-4f0e-9d3b-2a7c41e5d901";
    const SANDBOX: &str = "cw-pool-1000m-4096mi-80gi-1e21d64e-bhlxf";

    /// A Sandbox as a create renders it: with hosted egress on it carries
    /// broker mode; one made while it was off does not.
    /// A suspended Sandbox, with the whole broker shape when `broker`.
    fn rendered_sandbox(broker: bool) -> serde_json::Value {
        let mut sandbox = json!({
            "apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
            "metadata": {"name": SANDBOX, "namespace": "dev-sandboxes", "uid": "4f7a", "resourceVersion": "7"},
            "spec": {"operatingMode": "Suspended", "podTemplate": {"metadata": {"labels":
                {"codewire.sh/type": "workspace", "codewire.sh/environment-id": ENV}},
                "spec": {"runtimeClassName": "commodity", "containers": []}}},
        });
        if broker {
            let template = &mut sandbox["spec"]["podTemplate"];
            template["metadata"]["labels"]["codewire.sh/egress"] = json!("broker");
            template["metadata"]["annotations"] = json!({"codewire.sh/egress-fence-revision": "4"});
            template["spec"]["initContainers"] = json!([{"name": "hosted-egress-tun"}]);
        }
        sandbox
    }

    /// A driver over a cluster holding the environment's Claim, bound to
    /// `sandbox`, and the requests it saw. Any write is refused.
    fn driver_over(
        sandbox: serde_json::Value,
        hosted_egress: bool,
    ) -> (Arc<dyn RuntimeDriver>, Arc<Mutex<Vec<String>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let claim = json!({
            "apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxClaim",
            "metadata": {"name": crate::sandbox::claim_name(ENV), "namespace": "dev-sandboxes"},
            "status": {"sandbox": {"name": SANDBOX}},
        });
        let service = Router::new().fallback(move |request: Request<Body>| {
            let (seen, claim, sandbox) = (seen.clone(), claim.clone(), sandbox.clone());
            async move {
                let path = request.uri().path().to_string();
                seen.lock()
                    .unwrap()
                    .push(format!("{} {path}", request.method()));
                let (status, body) = match request.method().as_str() {
                    "GET"
                        if path.ends_with(&format!(
                            "/sandboxclaims/{}",
                            crate::sandbox::claim_name(ENV)
                        )) =>
                    {
                        (StatusCode::OK, claim)
                    }
                    "GET" if path.ends_with(&format!("/sandboxes/{SANDBOX}")) => {
                        (StatusCode::OK, sandbox)
                    }
                    _ => (
                        StatusCode::FORBIDDEN,
                        json!({"apiVersion": "v1", "kind": "Status",
                        "status": "Failure", "reason": "Forbidden", "code": 403}),
                    ),
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(service, "the-default-namespace");
        let broker = crate::sandbox::template::HostedEgressTemplate {
            stream_addr: "10.44.0.89:8089".into(),
            binding_addr: "10.44.0.87:8087".into(),
            fence_revision: "4".into(),
            gateway: crate::sandbox::template::GatewayPeer {
                namespace: "gateway-proxies".into(),
                gateway_name: "public".into(),
                gateway_namespace: "gateway".into(),
                port: 10443,
            },
            derp_tls_port: 8443,
            gateway_addr: "10.44.0.43:443".into(),
            derp_addr: "derp.example.test=10.44.0.84:8443".into(),
            cluster_dns_ip: "10.44.0.10".into(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
        };
        let rendering = KubernetesRenderConfig {
            hosted_egress: crate::egress::own_mode::HostedEgress {
                enabled: hosted_egress,
                broker: Some(broker),
            },
            ..Default::default()
        };
        (KubernetesDriver::shared(client, rendering), requests)
    }

    fn patched(requests: &Mutex<Vec<String>>) -> bool {
        requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("PATCH "))
    }

    /// #4000: an environment made while hosted egress was off, with the switch
    /// on. Its Sandbox would build a direct Pod, so a resume that no start's
    /// bootstrap refresh moved first, a repair and a re-pin are each refused
    /// with the reason, before anything is patched. Only a start moves it
    /// (`sandbox::client`'s `egress_migration`).
    #[tokio::test]
    async fn a_sandbox_made_before_hosted_egress_is_refused_a_resume_or_repair_before_any_patch() {
        let placement = Placement::new("dev-sandboxes");
        let member = Incarnation {
            name: SANDBOX.into(),
            uid: "pod-1".into(),
        };
        // The broker label alone is made before it too (#6019).
        let mut hollow = rendered_sandbox(false);
        hollow["spec"]["podTemplate"]["metadata"]["labels"]["codewire.sh/egress"] = json!("broker");
        for sandbox in [rendered_sandbox(false), hollow] {
            let (driver, requests) = driver_over(sandbox, true);
            let refusals = [
                driver
                    .scale_up_current(&placement, ENV, "img")
                    .await
                    .unwrap_err(),
                driver
                    .repin_daemon_image(&placement, ENV, "img")
                    .await
                    .unwrap_err(),
                driver
                    .replace_member(&placement, ENV, &member, "img")
                    .await
                    .unwrap_err(),
            ];
            for refusal in refusals {
                assert!(
                    refusal
                        .downcast_ref::<crate::egress::pre_switch::MadeBeforeHostedEgress>()
                        .is_some(),
                    "{refusal:#}"
                );
                assert!(format!("{refusal}").contains("stop it and start it again"));
            }
            assert!(!patched(&requests), "{:?}", requests.lock().unwrap());
        }
    }

    /// The refusal reads only what decides it: a broker-mode Sandbox, or any
    /// Sandbox with the switch off, goes on to the start's own patch.
    #[tokio::test]
    async fn a_broker_mode_sandbox_or_the_switch_off_starts_as_before() {
        let placement = Placement::new("dev-sandboxes");
        for (broker, on) in [(true, true), (false, false)] {
            let (driver, requests) = driver_over(rendered_sandbox(broker), on);
            let error = driver
                .scale_up_current(&placement, ENV, "img")
                .await
                .unwrap_err();
            assert!(
                error
                    .downcast_ref::<crate::egress::pre_switch::MadeBeforeHostedEgress>()
                    .is_none(),
                "broker {broker}, on {on}: {error:#}"
            );
            assert!(patched(&requests), "broker {broker}, on {on}");
        }
    }

    /// #3628 PR 8a: the start marks' volume read goes through the driver with
    /// the client's own reads, so a volume that is absent costs one GET and
    /// reads as `None`, and nothing is written.
    #[tokio::test]
    async fn the_marks_volume_read_is_the_clients_own() {
        let (driver, requests) = driver_over_empty_cluster();
        let probe = RuntimeProbe {
            workspace_pvc_name: "workspace-sandbox-env-1".into(),
            ..Default::default()
        };
        let created = driver
            .volume_created_at(&Placement::new("dev-sandboxes"), &probe)
            .await
            .unwrap();
        assert_eq!(created, None);
        let requests = requests.lock().unwrap();
        assert_eq!(
            *requests,
            ["GET /api/v1/namespaces/dev-sandboxes/persistentvolumeclaims/workspace-sandbox-env-1"]
        );
    }

    /// #3628 PR 8a: a member that can't be read gives no evidence, after one
    /// Pod read, so the trust report falls back to what it recorded.
    #[tokio::test]
    async fn an_unreadable_member_gives_no_evidence() {
        let (driver, requests) = driver_over_empty_cluster();
        let evidence = driver
            .member_evidence(&Placement::new("dev-sandboxes"), "sandbox-env-1")
            .await;
        assert_eq!(evidence, None);
        assert_eq!(
            *requests.lock().unwrap(),
            ["GET /api/v1/namespaces/dev-sandboxes/pods/sandbox-env-1"]
        );
    }

    /// #3628 PR 8a: a member's evidence is its Pod, then its node's zone and
    /// region labels, in two reads.
    #[tokio::test]
    async fn member_evidence_reads_the_pod_then_its_node() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let seen = seen.clone();
            async move {
                let path = request.uri().path().to_string();
                seen.lock()
                    .unwrap()
                    .push(format!("{} {path}", request.method()));
                let body = if path.ends_with("/pods/sandbox-env-1") {
                    json!({"apiVersion": "v1", "kind": "Pod",
                        "metadata": {"name": "sandbox-env-1", "namespace": "dev-sandboxes"},
                        "spec": {"runtimeClassName": "commodity", "nodeName": "node-a",
                            "containers": [{"name": "workspace", "image": "w"}]},
                        "status": {"podIP": "10.0.0.9"}})
                } else {
                    json!({"apiVersion": "v1", "kind": "Node",
                        "metadata": {"name": "node-a", "labels": {
                            "topology.kubernetes.io/zone": "zone-1",
                            "failure-domain.beta.kubernetes.io/region": "region-1"}}})
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let driver = KubernetesDriver::shared(
            kube::Client::new(service, "dev-sandboxes"),
            Default::default(),
        );
        let evidence = driver
            .member_evidence(&Placement::new("dev-sandboxes"), "sandbox-env-1")
            .await
            .unwrap();
        assert_eq!(
            (
                evidence.runtime.as_deref(),
                evidence.host.as_deref(),
                evidence.address.as_deref(),
                evidence.zone.as_deref(),
                evidence.region.as_deref(),
            ),
            (
                Some("commodity"),
                Some("node-a"),
                Some("10.0.0.9"),
                Some("zone-1"),
                Some("region-1")
            )
        );
        assert_eq!(
            *requests.lock().unwrap(),
            [
                "GET /api/v1/namespaces/dev-sandboxes/pods/sandbox-env-1",
                "GET /api/v1/nodes/node-a"
            ]
        );
    }

    /// #3628 PR 8a (cw-billing): the marks' volume time comes only from the
    /// volume bound to this claim's own incarnation: a volume whose claimRef
    /// names the same claim with another UID gives none.
    #[tokio::test]
    async fn the_marks_volume_time_is_only_this_claims_own() {
        let driver_with_volume_claimed_by = |claim_uid: &'static str| {
            let service = Router::new().fallback(move |request: Request<Body>| async move {
                let body = if request.uri().path().ends_with("/persistentvolumeclaims/workspace-sb-1") {
                    json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                        "metadata": {"name": "workspace-sb-1", "namespace": "dev-sandboxes",
                            "uid": "4d3c2b1a-0000-4000-8000-000000000001"},
                        "spec": {"volumeName": "pvc-1"}})
                } else {
                    json!({"apiVersion": "v1", "kind": "PersistentVolumeList",
                        "metadata": {"resourceVersion": "1"},
                        "items": [{"metadata": {"name": "pvc-1", "creationTimestamp": "2026-09-29T10:00:02Z"},
                            "spec": {"claimRef": {"namespace": "dev-sandboxes",
                                "name": "workspace-sb-1", "uid": claim_uid}}}]})
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            });
            KubernetesDriver::shared(
                kube::Client::new(service, "dev-sandboxes"),
                Default::default(),
            )
        };
        let probe = RuntimeProbe {
            workspace_pvc_name: "workspace-sb-1".into(),
            ..Default::default()
        };
        let placement = Placement::new("dev-sandboxes");
        let own = driver_with_volume_claimed_by("4d3c2b1a-0000-4000-8000-000000000001");
        assert_eq!(
            own.volume_created_at(&placement, &probe).await.unwrap(),
            Some("2026-09-29T10:00:02Z".parse().unwrap())
        );
        let another = driver_with_volume_claimed_by("4d3c2b1a-0000-4000-8000-000000000002");
        assert_eq!(
            another.volume_created_at(&placement, &probe).await.unwrap(),
            None
        );
    }

    /// A driver over an API server that has this one claim.
    fn driver_with_claim(status: serde_json::Value) -> Arc<dyn RuntimeDriver> {
        let service = Router::new().fallback(move |_: Request<Body>| {
            let status = status.clone();
            async move {
                let claim = json!({
                    "apiVersion": "extensions.agents.x-k8s.io/v1alpha1",
                    "kind": "SandboxClaim",
                    "metadata": {"name": "sandbox-env-1", "namespace": "dev-sandboxes"},
                    "status": status,
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(claim.to_string()))
                    .unwrap()
            }
        });
        KubernetesDriver::shared(
            kube::Client::new(service, "the-default-namespace"),
            Default::default(),
        )
    }

    #[tokio::test]
    async fn a_missing_claim_is_absent_after_reading_the_placement() {
        let (driver, requests) = driver_over_empty_cluster();

        let readiness = driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap();

        assert_eq!(readiness, ClaimReadiness::Absent);
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert!(
            requests[0].starts_with("GET ")
                && requests[0].ends_with("/namespaces/dev-sandboxes/sandboxclaims/sandbox-env-1"),
            "{requests:?}"
        );
        assert!(
            requests[1].starts_with("GET ")
                && requests[1].ends_with("/namespaces/dev-sandboxes/sandboxclaims"),
            "{requests:?}"
        );
        assert!(
            requests[2].starts_with("GET ")
                && requests[2].ends_with("/namespaces/dev-sandboxes/pods"),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn a_claims_ready_condition_decides_its_readiness() {
        let readiness = |condition| async move {
            driver_with_claim(json!({"conditions": [condition]}))
                .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
                .await
                .unwrap()
        };

        assert_eq!(
            readiness(json!({"type": "Ready", "status": "True", "reason": "Bound"})).await,
            ClaimReadiness::Ready
        );
        assert_eq!(
            readiness(json!({"type": "Ready", "status": "False", "reason": "PodPending"})).await,
            ClaimReadiness::NotReady {
                reason: "PodPending".into()
            }
        );
    }

    #[tokio::test]
    async fn streams_refuse_an_environment_with_no_claim_and_only_read_the_placement() {
        let (driver, requests) = driver_over_empty_cluster();
        let placement = Placement::new("dev-sandboxes");

        assert!(driver.ssh_stream(&placement, "env-1").await.is_err());
        assert!(driver.daemon_stream(&placement, "env-1").await.is_err());

        let requests = requests.lock().unwrap();
        assert!(!requests.is_empty());
        for request in requests.iter() {
            assert!(
                request.starts_with("GET ") && request.contains("/namespaces/dev-sandboxes/"),
                "{requests:?}"
            );
        }
    }

    /// A driver over a bound environment whose Pod has no address, so a stream
    /// falls through to a port-forward, whose request is recorded with its
    /// ports. `controller_uid` is the Sandbox the Pod says controls it.
    fn driver_over_addressless_pod(
        controller_uid: &str,
    ) -> (Arc<dyn RuntimeDriver>, Arc<Mutex<Vec<String>>>) {
        let namespace = "/namespaces/dev-sandboxes";
        let objects = [
            (
                format!(
                    "/apis/extensions.agents.x-k8s.io/v1beta1{namespace}/sandboxclaims/sandbox-env-1"
                ),
                json!({"apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxClaim",
                    "metadata": {"name": "sandbox-env-1", "namespace": "dev-sandboxes",
                        "uid": "c0ffee00-e29b-41d4-a716-446655440000"},
                    "status": {"sandbox": {"name": "sandbox-a"}}}),
            ),
            (
                format!("/apis/agents.x-k8s.io/v1beta1{namespace}/sandboxes/sandbox-a"),
                json!({"apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
                    "metadata": {"name": "sandbox-a", "namespace": "dev-sandboxes",
                        "uid": "1f4e3a52-8d2b-4c7e-9a60-5b1d2e3f4a5b", "resourceVersion": "1",
                        "annotations": {"agents.x-k8s.io/pod-name": "workspace-a"}}}),
            ),
            (
                format!("/api/v1{namespace}/pods/workspace-a"),
                json!({"apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "workspace-a", "namespace": "dev-sandboxes",
                        "uid": "7e7b20f6-0bd2-4f11-8b16-9c23d4e5f607",
                        "ownerReferences": [{"apiVersion": "agents.x-k8s.io/v1beta1",
                            "kind": "Sandbox", "name": "sandbox-a", "uid": controller_uid,
                            "controller": true}]},
                    "status": {"phase": "Running",
                        "containerStatuses": [{"name": "workspace", "ready": true,
                            "image": "", "imageID": "", "restartCount": 0}]}}),
            ),
        ];
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let seen = seen.clone();
            let objects = objects.clone();
            async move {
                seen.lock()
                    .unwrap()
                    .push(format!("{} {}", request.method(), request.uri()));
                let path = request.uri().path();
                let (status, body) = objects.iter().find(|(known, _)| known == path).map_or(
                    (
                        StatusCode::NOT_FOUND,
                        json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                            "reason": "NotFound", "code": 404}),
                    ),
                    |(_, object)| (StatusCode::OK, object.clone()),
                );
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(service, "the-default-namespace");
        (
            KubernetesDriver::shared(client, Default::default()),
            requests,
        )
    }

    const CONTROLLING_SANDBOX: &str = "1f4e3a52-8d2b-4c7e-9a60-5b1d2e3f4a5b";

    fn port_forwards(requests: &Mutex<Vec<String>>) -> Vec<String> {
        requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.contains("/portforward"))
            .cloned()
            .collect()
    }

    const STUB_POD_UID: &str = "7e7b20f6-0bd2-4f11-8b16-9c23d4e5f607";

    #[tokio::test]
    async fn the_current_member_is_the_claims_runtime_read_from_the_placement() {
        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);
        let placement = Placement::new("dev-sandboxes");

        assert_eq!(
            driver.member_name(&placement, "env-1").await.unwrap(),
            "workspace-a"
        );
        let member = driver
            .current_member(&placement, "env-1")
            .await
            .unwrap()
            .expect("a member");

        assert_eq!(member.name, "workspace-a");
        assert_eq!(member.uid, STUB_POD_UID);
        for request in requests.lock().unwrap().iter() {
            assert!(
                request.starts_with("GET ") && request.contains("/namespaces/dev-sandboxes/"),
                "{request}"
            );
        }
    }

    #[tokio::test]
    async fn workspace_logs_read_the_workspace_container_of_that_member() {
        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);

        // The stub has no log, so the read itself fails.
        assert!(
            driver
                .workspace_logs(&Placement::new("dev-sandboxes"), "workspace-a", 200)
                .await
                .is_err()
        );

        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let request = &requests[0];
        assert!(
            request.starts_with("GET /api/v1/namespaces/dev-sandboxes/pods/workspace-a/log?")
                && request.contains("container=workspace")
                && request.contains("tailLines=200")
                && request.contains("timestamps=true"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn the_runtime_log_is_read_from_the_workspace_container_bounded_in_time_and_size() {
        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);
        assert!(
            driver
                .runtime_log_since(
                    &Placement::new("dev-sandboxes"),
                    "workspace-a",
                    std::time::Duration::from_secs(90),
                    8_388_608,
                )
                .await
                .is_err()
        );
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let request = &requests[0];
        assert!(
            request.starts_with("GET /api/v1/namespaces/dev-sandboxes/pods/workspace-a/log?")
                && request.contains("container=workspace")
                && request.contains("sinceSeconds=90")
                && request.contains("limitBytes=8388608")
                && request.contains("timestamps=true"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn replacing_an_incarnation_that_is_already_gone_writes_nothing() {
        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);
        let gone = Incarnation {
            name: "workspace-a".into(),
            uid: "an-earlier-incarnation".into(),
        };

        let replacement = driver
            .replace_member(
                &Placement::new("dev-sandboxes"),
                "env-1",
                &gone,
                "support-image",
            )
            .await
            .unwrap();

        assert_eq!(replacement, MemberReplacement::AlreadyReplaced);
        for request in requests.lock().unwrap().iter() {
            assert!(request.starts_with("GET "), "{request}");
        }
    }

    #[tokio::test]
    async fn replacing_the_current_incarnation_deletes_it_in_the_placement() {
        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);
        let current = Incarnation {
            name: "workspace-a".into(),
            uid: STUB_POD_UID.into(),
        };

        let replacement = driver
            .replace_member(
                &Placement::new("dev-sandboxes"),
                "env-1",
                &current,
                "support-image",
            )
            .await
            .unwrap();

        assert_eq!(replacement, MemberReplacement::Replaced);
        let requests = requests.lock().unwrap();
        assert!(
            requests.iter().any(|request| request
                .starts_with("DELETE /api/v1/namespaces/dev-sandboxes/pods/workspace-a")),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn a_replacement_is_a_ready_member_with_another_uid() {
        let (driver, _) = driver_over_addressless_pod(CONTROLLING_SANDBOX);
        let placement = Placement::new("dev-sandboxes");
        let member = |uid: &str| Incarnation {
            name: "workspace-a".into(),
            uid: uid.into(),
        };

        let replacement = driver
            .wait_replacement(
                &placement,
                &member("an-earlier-incarnation"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(replacement.uid, STUB_POD_UID);

        // The same UID has not been replaced, however ready it is.
        assert!(
            driver
                .wait_replacement(&placement, &member(STUB_POD_UID), Duration::from_millis(1))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_ssh_and_daemon_streams_each_reach_their_own_port() {
        let placement = Placement::new("dev-sandboxes");

        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);
        // The stub can't upgrade the connection, so the stream itself fails.
        assert!(driver.ssh_stream(&placement, "env-1").await.is_err());
        let forwards = port_forwards(&requests);
        assert_eq!(forwards.len(), 1, "{forwards:?}");
        assert!(
            forwards[0].contains("/namespaces/dev-sandboxes/pods/workspace-a/portforward")
                && forwards[0].contains("ports=2222"),
            "{forwards:?}"
        );

        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);
        assert!(driver.daemon_stream(&placement, "env-1").await.is_err());
        let forwards = port_forwards(&requests);
        assert_eq!(forwards.len(), 1, "{forwards:?}");
        assert!(
            forwards[0].contains("/namespaces/dev-sandboxes/pods/workspace-a/portforward")
                && forwards[0].contains("ports=7777"),
            "{forwards:?}"
        );
    }

    #[tokio::test]
    async fn the_ssh_stream_never_reaches_a_pod_its_sandbox_does_not_control() {
        let (driver, requests) = driver_over_addressless_pod("another-sandbox-uid");

        assert!(
            driver
                .ssh_stream(&Placement::new("dev-sandboxes"), "env-1")
                .await
                .is_err()
        );

        assert_eq!(port_forwards(&requests), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_named_member_is_whatever_holds_that_name_in_the_placement() {
        // The stub's Pod is controlled by another Sandbox: a name alone says
        // nothing about control.
        let (driver, requests) = driver_over_addressless_pod("another-sandbox-uid");
        let placement = Placement::new("dev-sandboxes");

        let member = driver
            .member_named(&placement, "workspace-a")
            .await
            .unwrap()
            .expect("a member");
        assert_eq!(member.name, "workspace-a");
        assert_eq!(member.uid, STUB_POD_UID);

        assert_eq!(
            driver
                .member_named(&placement, "workspace-gone")
                .await
                .unwrap(),
            None
        );
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(
            requests[0].ends_with("/namespaces/dev-sandboxes/pods/workspace-a"),
            "{requests:?}"
        );
    }

    const OLD_SUPPORT_IMAGE: &str = "registry.test/codewire/support@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const NEW_SUPPORT_IMAGE: &str = "registry.test/codewire/support@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// Each patch's path and body.
    type Patches = Arc<Mutex<Vec<(String, String)>>>;

    /// A claim and its running Sandbox, answering a patch with the operating
    /// mode it asked for.
    fn driver_over_patchable_sandbox() -> (Arc<dyn RuntimeDriver>, Patches) {
        let sandbox = "/apis/agents.x-k8s.io/v1beta1/namespaces/dev-sandboxes/sandboxes/sandbox-a";
        let patches = Arc::new(Mutex::new(Vec::new()));
        let seen = patches.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let seen = seen.clone();
            async move {
                let path = request.uri().path().to_owned();
                let is_patch = request.method() == axum::http::Method::PATCH;
                let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let body = String::from_utf8(body.to_vec()).unwrap();
                let mode = if body.contains("Suspended") {
                    "Suspended"
                } else {
                    "Running"
                };
                if is_patch {
                    seen.lock().unwrap().push((path.clone(), body));
                }
                let object = if path == sandbox {
                    json!({"apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
                        "metadata": {"name": "sandbox-a", "namespace": "dev-sandboxes",
                            "uid": CONTROLLING_SANDBOX, "resourceVersion": "1"},
                        "spec": {"operatingMode": mode, "podTemplate": {"spec": {"volumes": [
                            {"name": crate::sandbox::template::DAEMON_VOLUME,
                                "image": {"reference": OLD_SUPPORT_IMAGE}}]}}}})
                } else {
                    json!({"apiVersion": "extensions.agents.x-k8s.io/v1beta1",
                        "kind": "SandboxClaim",
                        "metadata": {"name": "sandbox-env-1", "namespace": "dev-sandboxes",
                            "uid": "c0ffee00-e29b-41d4-a716-446655440000"},
                        "status": {"sandbox": {"name": "sandbox-a"}}})
                };
                Response::builder()
                    .header("content-type", "application/json")
                    .body(Body::from(object.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(service, "the-default-namespace");
        (
            KubernetesDriver::shared(client, Default::default()),
            patches,
        )
    }

    #[tokio::test]
    async fn the_current_runtime_is_patched_to_the_mode_asked_for_fenced_on_its_uid() {
        let placement = Placement::new("dev-sandboxes");
        for (mode, patches) in [
            ("Suspended", {
                let (driver, patches) = driver_over_patchable_sandbox();
                driver
                    .scale_down_current(&placement, "env-1")
                    .await
                    .unwrap();
                patches
            }),
            ("Running", {
                let (driver, patches) = driver_over_patchable_sandbox();
                driver
                    .scale_up_current(&placement, "env-1", NEW_SUPPORT_IMAGE)
                    .await
                    .unwrap();
                patches
            }),
        ] {
            let patches = patches.lock().unwrap();
            assert_eq!(patches.len(), 1, "{patches:?}");
            let (path, body) = &patches[0];
            assert!(
                path.ends_with("/namespaces/dev-sandboxes/sandboxes/sandbox-a"),
                "{path}"
            );
            let operations: serde_json::Value = serde_json::from_str(body).unwrap();
            let operations = operations.as_array().unwrap();
            assert_eq!(
                operations.first().unwrap(),
                &json!({"op": "test", "path": "/metadata/uid", "value": CONTROLLING_SANDBOX})
            );
            assert_eq!(
                operations.last().unwrap(),
                &json!({"op": "add", "path": "/spec/operatingMode", "value": mode})
            );
            // Only a resume re-pins the daemon.
            assert_eq!(
                body.contains(NEW_SUPPORT_IMAGE),
                mode == "Running",
                "{body}"
            );
        }
    }

    struct OneHostKey;

    #[async_trait]
    impl HostKeyStore for OneHostKey {
        async fn current_host_key(
            &self,
            _environment_id: &str,
        ) -> Result<Option<(i64, String)>, sqlx::Error> {
            Ok(Some((
                1,
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
                    .into(),
            )))
        }
    }

    #[tokio::test]
    async fn the_ssh_check_reaches_the_ssh_port_of_a_runtime_its_sandbox_controls() {
        let placement = Placement::new("dev-sandboxes");

        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);
        // The stub can't upgrade the connection, so the check itself fails.
        assert!(
            driver
                .ssh_ready(&placement, "env-1", &OneHostKey)
                .await
                .is_err()
        );
        let forwards = port_forwards(&requests);
        assert_eq!(forwards.len(), 1, "{forwards:?}");
        assert!(
            forwards[0].contains("/namespaces/dev-sandboxes/pods/workspace-a/portforward")
                && forwards[0].contains("ports=2222"),
            "{forwards:?}"
        );

        let (driver, requests) = driver_over_addressless_pod("another-sandbox-uid");
        assert!(
            driver
                .ssh_ready(&placement, "env-1", &OneHostKey)
                .await
                .is_err()
        );
        assert_eq!(port_forwards(&requests), Vec::<String>::new());
    }

    #[tokio::test]
    async fn an_exec_runs_in_the_workspace_container_of_that_exact_member() {
        let placement = Placement::new("dev-sandboxes");
        let (driver, requests) = driver_over_addressless_pod(CONTROLLING_SANDBOX);

        // The stub can't upgrade the connection, so the attachment fails.
        let attached = driver
            .start_exec(
                &placement,
                &ExecTarget {
                    member_name: "workspace-b",
                    daemon_credential: None,
                },
                &["true".to_owned()],
                "/workspace",
                &BTreeMap::new(),
            )
            .await;

        assert!(attached.is_err());
        let requests = requests.lock().unwrap();
        assert_eq!(
            requests.len(),
            1,
            "no lookup, only the attach: {requests:?}"
        );
        assert!(
            requests[0].contains("/namespaces/dev-sandboxes/pods/workspace-b/exec")
                && requests[0].contains("container=workspace"),
            "{requests:?}"
        );
    }

    const CLAIM_UID: &str = "c0ffee00-e29b-41d4-a716-446655440000";
    const PVC_UID: &str = "0a0b0c0d-1111-4222-8333-444455556666";

    fn stub_volume() -> VolumeRef {
        VolumeRef {
            claim_name: "sandbox-env-1".into(),
            claim_uid: CLAIM_UID.into(),
            recorded_pvc_name: None,
            recorded_pvc_uid: None,
        }
    }

    /// Each write's method, path and body.
    type Writes = Arc<Mutex<Vec<(String, String, String)>>>;

    /// A claim, its Sandbox, that Sandbox's running Pod and its volume of this
    /// mode, asking for 80 GiB and with `capacity_gib` so far. A write answers
    /// with the object as it was.
    fn driver_over_sized_runtime(
        volume_mode: &str,
        capacity_gib: i32,
    ) -> (Arc<dyn RuntimeDriver>, Writes) {
        driver_over_sized_runtime_with_volume_conditions(volume_mode, capacity_gib, json!([]))
    }

    fn driver_over_sized_runtime_with_volume_conditions(
        volume_mode: &str,
        capacity_gib: i32,
        volume_conditions: serde_json::Value,
    ) -> (Arc<dyn RuntimeDriver>, Writes) {
        let namespace = "/namespaces/dev-sandboxes";
        let owned_by_sandbox = json!([{"apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
            "name": "sandbox-a", "uid": CONTROLLING_SANDBOX, "controller": true}]);
        let workspace = json!({"name": "workspace", "image": "workspace:1",
            "resources": {"requests": {"cpu": "1", "memory": "1Gi"},
                "limits": {"cpu": "1", "memory": "1Gi"}}});
        let objects = [
            (
                format!(
                    "/apis/extensions.agents.x-k8s.io/v1beta1{namespace}/sandboxclaims/sandbox-env-1"
                ),
                json!({"apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxClaim",
                    "metadata": {"name": "sandbox-env-1", "namespace": "dev-sandboxes",
                        "uid": CLAIM_UID},
                    "status": {"sandbox": {"name": "sandbox-a"}}}),
            ),
            (
                format!("/apis/agents.x-k8s.io/v1beta1{namespace}/sandboxes/sandbox-a"),
                json!({"apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
                    "metadata": {"name": "sandbox-a", "namespace": "dev-sandboxes",
                        "uid": CONTROLLING_SANDBOX, "resourceVersion": "1",
                        "annotations": {"agents.x-k8s.io/pod-name": "workspace-a"},
                        "ownerReferences": [{"apiVersion": "extensions.agents.x-k8s.io/v1beta1",
                            "kind": "SandboxClaim", "name": "sandbox-env-1", "uid": CLAIM_UID,
                            "controller": true}]},
                    "spec": {"podTemplate": {"spec": {"containers": [workspace.clone()]}},
                        "volumeClaimTemplates": [{"metadata": {"name": "workspace"}}]}}),
            ),
            (
                format!("/api/v1{namespace}/pods/workspace-a"),
                json!({"apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "workspace-a", "namespace": "dev-sandboxes",
                        "uid": STUB_POD_UID, "resourceVersion": "7",
                        "ownerReferences": owned_by_sandbox},
                    "spec": {"runtimeClassName": "kata", "containers": [workspace]},
                    "status": {"phase": "Running", "podIP": "10.0.0.7",
                        "containerStatuses": [{"name": "workspace", "ready": true,
                            "image": "", "imageID": "", "restartCount": 2}]}}),
            ),
            (
                format!("/api/v1{namespace}/persistentvolumeclaims/workspace-sandbox-a"),
                json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                    "metadata": {"name": "workspace-sandbox-a", "namespace": "dev-sandboxes",
                        "uid": PVC_UID, "ownerReferences": owned_by_sandbox},
                    "spec": {"storageClassName": "fast", "volumeMode": volume_mode,
                        "resources": {"requests": {"storage": "80Gi"}}},
                    "status": {"phase": "Bound", "conditions": volume_conditions,
                        "capacity": {"storage": format!("{capacity_gib}Gi")}}}),
            ),
            (
                "/apis/storage.k8s.io/v1/storageclasses/fast".to_owned(),
                json!({"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
                    "metadata": {"name": "fast"}, "provisioner": "csi.test",
                    "allowVolumeExpansion": true}),
            ),
        ];
        let writes = Arc::new(Mutex::new(Vec::new()));
        let seen = writes.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let seen = seen.clone();
            let objects = objects.clone();
            async move {
                let method = request.method().to_string();
                let path = request.uri().path().to_owned();
                let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                    .await
                    .unwrap();
                if method != "GET" {
                    seen.lock().unwrap().push((
                        method,
                        path.clone(),
                        String::from_utf8(body.to_vec()).unwrap(),
                    ));
                }
                let object = path.strip_suffix("/resize").unwrap_or(&path);
                let (status, body) = objects.iter().find(|(known, _)| known == object).map_or(
                    (
                        StatusCode::NOT_FOUND,
                        json!({"apiVersion": "v1", "kind": "Status", "status": "Failure",
                            "reason": "NotFound", "code": 404}),
                    ),
                    |(_, object)| (StatusCode::OK, object.clone()),
                );
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(service, "the-default-namespace");
        let render_cfg = KubernetesRenderConfig {
            runtime_profile: "runc".into(),
            allow_diagnostic_runtime: true,
            ..Default::default()
        };
        (KubernetesDriver::shared(client, render_cfg), writes)
    }

    #[tokio::test]
    async fn a_volume_carries_its_mode_and_is_found_through_its_claim() {
        let placement = Placement::new("dev-sandboxes");
        for (mode, raw_block) in [("Block", true), ("Filesystem", false)] {
            let (driver, _) = driver_over_sized_runtime(mode, 80);

            let volume = driver.volume(&placement, &stub_volume()).await.unwrap();

            assert_eq!(volume.pvc_name, "workspace-sandbox-a");
            assert_eq!(volume.pvc_uid, PVC_UID);
            assert_eq!(volume.requested_disk_gb, 80);
            assert_eq!(volume.raw_block, raw_block);
        }

        let (driver, _) = driver_over_sized_runtime("Block", 80);
        let replaced = VolumeRef {
            claim_uid: "another-claim-uid".into(),
            ..stub_volume()
        };
        assert!(driver.volume(&placement, &replaced).await.is_err());
    }

    #[tokio::test]
    async fn growing_a_volume_writes_only_when_asked_and_is_fenced_on_its_uid() {
        let placement = Placement::new("dev-sandboxes");
        let (driver, writes) = driver_over_sized_runtime("Block", 80);

        assert_eq!(
            driver
                .check_volume_growth(&placement, &stub_volume(), 100)
                .await
                .unwrap()
                .pvc_uid,
            PVC_UID
        );
        let shrink = driver
            .check_volume_growth(&placement, &stub_volume(), 40)
            .await
            .unwrap_err();
        assert_eq!(
            shrink.to_string(),
            "persistent storage cannot shrink from 80 Gi to 40 Gi"
        );
        assert_eq!(*writes.lock().unwrap(), Vec::new());

        driver
            .grow_volume(&placement, &stub_volume(), 100)
            .await
            .unwrap();

        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1, "{writes:?}");
        let (method, path, body) = &writes[0];
        assert_eq!(method, "PATCH");
        assert!(
            path.ends_with("/namespaces/dev-sandboxes/persistentvolumeclaims/workspace-sandbox-a"),
            "{path}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).unwrap(),
            json!({"metadata": {"uid": PVC_UID},
                "spec": {"resources": {"requests": {"storage": "100Gi"}}}})
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_grown_block_volume_needs_a_new_member_and_a_filesystem_one_does_not() {
        let placement = Placement::new("dev-sandboxes");
        let timeout = Duration::from_secs(5);
        for (mode, growth) in [
            ("Block", VolumeGrowth::RequiresPodRestart),
            ("Filesystem", VolumeGrowth::Applied),
        ] {
            let (driver, _) = driver_over_sized_runtime(mode, 100);
            assert_eq!(
                driver
                    .wait_volume_growth(&placement, &stub_volume(), 100, timeout)
                    .await
                    .unwrap(),
                growth
            );
            driver
                .wait_volume_capacity(&placement, &stub_volume(), 100, timeout)
                .await
                .unwrap();
        }

        let (driver, _) = driver_over_sized_runtime("Filesystem", 80);
        assert!(
            driver
                .wait_volume_growth(&placement, &stub_volume(), 100, timeout)
                .await
                .is_err()
        );
        assert!(
            driver
                .wait_volume_capacity(&placement, &stub_volume(), 100, timeout)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_filesystem_volume_waiting_for_its_mount_needs_a_new_member_and_has_not_grown() {
        let placement = Placement::new("dev-sandboxes");
        let timeout = Duration::from_millis(50);
        let (driver, _) = driver_over_sized_runtime_with_volume_conditions(
            "Filesystem",
            80,
            json!([{"type": "FileSystemResizePending", "status": "True"}]),
        );

        assert_eq!(
            driver
                .wait_volume_growth(&placement, &stub_volume(), 100, timeout)
                .await
                .unwrap(),
            VolumeGrowth::RequiresPodRestart
        );
        // The capacity itself is what this wait reads, so the condition doesn't end it.
        assert!(
            driver
                .wait_volume_capacity(&placement, &stub_volume(), 100, timeout)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn resize_state_and_address_describe_the_member_its_sandbox_controls() {
        let placement = Placement::new("dev-sandboxes");
        let (driver, writes) = driver_over_sized_runtime("Block", 80);

        let state = driver.resize_state(&placement, "env-1").await.unwrap();

        assert_eq!(state.identity.name, "workspace-a");
        assert_eq!(state.identity.uid, STUB_POD_UID);
        assert_eq!(state.runtime_class_name, "kata");
        assert_eq!(state.restart_count, 2);
        assert_eq!(
            driver.member_address(&placement, "env-1").await.unwrap(),
            "10.0.0.7"
        );
        assert_eq!(*writes.lock().unwrap(), Vec::new());
    }

    #[tokio::test]
    async fn the_desired_size_is_written_to_the_claim_and_its_sandbox() {
        let (driver, writes) = driver_over_sized_runtime("Block", 80);

        driver
            .set_desired_size(&Placement::new("dev-sandboxes"), "env-1", 2000, 4096, 100)
            .await
            .unwrap();

        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 2, "{writes:?}");
        assert!(
            writes[0].1.ends_with("/sandboxclaims/sandbox-env-1"),
            "{writes:?}"
        );
        assert!(writes[1].1.ends_with("/sandboxes/sandbox-a"), "{writes:?}");
        for (_, _, body) in writes.iter() {
            assert!(body.contains("4096Mi"), "{body}");
            assert!(
                body.contains("\"cpu\":\"2\"") || body.contains("2000m"),
                "{body}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_in_place_resize_asks_this_exact_member_for_that_size() {
        let placement = Placement::new("dev-sandboxes");
        let (driver, writes) = driver_over_sized_runtime("Block", 80);

        // The stub's Pod never changes, so the wait runs out after the request.
        assert!(
            driver
                .resize_in_place(
                    &placement,
                    "env-1",
                    STUB_POD_UID,
                    2000,
                    4096,
                    Duration::from_secs(5),
                )
                .await
                .is_err()
        );
        {
            let writes = writes.lock().unwrap();
            assert_eq!(writes.len(), 1, "{writes:?}");
            let (_, path, body) = &writes[0];
            assert!(
                path.ends_with("/namespaces/dev-sandboxes/pods/workspace-a/resize"),
                "{path}"
            );
            assert!(
                body.contains(STUB_POD_UID) && body.contains("4096Mi"),
                "{body}"
            );
        }

        let (driver, writes) = driver_over_sized_runtime("Block", 80);
        assert!(
            driver
                .resize_in_place(
                    &placement,
                    "env-1",
                    "another-uid",
                    2000,
                    4096,
                    Duration::from_secs(5),
                )
                .await
                .is_err()
        );
        assert_eq!(*writes.lock().unwrap(), Vec::new());
    }

    #[tokio::test(start_paused = true)]
    async fn settling_a_failed_resize_withdraws_it_back_to_the_previous_size() {
        let (driver, writes) = driver_over_sized_runtime("Block", 80);

        // The stub's Pod never changes, so the withdrawal doesn't settle.
        let settled = driver
            .settle_failed_resize(
                &Placement::new("dev-sandboxes"),
                "env-1",
                STUB_POD_UID,
                (3000, 8192),
                (2000, 4096),
                Duration::from_secs(5),
            )
            .await;

        assert!(
            matches!(settled, FailedLiveResize::Unknown(_)),
            "{settled:?}"
        );
        let writes = writes.lock().unwrap();
        assert!(!writes.is_empty());
        for (_, path, body) in writes.iter() {
            assert!(path.ends_with("/pods/workspace-a/resize"), "{path}");
            assert!(
                body.contains("8192Mi") && !body.contains("4096Mi"),
                "{body}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn settling_a_failed_resize_leaves_a_replaced_member_alone() {
        let (driver, writes) = driver_over_sized_runtime("Block", 80);

        let settled = driver
            .settle_failed_resize(
                &Placement::new("dev-sandboxes"),
                "env-1",
                "another-uid",
                (1000, 1024),
                (2000, 4096),
                Duration::from_secs(5),
            )
            .await;

        assert!(
            matches!(settled, FailedLiveResize::Unknown(_)),
            "{settled:?}"
        );
        assert_eq!(*writes.lock().unwrap(), Vec::new());
    }

    /// An API server where every snapshot is ready, recording what is written.
    /// Everything else is absent.
    fn driver_over_ready_snapshots(source_mode: &str) -> (Arc<dyn RuntimeDriver>, Writes) {
        let source_mode = source_mode.to_owned();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let seen = writes.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let seen = seen.clone();
            let source_mode = source_mode.clone();
            async move {
                let method = request.method().to_string();
                let path = request.uri().path().to_owned();
                let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                    .await
                    .unwrap();
                if method != "GET" {
                    seen.lock().unwrap().push((
                        method.clone(),
                        path.clone(),
                        String::from_utf8(body.to_vec()).unwrap(),
                    ));
                }
                let name = path.rsplit('/').next().unwrap_or_default().to_owned();
                let snapshot = json!({"apiVersion": "snapshot.storage.k8s.io/v1",
                    "kind": "VolumeSnapshot",
                    "metadata": {"name": name, "namespace": "dev-sandboxes", "labels": {
                        crate::sandbox::snapshots::LABEL_SOURCE_VOLUME_MODE: source_mode}},
                    "status": {"readyToUse": true, "restoreSize": name}});
                let found = path.contains("/volumesnapshots")
                    && (method == "POST" || path.contains("/volumesnapshots/"));
                let (status, body) = if found && method != "DELETE" {
                    (StatusCode::OK, snapshot)
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        json!({"apiVersion": "v1", "kind": "Status",
                        "status": "Failure", "reason": "NotFound", "code": 404}),
                    )
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(service, "the-default-namespace");
        let render_cfg = KubernetesRenderConfig {
            runtime_profile: "runc".into(),
            allow_diagnostic_runtime: true,
            ..Default::default()
        };
        (KubernetesDriver::shared(client, render_cfg), writes)
    }

    fn stub_volume_identity(raw_block: bool) -> VolumeIdentity {
        VolumeIdentity {
            pvc_name: "workspace-sandbox-a".into(),
            pvc_uid: PVC_UID.into(),
            storage_class_name: "fast".into(),
            requested_disk_gb: 80,
            applied_disk_gb: Some(80),
            filesystem_resize_pending: false,
            expansion_allowed: true,
            raw_block,
            confidential: false,
        }
    }

    #[tokio::test]
    async fn the_raw_snapshot_is_of_the_source_volume_and_records_its_mode() {
        let placement = Placement::new("dev-sandboxes");
        for mode in [
            VolumeMode::Block,
            VolumeMode::Filesystem,
            VolumeMode::StandardVm,
        ] {
            let (driver, writes) = driver_over_ready_snapshots("");
            let source = stub_volume_identity(mode == VolumeMode::Block);
            driver
                .snapshot_volume(&placement, "snap-1", &source, mode, "class-a")
                .await
                .unwrap();

            let writes = writes.lock().unwrap();
            assert_eq!(writes.len(), 1, "{writes:?}");
            let (method, path, body) = &writes[0];
            assert_eq!(method, "POST");
            assert!(
                path.contains("/namespaces/dev-sandboxes/volumesnapshots"),
                "{path}"
            );
            let body: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(
                body.pointer("/metadata/name").unwrap(),
                raw_snapshot_name("snap-1").as_str()
            );
            assert_eq!(
                body.pointer("/spec/source/persistentVolumeClaimName")
                    .unwrap(),
                "workspace-sandbox-a"
            );
            assert_eq!(
                body.pointer("/spec/volumeSnapshotClassName").unwrap(),
                "class-a"
            );
            assert_eq!(
                body.pointer("/metadata/labels").unwrap()
                    [crate::sandbox::snapshots::LABEL_SOURCE_VOLUME_MODE],
                mode.as_str()
            );
        }
    }

    #[tokio::test]
    async fn the_kept_snapshot_is_of_the_cleared_volume_and_never_the_source() {
        let (driver, writes) = driver_over_ready_snapshots("");

        driver
            .keep_cleared_volume(&Placement::new("dev-sandboxes"), "snap-1", "class-a")
            .await
            .unwrap();

        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1, "{writes:?}");
        let body: serde_json::Value = serde_json::from_str(&writes[0].2).unwrap();
        assert_eq!(
            body.pointer("/metadata/name").unwrap(),
            kept_snapshot_name("snap-1").as_str()
        );
        assert_eq!(
            body.pointer("/spec/volumeSnapshotClassName").unwrap(),
            "class-a"
        );
        assert_eq!(
            body.pointer("/spec/source/persistentVolumeClaimName")
                .unwrap(),
            clearing_volume_name("snap-1").as_str()
        );
    }

    #[tokio::test]
    async fn each_stage_waits_for_its_own_snapshot_and_the_raw_one_gives_the_mode() {
        let placement = Placement::new("dev-sandboxes");
        let (driver, _) = driver_over_ready_snapshots("Block");
        let timeout = Duration::from_secs(5);

        // The stub reports each snapshot's name as its size.
        assert_eq!(
            driver
                .wait_snapshot(&placement, "snap-1", CaptureStage::Raw, timeout)
                .await
                .unwrap(),
            raw_snapshot_name("snap-1")
        );
        assert_eq!(
            driver
                .wait_snapshot(&placement, "snap-1", CaptureStage::Kept, timeout)
                .await
                .unwrap(),
            kept_snapshot_name("snap-1")
        );
        assert_eq!(
            driver
                .raw_snapshot_mode(&placement, "snap-1")
                .await
                .unwrap(),
            VolumeMode::Block
        );
    }

    #[tokio::test]
    async fn a_clearing_that_has_not_started_is_pending_and_stopping_it_is_done() {
        let placement = Placement::new("dev-sandboxes");
        let (driver, writes) = driver_over_ready_snapshots("");

        assert_eq!(
            driver
                .clearing_progress(&placement, "snap-1")
                .await
                .unwrap(),
            ClearingProgress::Pending
        );
        driver
            .stop_clearing(&placement, "snap-1", Duration::from_secs(5))
            .await
            .unwrap();

        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 2, "{writes:?}");
        assert_eq!(writes[0].0, "PATCH");
        assert!(writes[0].2.contains("Suspended"), "{writes:?}");
        assert_eq!(writes[1].0, "DELETE");
        assert!(
            writes[1].1.ends_with("/pods/cw-snap-snap-1-clear"),
            "{writes:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn deleting_a_capture_keeps_the_kept_snapshot_only_when_asked() {
        let placement = Placement::new("dev-sandboxes");
        let deleted_kept = |writes: &Writes| {
            writes
                .lock()
                .unwrap()
                .iter()
                .any(|(_, path, _)| path.ends_with(&kept_snapshot_name("snap-1")))
        };
        for (kept, deleted) in [(KeptSnapshot::Retain, false), (KeptSnapshot::Delete, true)] {
            let (driver, writes) = driver_over_ready_snapshots("");

            // The stub keeps answering for a deleted snapshot, so the wait ends in error.
            let _ = driver
                .delete_capture(&placement, "snap-1", kept, Duration::from_secs(5))
                .await;

            assert_eq!(deleted_kept(&writes), deleted);
            assert!(
                writes
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(method, path, _)| method == "DELETE"
                        && path.ends_with(&raw_snapshot_name("snap-1"))),
                "the raw snapshot always goes"
            );
        }
    }

    #[tokio::test]
    async fn probe_reads_the_placement_and_finds_nothing_in_one_request() {
        let (driver, requests) = driver_over_empty_cluster();

        let probe = driver
            .probe(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap();

        assert!(!probe.claim_exists);
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert!(
            requests[0].starts_with("GET ")
                && requests[0].contains("/namespaces/dev-sandboxes/sandboxclaims/"),
            "{requests:?}"
        );
        assert!(
            requests[1].starts_with("GET ")
                && requests[1].ends_with("/namespaces/dev-sandboxes/sandboxclaims"),
            "{requests:?}"
        );
        assert!(
            requests[2].starts_with("GET ")
                && requests[2].ends_with("/namespaces/dev-sandboxes/pods"),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn listing_members_reads_the_placement_in_one_request() {
        let (driver, requests) = driver_over_empty_cluster();

        let members = driver
            .list_members(&Placement::new("dev-sandboxes"))
            .await
            .unwrap();

        assert!(members.is_empty());
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(
            requests[0].starts_with("GET ")
                && requests[0].ends_with("/namespaces/dev-sandboxes/pods"),
            "{requests:?}"
        );
        assert!(
            requests[1].starts_with("GET ")
                && requests[1].ends_with("/namespaces/dev-sandboxes/sandboxes"),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn members_are_read_from_the_placement_with_the_known_member_rechecked() {
        let (driver, requests) = driver_over_empty_cluster();

        let members = driver
            .members(&Placement::new("dev-sandboxes"), "env-1", "known-pod")
            .await
            .unwrap();

        assert!(members.is_empty());
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(
            requests[0].ends_with("/namespaces/dev-sandboxes/pods")
                && requests[1].ends_with("/namespaces/dev-sandboxes/pods/known-pod"),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn scaling_down_acts_only_on_the_claims_placement() {
        let (driver, requests) = driver_over_empty_cluster();
        let claim = ClaimRef {
            placement: Placement::new("dev-sandboxes"),
            environment_id: "env-1".into(),
            organization_id: "org-1".into(),
            operation_generation: 3,
            name: "claim-1".into(),
            uid: "claim-uid-1".into(),
        };

        // There is no claim to own, so it refuses after reading only.
        assert!(driver.scale_down(&claim).await.is_err());

        let requests = requests.lock().unwrap();
        assert!(!requests.is_empty());
        for request in requests.iter() {
            assert!(
                request.starts_with("GET ") && request.contains("/namespaces/dev-sandboxes/"),
                "{requests:?}"
            );
        }
    }

    /// An API server holding nothing, where creating a SandboxWarmPool fails
    /// if `pools_fail`, recording every write.
    fn driver_over_claimable_cluster(pools_fail: bool) -> (Arc<dyn RuntimeDriver>, Writes) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let seen = writes.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let seen = seen.clone();
            async move {
                let method = request.method().to_string();
                let path = request.uri().path().to_owned();
                let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let body = String::from_utf8(body.to_vec()).unwrap();
                if method != "GET" {
                    seen.lock()
                        .unwrap()
                        .push((method.clone(), path.clone(), body.clone()));
                }
                let (status, body) = match method.as_str() {
                    "GET" if path.ends_with("/volumesnapshots/cw-snap-snap-77gi") => (
                        StatusCode::OK,
                        json!({
                            "apiVersion": "snapshot.storage.k8s.io/v1",
                            "kind": "VolumeSnapshot",
                            "metadata": { "name": "cw-snap-snap-77gi", "namespace": "dev-sandboxes" },
                            "status": { "readyToUse": true, "restoreSize": "77Gi" },
                        }),
                    ),
                    "POST" if pools_fail && path.ends_with("/sandboxwarmpools") => (
                        StatusCode::FORBIDDEN,
                        json!({"apiVersion": "v1", "kind": "Status",
                            "status": "Failure", "reason": "Forbidden", "code": 403}),
                    ),
                    "POST" => {
                        let mut created: serde_json::Value = serde_json::from_str(&body).unwrap();
                        created["metadata"]["uid"] = json!("claim-uid");
                        (StatusCode::CREATED, created)
                    }
                    "DELETE" => (
                        StatusCode::OK,
                        json!({"apiVersion": "v1", "kind": "Status", "status": "Success"}),
                    ),
                    _ => (
                        StatusCode::NOT_FOUND,
                        json!({"apiVersion": "v1", "kind": "Status",
                            "status": "Failure", "reason": "NotFound", "code": 404}),
                    ),
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(service, "the-default-namespace");
        let render_cfg = KubernetesRenderConfig {
            runtime_profile: "runc".into(),
            allow_diagnostic_runtime: true,
            ..Default::default()
        };
        (KubernetesDriver::shared(client, render_cfg), writes)
    }

    /// An environment `env-1` whose template is `workspace-env-1`.
    fn cold_intent() -> RenderingIntent {
        RenderingIntent {
            image: "registry.test/team/app:1".into(),
            template_base: "workspace".into(),
            isolation: crate::runtime::Isolation::Standard,
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_opted_in: false,
            prewarm_browser: false,
            runtime_profile: "runc".into(),
            shape: crate::runtime::WorkspaceShape {
                cpu_millicores: 1000,
                memory_mib: 2048,
                disk_gib: 10,
            },
            identity: crate::runtime::RenderingIdentity {
                environment_id: "env-1".into(),
                organization_id: "org-1".into(),
                operation_generation: 7,
                projection_selection_sha256: None,
                earlier_projection_selection_sha256: Vec::new(),
                managed_credential_clients: Default::default(),
                source_snapshot_id: None,
                source_capture_kind: None,
                vm_restore_generation: None,
                confidential_storage_manifest_uri: String::new(),
            },
        }
    }

    fn cold_claim_opts() -> ClaimOpts {
        ClaimOpts {
            environment_id: "env-1".into(),
            org_id: "org-1".into(),
            operation_generation: 7,
            template_ref: "workspace-env-1".into(),
            warm_pool_ref: shadow_warm_pool_name("workspace-env-1"),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_pool_claim_names_only_its_pool_and_a_cold_one_the_environments_own() {
        let placement = Placement::new("dev-sandboxes");
        for (pick, pool) in [
            (Pick::Pool("cw-pool-a".into()), "cw-pool-a".to_owned()),
            (Pick::Cold, shadow_warm_pool_name("workspace-env-1")),
        ] {
            let (driver, writes) = driver_over_claimable_cluster(false);
            let claim = driver
                .claim(&placement, &cold_claim_opts(), &pick)
                .await
                .unwrap();
            assert_eq!(
                claim,
                ClaimRef {
                    placement: placement.clone(),
                    environment_id: "env-1".into(),
                    organization_id: "org-1".into(),
                    operation_generation: 7,
                    name: "sandbox-env-1".into(),
                    uid: "claim-uid".into(),
                }
            );
            let writes = writes.lock().unwrap();
            assert_eq!(writes.len(), 1, "{writes:?}");
            let (method, path, body) = &writes[0];
            assert_eq!(method, "POST");
            assert!(
                path.ends_with("/namespaces/dev-sandboxes/sandboxclaims"),
                "{path}"
            );
            let body: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(
                body["spec"]["warmPoolRef"]["name"],
                pool.as_str(),
                "{pick:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_cold_claim_is_prepared_with_its_template_then_its_shadow_pool() {
        let placement = Placement::new("dev-sandboxes");
        let rendering = cold_intent();
        let (driver, writes) = driver_over_claimable_cluster(false);
        driver
            .prepare_cold_claim(&placement, &rendering, &cold_claim_opts(), None)
            .await
            .unwrap();
        let writes_of = |writes: &Writes| -> Vec<String> {
            writes
                .lock()
                .unwrap()
                .iter()
                .map(|(method, path, _)| {
                    let resource = path.split("/namespaces/").nth(1).unwrap_or(path);
                    format!("{method} {resource}")
                })
                .collect()
        };
        assert_eq!(
            writes_of(&writes),
            [
                "POST dev-sandboxes/sandboxtemplates",
                "POST dev-sandboxes/sandboxwarmpools",
            ]
        );

        // A shadow pool that can't be made takes its template with it, and
        // says which step failed.
        let (driver, writes) = driver_over_claimable_cluster(true);
        let error = driver
            .prepare_cold_claim(&placement, &rendering, &cold_claim_opts(), None)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").starts_with("shadow pool: "),
            "{error:#}"
        );
        assert_eq!(
            writes_of(&writes),
            [
                "POST dev-sandboxes/sandboxtemplates",
                "POST dev-sandboxes/sandboxwarmpools",
                "DELETE dev-sandboxes/sandboxtemplates/workspace-env-1",
            ]
        );
    }

    #[tokio::test]
    async fn a_cold_claim_from_a_snapshot_floors_pvc_storage_to_restore_size() {
        let placement = Placement::new("dev-sandboxes");
        let mut rendering = cold_intent();
        rendering.shape.disk_gib = 60;
        rendering.identity.source_snapshot_id = Some("snap-77gi".into());
        let (driver, writes) = driver_over_claimable_cluster(false);
        driver
            .prepare_cold_claim(&placement, &rendering, &cold_claim_opts(), None)
            .await
            .unwrap();
        let writes = writes.lock().unwrap();
        let template_body: serde_json::Value = serde_json::from_str(&writes[0].2).unwrap();
        assert_eq!(
            template_body.pointer("/spec/volumeClaimTemplates/0/spec/resources/requests/storage"),
            Some(&json!("77Gi"))
        );
        assert_eq!(
            template_body.pointer("/spec/volumeClaimTemplates/0/spec/dataSource/name"),
            Some(&json!("cw-snap-snap-77gi"))
        );
        assert_eq!(
            template_body.pointer("/spec/podTemplate/metadata/annotations/codewire.sh~1disk-gib"),
            Some(&json!("60"))
        );
    }

    /// The claim must name the environment's own template: anything else is
    /// refused before a write.
    #[tokio::test]
    async fn a_cold_claim_for_another_template_writes_nothing() {
        let (driver, writes) = driver_over_claimable_cluster(false);
        let claim = ClaimOpts {
            template_ref: "workspace-env-2".into(),
            ..cold_claim_opts()
        };
        let error = driver
            .prepare_cold_claim(
                &Placement::new("dev-sandboxes"),
                &cold_intent(),
                &claim,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "claim template does not match environment-scoped daemon template"
        );
        assert!(writes.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn withdrawing_a_pool_born_claim_removes_its_bridge_before_the_claim() {
        let (driver, writes) = driver_over_claimable_cluster(false);
        let observed = PoolBornClaim {
            claim_uid: "claim-uid".into(),
            pool: "cw-pool-a".into(),
            sandbox: Some(("cw-pool-a-x".into(), "sandbox-uid".into())),
        };
        driver
            .withdraw_pool_born_claim(
                &Placement::new("dev-sandboxes"),
                "env-1",
                &observed,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        let writes = writes.lock().unwrap();
        assert!(!writes.is_empty(), "{writes:?}");
        assert!(
            writes[0].1.contains("/networkpolicies"),
            "the bridge goes first: {writes:?}"
        );
        assert!(
            writes.iter().all(|(method, _, _)| method == "DELETE"),
            "{writes:?}"
        );
        // The claim is absent, so only the observed Sandbox is deleted, by UID.
        let (_, path, body) = writes.last().unwrap();
        assert!(path.ends_with("/sandboxes/cw-pool-a-x"), "{path}");
        assert!(body.contains("sandbox-uid"), "{body}");
    }

    #[tokio::test]
    async fn a_terminal_member_is_looked_for_only_in_the_placement() {
        let (driver, requests) = driver_over_empty_cluster();
        assert_eq!(
            driver
                .terminal_member(&Placement::new("dev-sandboxes"), "env-1")
                .await
                .unwrap(),
            None
        );
        let requests = requests.lock().unwrap();
        assert!(!requests.is_empty());
        assert!(
            requests
                .iter()
                .all(|request| request == "GET /api/v1/namespaces/dev-sandboxes/pods"),
            "{requests:?}"
        );
    }

    /// The measured runtime is seen on the exact incarnation through its
    /// confidential init-data annotation.
    #[tokio::test]
    async fn a_measured_runtime_is_waited_for_on_that_exact_incarnation() {
        let service = Router::new().fallback(move |request: Request<Body>| async move {
            let path = request.uri().path().to_owned();
            let pod = json!({"apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "sandbox-a", "namespace": "dev-sandboxes", "uid": "pod-uid",
                    "annotations": {KATA_COCO_INIT_DATA_ANNOTATION_KEY: "measured"}}});
            let (status, body) = if path == "/api/v1/namespaces/dev-sandboxes/pods/sandbox-a" {
                (StatusCode::OK, pod)
            } else {
                (
                    StatusCode::NOT_FOUND,
                    json!({"apiVersion": "v1", "kind": "Status",
                        "status": "Failure", "reason": "NotFound", "code": 404}),
                )
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        });
        let driver = KubernetesDriver::shared(
            kube::Client::new(service, "the-default-namespace"),
            Default::default(),
        );
        let placement = Placement::new("dev-sandboxes");
        let member = Incarnation {
            name: "sandbox-a".into(),
            uid: "pod-uid".into(),
        };
        driver
            .wait_measured_runtime(&placement, &member, "measured", Duration::from_secs(1))
            .await
            .unwrap();
        // Another incarnation under the name is never taken for this one.
        let replaced = Incarnation {
            name: "sandbox-a".into(),
            uid: "another-uid".into(),
        };
        assert!(
            driver
                .wait_measured_runtime(&placement, &replaced, "measured", Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            driver
                .wait_measured_runtime(&placement, &member, "other", Duration::from_millis(300))
                .await
                .is_err()
        );
    }
}
