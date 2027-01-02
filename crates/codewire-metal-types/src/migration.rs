//! Cryptographic epoch-fenced live migration protocol & state machine (#8109).
//!
//! Enforces Guardrail #4 (Design Guardrail #3): session-preserving live
//! migration MUST enforce cryptographic epoch fencing BEFORE the target VM
//! unpauses so a stale or partitioned source worker can never replay traffic,
//! attest credentials, or hijack active SSH/egress sessions post-cutover.
//!
//! Authority separation:
//! - [`EpochAuthority`] holds an Ed25519 signing key on the control plane
//!   (`MetalDriver`) and mints monotonically increasing [`EpochCertificate`]s.
//! - [`EpochVerifier`] holds only the public verifying key and is distributed
//!   to `cw-metal-worker` nodes and the eBPF/overlay dataplane so a
//!   compromised source worker can never forge a higher-epoch certificate.

use std::net::Ipv4Addr;

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use rand::{RngCore as _, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroize as _;

use crate::error::WorkerError;
use crate::overlay::OverlayRouteEntry;
use crate::types::{LaunchMode, VmPhase, VmRecord, VmResources, validate_vm_id};

/// Domain separator prefixed to every Ed25519 epoch certificate transcript.
pub const EPOCH_CERT_DOMAIN_SEPARATOR: &str = "codewire.metal.migration.epoch.v1";

/// Initial migration epoch assigned when a VM is first created.
pub const INITIAL_MIGRATION_EPOCH: u64 = 1;

/// Default validity window (seconds) for an issued [`EpochCertificate`].
pub const DEFAULT_EPOCH_CERT_TTL_SECS: i64 = 300;

/// Cryptographically signed ownership proof binding a VM's stable tenant-scoped
/// virtual IP and migration epoch to a single authorized `cw-metal-worker` node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochCertificate {
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub epoch: u64,
    pub owner_node: String,
    pub previous_owner_node: Option<String>,
    pub migration_id: String,
    pub issued_at_unix_secs: i64,
    pub expires_at_unix_secs: i64,
    pub signature_hex: String,
}

impl EpochCertificate {
    /// Deterministic length-prefixed signing transcript so no two field
    /// combinations can ever collide or be reordered.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        push_len_prefixed(&mut buf, EPOCH_CERT_DOMAIN_SEPARATOR.as_bytes());
        push_len_prefixed(&mut buf, self.vm_id.as_bytes());
        push_len_prefixed(&mut buf, self.organization_id.as_bytes());
        buf.extend_from_slice(&self.tenant_vni.to_be_bytes());
        buf.extend_from_slice(&self.virtual_ip.octets());
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        push_len_prefixed(&mut buf, self.owner_node.as_bytes());
        match &self.previous_owner_node {
            Some(prev) => {
                buf.push(1);
                push_len_prefixed(&mut buf, prev.as_bytes());
            }
            None => buf.push(0),
        }
        push_len_prefixed(&mut buf, self.migration_id.as_bytes());
        buf.extend_from_slice(&self.issued_at_unix_secs.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_unix_secs.to_be_bytes());
        buf
    }
}

/// Parameters for minting a signed [`EpochCertificate`].
#[derive(Clone, Debug)]
pub struct EpochIssueParams {
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub epoch: u64,
    pub owner_node: String,
    pub previous_owner_node: Option<String>,
    pub migration_id: String,
    pub now_unix_secs: i64,
    pub ttl_secs: i64,
}

/// Control-plane Ed25519 signing authority held by `MetalDriver`.
#[derive(Clone)]
pub struct EpochAuthority {
    signing_key: SigningKey,
}

impl std::fmt::Debug for EpochAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochAuthority")
            .field("verifying_key", &self.verifying_key_hex())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl EpochAuthority {
    /// Generate a fresh random Ed25519 epoch signing key using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    /// Construct an authority from a 32-byte Ed25519 seed (for deterministic
    /// tests or OpenBao-injected control-plane keys).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Construct an authority from a 64-character hex-encoded 32-byte Ed25519
    /// seed, zeroizing temporary key buffers before returning.
    pub fn from_seed_hex(hex_str: &str) -> Result<Self, WorkerError> {
        let mut decoded = decode_hex(hex_str.trim()).map_err(|err| {
            WorkerError::EpochFencingViolation(format!("invalid epoch authority seed hex: {err}"))
        })?;
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err(WorkerError::EpochFencingViolation(
                "epoch authority seed must be exactly 32 bytes (64 hex chars)".into(),
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&decoded);
        decoded.zeroize();
        let authority = Self::from_seed(seed);
        seed.zeroize();
        Ok(authority)
    }

    /// Export the public [`EpochVerifier`] distributed to workers and the
    /// overlay dataplane.
    pub fn verifier(&self) -> EpochVerifier {
        EpochVerifier {
            verifying_key: self.signing_key.verifying_key(),
        }
    }

    /// Hex-encoded 32-byte Ed25519 public key.
    pub fn verifying_key_hex(&self) -> String {
        encode_hex(self.signing_key.verifying_key().as_bytes())
    }

    /// Derive a domain-separated [`crate::capability::CapabilityAuthority`]
    /// backed by this authority's Ed25519 signing key.
    pub fn to_capability_authority(&self) -> crate::capability::CapabilityAuthority {
        crate::capability::CapabilityAuthority::from_signing_key(self.signing_key.clone())
    }

    /// Mint a cryptographically signed [`EpochCertificate`].
    pub fn issue_certificate(
        &self,
        params: EpochIssueParams,
    ) -> Result<EpochCertificate, WorkerError> {
        validate_vm_id(&params.vm_id).map_err(WorkerError::InvalidRequest)?;
        if params.organization_id.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "organization_id must be non-empty".into(),
            ));
        }
        if params.tenant_vni == 0 || params.tenant_vni > 0x00FF_FFFF {
            return Err(WorkerError::InvalidRequest(format!(
                "tenant_vni {} must be in 1..=16777215",
                params.tenant_vni
            )));
        }
        if params.epoch == 0 {
            return Err(WorkerError::EpochFencingViolation(
                "migration epoch must be >= 1".into(),
            ));
        }
        if params.owner_node.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "owner_node must be non-empty".into(),
            ));
        }
        if params.ttl_secs <= 0 {
            return Err(WorkerError::InvalidRequest(
                "epoch certificate ttl_secs must be positive".into(),
            ));
        }
        let expires_at_unix_secs = params
            .now_unix_secs
            .checked_add(params.ttl_secs)
            .ok_or_else(|| {
                WorkerError::InvalidRequest("epoch certificate expiry timestamp overflow".into())
            })?;

        let mut cert = EpochCertificate {
            vm_id: params.vm_id,
            organization_id: params.organization_id,
            tenant_vni: params.tenant_vni,
            virtual_ip: params.virtual_ip,
            epoch: params.epoch,
            owner_node: params.owner_node,
            previous_owner_node: params.previous_owner_node,
            migration_id: params.migration_id,
            issued_at_unix_secs: params.now_unix_secs,
            expires_at_unix_secs,
            signature_hex: String::new(),
        };
        let transcript = cert.canonical_signing_bytes();
        let signature = self.signing_key.sign(&transcript);
        cert.signature_hex = encode_hex(&signature.to_bytes());
        Ok(cert)
    }

    /// Sign a [`SignedInlineBinding`] in-place with this control-plane Ed25519
    /// authority (#8109).
    pub fn sign_inline_binding(
        &self,
        binding: &mut codewire_vmm_guest_probe::hosted_control::SignedInlineBinding,
    ) {
        let transcript = binding.canonical_signing_bytes();
        let signature = self.signing_key.sign(&transcript);
        binding.signature_hex = encode_hex(&signature.to_bytes());
    }
}

/// Public-key-only verifier held by `cw-metal-worker` nodes and the overlay
/// dataplane. Cannot mint certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochVerifier {
    verifying_key: VerifyingKey,
}

impl EpochVerifier {
    pub fn from_public_key_hex(hex_str: &str) -> Result<Self, WorkerError> {
        let bytes = decode_hex(hex_str).map_err(|err| {
            WorkerError::EpochFencingViolation(format!("invalid epoch verifier key hex: {err}"))
        })?;
        let key_bytes: [u8; 32] = bytes.try_into().map_err(|_| {
            WorkerError::EpochFencingViolation(
                "epoch verifier public key must be exactly 32 bytes".into(),
            )
        })?;
        let verifying_key = VerifyingKey::from_bytes(&key_bytes).map_err(|err| {
            WorkerError::EpochFencingViolation(format!("invalid Ed25519 verifying key: {err}"))
        })?;
        Ok(Self { verifying_key })
    }

    pub fn verifying_key_hex(&self) -> String {
        encode_hex(self.verifying_key.as_bytes())
    }

    /// Export a domain-separated [`crate::capability::CapabilityVerifier`]
    /// trusting this verifier's Ed25519 public key.
    pub fn to_capability_verifier(&self) -> crate::capability::CapabilityVerifier {
        crate::capability::CapabilityVerifier::from_verifying_key(self.verifying_key)
    }

    /// Verify the Ed25519 signature, non-zero epoch, and validity window of
    /// `cert` at `now_unix_secs`.
    pub fn verify_certificate(
        &self,
        cert: &EpochCertificate,
        now_unix_secs: i64,
    ) -> Result<(), WorkerError> {
        self.verify_certificate_inner(cert, Some(now_unix_secs))
    }

    /// Verify the Ed25519 signature and structural invariants of `cert`
    /// without enforcing the short-lived `expires_at_unix_secs` freshness
    /// window.
    ///
    /// Used when reconciling authoritative full-state snapshots (Valkey
    /// `HGETALL` or orchestration fallback), where long-lived VMs legitimately
    /// retain the certificate minted at their last epoch transition.
    pub fn verify_certificate_ignoring_expiry(
        &self,
        cert: &EpochCertificate,
    ) -> Result<(), WorkerError> {
        self.verify_certificate_inner(cert, None)
    }

    fn verify_certificate_inner(
        &self,
        cert: &EpochCertificate,
        now_unix_secs: Option<i64>,
    ) -> Result<(), WorkerError> {
        if cert.epoch == 0 {
            return Err(WorkerError::EpochFencingViolation(
                "epoch certificate has zero epoch".into(),
            ));
        }
        if cert.expires_at_unix_secs < cert.issued_at_unix_secs {
            return Err(WorkerError::EpochFencingViolation(
                "epoch certificate expiry precedes issued_at".into(),
            ));
        }
        if let Some(now) = now_unix_secs
            && now > cert.expires_at_unix_secs
        {
            return Err(WorkerError::EpochFencingViolation(format!(
                "epoch certificate for VM {} epoch {} expired at {}",
                cert.vm_id, cert.epoch, cert.expires_at_unix_secs
            )));
        }
        let sig_bytes = decode_hex(&cert.signature_hex).map_err(|err| {
            WorkerError::EpochFencingViolation(format!("malformed certificate signature: {err}"))
        })?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            WorkerError::EpochFencingViolation("Ed25519 signature must be exactly 64 bytes".into())
        })?;
        let signature = Signature::from_bytes(&sig_array);
        let transcript = cert.canonical_signing_bytes();
        self.verifying_key
            .verify(&transcript, &signature)
            .map_err(|_| {
                WorkerError::EpochFencingViolation(format!(
                    "invalid Ed25519 signature on epoch certificate for VM {} epoch {}",
                    cert.vm_id, cert.epoch
                ))
            })?;
        Ok(())
    }

    /// Verify a [`SignedInlineBinding`]'s structure, expiry window, and Ed25519
    /// signature against this control-plane public key (#8109).
    pub fn verify_inline_binding(
        &self,
        binding: &codewire_vmm_guest_probe::hosted_control::SignedInlineBinding,
        now_unix_secs: i64,
    ) -> Result<(), WorkerError> {
        binding.validate().map_err(|err| {
            WorkerError::EpochFencingViolation(format!("invalid inline binding fields: {err}"))
        })?;
        if now_unix_secs > binding.expires_at_unix_secs {
            return Err(WorkerError::EpochFencingViolation(format!(
                "inline binding for env {} expired at {}",
                binding.environment_id, binding.expires_at_unix_secs
            )));
        }
        let sig_bytes = decode_hex(&binding.signature_hex).map_err(|err| {
            WorkerError::EpochFencingViolation(format!("malformed inline binding signature: {err}"))
        })?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            WorkerError::EpochFencingViolation("Ed25519 signature must be exactly 64 bytes".into())
        })?;
        let signature = Signature::from_bytes(&sig_array);
        let transcript = binding.canonical_signing_bytes();
        self.verifying_key
            .verify_strict(&transcript, &signature)
            .map_err(|_| {
                WorkerError::EpochFencingViolation(format!(
                    "invalid Ed25519 signature on inline binding for env {}",
                    binding.environment_id
                ))
            })?;
        Ok(())
    }
}

/// Strictly ordered phases of a zero-drop live migration cutover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPhase {
    /// Reserving resources and staging the paused receiver VMM on target.
    PreparingTarget,
    /// Target receiver VMM is staged in `Paused` state; source still runs.
    TargetStaged,
    /// Streaming live guest memory and device state from source to target
    /// (`vm.send-migration` -> `vm.receive-migration`).
    TransferringState,
    /// Pausing source VMM and finalizing dirty state before fencing.
    QuiescingSource,
    /// Source VMM has been fenced (terminated + credentials wiped + route detached).
    SourceFenced,
    /// Overlay dataplane atomically switched the stable VIP to target at `epoch + 1`.
    OverlayCutoverCommitted,
    /// Target worker verified `EpochCertificate(epoch + 1)` and unpaused VMM.
    TargetUnpaused,
    /// Migration finalized and placement index updated.
    Completed,
    /// Aborted cleanly before overlay cutover; source remains authoritative.
    Aborted,
}

impl MigrationPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreparingTarget => "preparing_target",
            Self::TargetStaged => "target_staged",
            Self::TransferringState => "transferring_state",
            Self::QuiescingSource => "quiescing_source",
            Self::SourceFenced => "source_fenced",
            Self::OverlayCutoverCommitted => "overlay_cutover_committed",
            Self::TargetUnpaused => "target_unpaused",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
        }
    }
}

/// Deterministic state machine enforcing Guardrail #4:
/// target unpause is impossible until BOTH source fencing AND overlay epoch
/// cutover to `source_epoch + 1` have been verified and recorded.
#[derive(Clone, Debug)]
pub struct MigrationStateMachine {
    pub migration_id: String,
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub source_node: String,
    pub target_node: String,
    pub source_epoch: u64,
    pub target_epoch: u64,
    phase: MigrationPhase,
    transfer_receipt: Option<TransferMigrationResponse>,
    source_fence_receipt: Option<SourceFenceReceipt>,
    epoch_certificate: Option<EpochCertificate>,
}

/// Parameters to initialize a [`MigrationStateMachine`] for a live cutover.
#[derive(Clone, Debug)]
pub struct MigrationStartParams {
    pub migration_id: String,
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub source_node: String,
    pub target_node: String,
    pub source_epoch: u64,
}

impl MigrationStateMachine {
    pub fn start(params: MigrationStartParams) -> Result<Self, WorkerError> {
        validate_vm_id(&params.vm_id).map_err(WorkerError::InvalidRequest)?;
        if params.source_node == params.target_node {
            return Err(WorkerError::InvalidRequest(format!(
                "cannot live-migrate VM {} onto the same node {:?}",
                params.vm_id, params.source_node
            )));
        }
        if params.source_epoch == 0 {
            return Err(WorkerError::EpochFencingViolation(
                "source_epoch must be >= 1".into(),
            ));
        }
        let target_epoch = params.source_epoch.checked_add(1).ok_or_else(|| {
            WorkerError::EpochFencingViolation("migration epoch counter overflow".into())
        })?;
        Ok(Self {
            migration_id: params.migration_id,
            vm_id: params.vm_id,
            organization_id: params.organization_id,
            tenant_vni: params.tenant_vni,
            virtual_ip: params.virtual_ip,
            source_node: params.source_node,
            target_node: params.target_node,
            source_epoch: params.source_epoch,
            target_epoch,
            phase: MigrationPhase::PreparingTarget,
            transfer_receipt: None,
            source_fence_receipt: None,
            epoch_certificate: None,
        })
    }

    pub const fn phase(&self) -> MigrationPhase {
        self.phase
    }

    pub fn transfer_receipt(&self) -> Option<&TransferMigrationResponse> {
        self.transfer_receipt.as_ref()
    }

    pub fn source_fence_receipt(&self) -> Option<&SourceFenceReceipt> {
        self.source_fence_receipt.as_ref()
    }

    pub fn epoch_certificate(&self) -> Option<&EpochCertificate> {
        self.epoch_certificate.as_ref()
    }

    /// True ONLY once source fencing AND cryptographic overlay epoch cutover
    /// have both completed, unlocking target unpause.
    pub fn can_unpause_target(&self) -> bool {
        self.phase == MigrationPhase::OverlayCutoverCommitted
            && self.source_fence_receipt.is_some()
            && self.epoch_certificate.is_some()
    }

    pub fn mark_target_staged(&mut self) -> Result<(), WorkerError> {
        self.expect_phase(MigrationPhase::PreparingTarget, "mark_target_staged")?;
        self.phase = MigrationPhase::TargetStaged;
        Ok(())
    }

    pub fn begin_state_transfer(&mut self) -> Result<(), WorkerError> {
        self.expect_phase(MigrationPhase::TargetStaged, "begin_state_transfer")?;
        self.phase = MigrationPhase::TransferringState;
        Ok(())
    }

    pub fn record_state_transferred(
        &mut self,
        receipt: TransferMigrationResponse,
    ) -> Result<(), WorkerError> {
        self.expect_phase(
            MigrationPhase::TransferringState,
            "record_state_transferred",
        )?;
        if receipt.vm_id != self.vm_id || receipt.migration_id != self.migration_id {
            return Err(WorkerError::EpochFencingViolation(
                "state transfer receipt identity mismatch".into(),
            ));
        }
        if receipt.source_epoch != self.source_epoch {
            return Err(WorkerError::StaleEpoch {
                vm_id: self.vm_id.clone(),
                active_epoch: self.source_epoch,
                presented_epoch: receipt.source_epoch,
            });
        }
        self.transfer_receipt = Some(receipt);
        self.phase = MigrationPhase::QuiescingSource;
        Ok(())
    }

    pub fn begin_source_quiesce(&mut self) -> Result<(), WorkerError> {
        if !matches!(
            self.phase,
            MigrationPhase::TargetStaged | MigrationPhase::TransferringState
        ) {
            return Err(WorkerError::InvalidStateTransition {
                from: self.phase.as_str(),
                action: "begin_source_quiesce",
            });
        }
        self.phase = MigrationPhase::QuiescingSource;
        Ok(())
    }

    pub fn record_source_fenced(&mut self, receipt: SourceFenceReceipt) -> Result<(), WorkerError> {
        self.expect_phase(MigrationPhase::QuiescingSource, "record_source_fenced")?;
        if receipt.vm_id != self.vm_id
            || receipt.migration_id != self.migration_id
            || receipt.source_node != self.source_node
        {
            return Err(WorkerError::EpochFencingViolation(
                "source fence receipt identity mismatch".into(),
            ));
        }
        if receipt.fenced_epoch != self.source_epoch {
            return Err(WorkerError::StaleEpoch {
                vm_id: self.vm_id.clone(),
                active_epoch: self.source_epoch,
                presented_epoch: receipt.fenced_epoch,
            });
        }
        self.source_fence_receipt = Some(receipt);
        self.phase = MigrationPhase::SourceFenced;
        Ok(())
    }

    pub fn record_overlay_cutover(
        &mut self,
        cert: EpochCertificate,
        verifier: &EpochVerifier,
        now_unix_secs: i64,
    ) -> Result<(), WorkerError> {
        if self.phase != MigrationPhase::SourceFenced {
            return Err(WorkerError::EpochFencingViolation(format!(
                "cannot commit overlay cutover from phase {}; source must be fenced first",
                self.phase.as_str()
            )));
        }
        verifier.verify_certificate(&cert, now_unix_secs)?;
        if cert.vm_id != self.vm_id
            || cert.organization_id != self.organization_id
            || cert.tenant_vni != self.tenant_vni
            || cert.virtual_ip != self.virtual_ip
            || cert.owner_node != self.target_node
            || cert.migration_id != self.migration_id
        {
            return Err(WorkerError::EpochFencingViolation(
                "epoch certificate binding does not match migration session".into(),
            ));
        }
        if cert.epoch != self.target_epoch {
            return Err(WorkerError::StaleEpoch {
                vm_id: self.vm_id.clone(),
                active_epoch: self.target_epoch,
                presented_epoch: cert.epoch,
            });
        }
        self.epoch_certificate = Some(cert);
        self.phase = MigrationPhase::OverlayCutoverCommitted;
        Ok(())
    }

    pub fn mark_target_unpaused(&mut self) -> Result<(), WorkerError> {
        if !self.can_unpause_target() {
            return Err(WorkerError::EpochFencingViolation(format!(
                "refusing target unpause in phase {}: cryptographic epoch fencing and overlay cutover must complete before target unpauses",
                self.phase.as_str()
            )));
        }
        self.phase = MigrationPhase::TargetUnpaused;
        Ok(())
    }

    pub fn mark_completed(&mut self) -> Result<(), WorkerError> {
        self.expect_phase(MigrationPhase::TargetUnpaused, "mark_completed")?;
        self.phase = MigrationPhase::Completed;
        Ok(())
    }

    /// Abort cleanly ONLY before the overlay cutover has been committed.
    /// Once the overlay has flipped to `target_epoch`, source is permanently
    /// fenced and aborting back to source would risk split-brain.
    pub fn abort(&mut self) -> Result<(), WorkerError> {
        match self.phase {
            MigrationPhase::PreparingTarget
            | MigrationPhase::TargetStaged
            | MigrationPhase::TransferringState
            | MigrationPhase::QuiescingSource => {
                self.phase = MigrationPhase::Aborted;
                Ok(())
            }
            _ => Err(WorkerError::EpochFencingViolation(format!(
                "cannot abort migration in phase {}: past fencing point of no return",
                self.phase.as_str()
            ))),
        }
    }

    fn expect_phase(
        &self,
        expected: MigrationPhase,
        action: &'static str,
    ) -> Result<(), WorkerError> {
        if self.phase != expected {
            return Err(WorkerError::InvalidStateTransition {
                from: self.phase.as_str(),
                action,
            });
        }
        Ok(())
    }
}

/// Request sent to target `cw-metal-worker` (`POST /v1/vms/{vm_id}/migrate/prepare`)
/// to reserve resources and stage a paused receiver VMM holding the VM's
/// stable tenant-scoped virtual IP.
#[derive(Clone, Serialize, Deserialize)]
pub struct PrepareMigrationRequest {
    pub migration_id: String,
    pub vm_id: String,
    pub environment_id: String,
    pub organization_id: String,
    pub claim_uid: String,
    pub operation_generation: i64,
    pub resources: VmResources,
    pub launch_mode: LaunchMode,
    pub source_node: String,
    pub source_epoch: u64,
    pub target_epoch: u64,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub daemon_token: String,
    pub egress_token: String,
    /// Optional host-only Sandbox API token (`cwmv2.sandbox-api.<vm_id>.<secret>`)
    /// preserved across live migration so `<vsock_socket>_7785` stays authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_api_token: Option<String>,
    /// Optional guest SSH host public key preserved verbatim across migration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_public_key_openssh: Option<String>,
    #[serde(default)]
    pub image_digest: Option<String>,
    /// Optional hex-encoded 256-bit per-migration secret for the authenticated
    /// AES-256-GCM cross-node migration stream tunnel (`cwmig://`).
    #[serde(default)]
    pub stream_key_hex: Option<String>,
    /// When `true` and the worker uses a stream-speaking VMM, bind a second
    /// one-shot `cwmig://` listener for two-pass local-NVMe writable disk delta
    /// sync (#8109 M2). Defaults to `false` for rolling-upgrade compatibility.
    #[serde(default)]
    pub sync_disk: bool,
    /// Preserve reserved 1:1 physical CPU allocation (`dedicated_cpu`) across
    /// live migration. Defaults to `false` for rolling-upgrade compatibility.
    #[serde(default)]
    pub dedicated_cpu: bool,
}

impl std::fmt::Debug for PrepareMigrationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrepareMigrationRequest")
            .field("migration_id", &self.migration_id)
            .field("vm_id", &self.vm_id)
            .field("environment_id", &self.environment_id)
            .field("organization_id", &self.organization_id)
            .field("source_node", &self.source_node)
            .field("source_epoch", &self.source_epoch)
            .field("target_epoch", &self.target_epoch)
            .field("tenant_vni", &self.tenant_vni)
            .field("virtual_ip", &self.virtual_ip)
            .field("daemon_token", &"[REDACTED]")
            .field("egress_token", &"[REDACTED]")
            .field(
                "sandbox_api_token",
                &self.sandbox_api_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("host_public_key_openssh", &self.host_public_key_openssh)
            .field("dedicated_cpu", &self.dedicated_cpu)
            .field(
                "stream_key_hex",
                &self.stream_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Response from target `cw-metal-worker` confirming the receiver VMM is staged
/// in `Paused` state and waiting for a signed [`EpochCertificate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareMigrationResponse {
    pub migration_id: String,
    pub vm_id: String,
    pub target_node: String,
    pub target_epoch: u64,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub staged_phase: VmPhase,
    /// Validated Cloud Hypervisor `vm.receive-migration` transport URL
    /// (`unix:<path>` or `tcp:<ip>:<port>`).
    #[serde(default)]
    pub receiver_url: String,
    /// Optional encrypted `cwmig://` listener URL for two-pass local-NVMe
    /// writable disk delta sync (#8109 M2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_receiver_url: Option<String>,
    /// Target worker's real IPv4 underlay address for overlay route handoff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_ip: Option<Ipv4Addr>,
}

/// Request sent to source `cw-metal-worker` (`POST /v1/vms/{vm_id}/migrate/transfer`)
/// to stream live VM memory and device state via `PUT /api/v1/vm.send-migration`.
/// If transfer fails, source cleanly rolls back to `Running` without fencing.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferMigrationRequest {
    pub migration_id: String,
    pub expected_epoch: u64,
    pub destination_url: String,
    /// Required whenever `destination_url` uses the encrypted `cwmig://` tunnel.
    #[serde(default)]
    pub stream_key_hex: Option<String>,
    /// Optional encrypted `cwmig://` destination URL for two-pass local-NVMe
    /// writable disk delta sync (#8109 M2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_destination_url: Option<String>,
}

impl std::fmt::Debug for TransferMigrationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferMigrationRequest")
            .field("migration_id", &self.migration_id)
            .field("expected_epoch", &self.expected_epoch)
            .field("destination_url", &self.destination_url)
            .field("disk_destination_url", &self.disk_destination_url)
            .field(
                "stream_key_hex",
                &self.stream_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Telemetry and digest proof returned once `vm.send-migration` finishes on source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferMigrationResponse {
    pub migration_id: String,
    pub vm_id: String,
    pub source_epoch: u64,
    pub bytes_transferred: u64,
    pub transfer_duration_ms: u64,
    pub sparse_pagemap_enabled: bool,
    pub state_digest_sha256: String,
    #[serde(default)]
    pub disk_bytes_transferred: u64,
    #[serde(default)]
    pub disk_pass1_bytes: u64,
    #[serde(default)]
    pub disk_pass2_dirty_bytes: u64,
}

/// Request sent by `MetalDriver` (`POST /v1/overlay/routes`) to synchronize a
/// cryptographically signed [`EpochCertificate`] route onto a worker's local
/// eBPF-ready overlay routing table before target unpause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOverlayRouteRequest {
    pub certificate: EpochCertificate,
    pub owner_node_ip: Ipv4Addr,
    pub geneve_port: u16,
}

/// Request sent to worker nodes (`POST /v1/overlay/routes/remove`) to remove a
/// VM's virtual-IP route on permanent teardown while preserving its epoch
/// watermark against stale-certificate replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveOverlayRouteRequest {
    pub certificate: EpochCertificate,
}

/// Snapshot of a worker's local overlay routing table (`GET /v1/overlay/routes`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayRoutesResponse {
    pub routes: Vec<OverlayRouteEntry>,
    pub bpf_entry_count: usize,
}

/// Request sent to source `cw-metal-worker` (`POST /v1/vms/{vm_id}/migrate/quiesce-and-fence`)
/// to pause the source VMM, capture the final state digest, and permanently
/// fence the source epoch so it can never resume or serve traffic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuiesceAndFenceRequest {
    pub migration_id: String,
    pub expected_epoch: u64,
    pub target_node: String,
}

/// Proof returned by the source worker that `fenced_epoch` has been locally
/// paused, terminated, credential-wiped, and fenced against replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFenceReceipt {
    pub vm_id: String,
    pub migration_id: String,
    pub source_node: String,
    pub fenced_epoch: u64,
    pub state_digest_sha256: String,
    #[serde(with = "crate::types::utc_rfc3339")]
    pub fenced_at: OffsetDateTime,
}

/// Request sent to target `cw-metal-worker` (`POST /v1/vms/{vm_id}/migrate/commit`)
/// to verify cryptographic epoch fencing and unpause the staged target VMM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitMigrationRequest {
    pub migration_id: String,
    pub certificate: EpochCertificate,
    pub source_fence_receipt: SourceFenceReceipt,
}

/// Response from target `cw-metal-worker` once the target VM has verified
/// epoch fencing and unpaused at `active_epoch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitMigrationResponse {
    pub record: VmRecord,
    pub active_epoch: u64,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub fenced_before_unpause: bool,
}

/// Request sent to target `cw-metal-worker` (`POST /v1/vms/{vm_id}/migrate/abort`)
/// to discard a staged paused VM when migration aborts before cutover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortMigrationRequest {
    pub migration_id: String,
}

/// Request sent to source `cw-metal-worker` (`POST /v1/vms/{vm_id}/migrate/gc`)
/// strictly after target commit succeeds, authorizing deletion of the retained
/// fenced VM state directory and persisted fence receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcFencedSourceRequest {
    pub migration_id: String,
}

/// Compute a deterministic SHA-256 hex digest representing a quiesced VM's
/// final migration state checkpoint.
pub fn compute_state_digest(
    vm_id: &str,
    migration_id: &str,
    fenced_epoch: u64,
    virtual_ip: Ipv4Addr,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"codewire.metal.migration.state.v1\0");
    hasher.update(vm_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(migration_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(fenced_epoch.to_be_bytes());
    hasher.update(virtual_ip.octets());
    encode_hex(&hasher.finalize())
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("hex string must have even length".into());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for &[hi_byte, lo_byte] in pairs {
        let hi = decode_nibble(hi_byte)?;
        let lo = decode_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{byte:02x}")),
    }
}
