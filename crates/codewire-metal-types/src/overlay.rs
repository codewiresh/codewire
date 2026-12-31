//! Stable tenant-scoped virtual-IP overlay routing table & eBPF-ready dataplane
//! abstraction for zero-drop live migration (#8109 Milestone 2).
//!
//! Each VM is assigned a stable tenant-scoped virtual IP in `100.96.0.0/12`
//! (RFC 6598 overlay space) paired with a deterministic 24-bit Geneve Virtual
//! Network Identifier (`tenant_vni`) derived from its `organization_id`.
//!
//! Because `cw-egress`, preview ingress, and SSH/tailnet proxy sessions key on
//! `(tenant_vni, virtual_ip, migration_epoch)` instead of an ephemeral per-node
//! Pod/netns IP, active TCP and SSH connections survive live migration across
//! Talos metal workers without disconnecting, while the monotonic epoch
//! watermark permanently fences stale source workers from injecting traffic.
//!
//! The `#[repr(C)]` [`OverlayRouteKey`] and [`OverlayRouteValue`] structs match
//! the exact BPF map layout consumed by `aya` TC/XDP programs on upstream Talos
//! Linux 6.x kernels (zero custom kernel modules, Secure Boot ON).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;

use crate::epoch_watermark::EpochWatermarkMap;
use crate::error::WorkerError;
use crate::migration::{EpochCertificate, EpochVerifier, SyncOverlayRouteRequest};

/// Standard UDP port for Geneve encapsulation between Talos metal workers.
pub const DEFAULT_GENEVE_PORT: u16 = 6_081;

/// Maximum 24-bit Geneve Virtual Network Identifier (`(1 << 24) - 1`).
pub const MAX_GENEVE_VNI: u32 = 0x00FF_FFFF;

/// Flag bit indicating the overlay route is actively forwarding to `owner_node`.
pub const OVERLAY_FLAG_ACTIVE: u16 = 0x0001;

/// Flag bit indicating the overlay route is cryptographically epoch-fenced.
pub const OVERLAY_FLAG_EPOCH_FENCED: u16 = 0x0002;

/// Stable session identity used by `cw-egress`, preview ingress, and SSH/tailnet
/// proxies so active connections survive node moves while rejecting stale epochs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionIdentity {
    pub organization_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub migration_epoch: u64,
}

/// Derive a deterministic, non-zero 24-bit Geneve VNI (`1..=16_777_215`) for an
/// organization so tenant overlay traffic is isolated at L2/L3 encapsulation.
pub fn derive_tenant_vni(organization_id: &str) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(b"codewire.metal.overlay.vni.v1\0");
    hasher.update(organization_id.as_bytes());
    let digest = hasher.finalize();
    let raw = u32::from_be_bytes([0, digest[0], digest[1], digest[2]]) & MAX_GENEVE_VNI;
    if raw == 0 { 1 } else { raw }
}

/// Deterministic `#[repr(C)]` BPF map key for `aya` TC/XDP overlay lookups.
///
/// Keyed strictly by `(tenant_vni, virtual_ip_be)` so two tenants can never
/// address or observe each other's virtual IPs even if an overlay IP overlaps.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OverlayRouteKey {
    pub tenant_vni: u32,
    pub virtual_ip_be: u32,
}

impl OverlayRouteKey {
    pub fn new(tenant_vni: u32, virtual_ip: Ipv4Addr) -> Self {
        Self {
            tenant_vni,
            virtual_ip_be: u32::from(virtual_ip).to_be(),
        }
    }

    pub fn virtual_ip(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from_be(self.virtual_ip_be))
    }
}

/// Deterministic `#[repr(C)]` BPF map value for `aya` TC/XDP overlay forwarding
/// and ingress/egress epoch fencing.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayRouteValue {
    pub owner_node_ip_be: u32,
    pub geneve_port: u16,
    pub flags: u16,
    pub active_epoch: u64,
    pub ifindex: u32,
    pub _pad: u32,
}

impl OverlayRouteValue {
    pub fn owner_node_ip(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from_be(self.owner_node_ip_be))
    }
}

/// High-level overlay route entry tracked by the dataplane.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayRouteEntry {
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub owner_node: String,
    pub owner_node_ip: Ipv4Addr,
    pub geneve_port: u16,
    pub active_epoch: u64,
    pub flags: u16,
    #[serde(with = "crate::types::utc_rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl OverlayRouteEntry {
    pub fn session_identity(&self) -> SessionIdentity {
        SessionIdentity {
            organization_id: self.organization_id.clone(),
            tenant_vni: self.tenant_vni,
            virtual_ip: self.virtual_ip,
            migration_epoch: self.active_epoch,
        }
    }

    pub fn to_bpf_pair(&self, ifindex: u32) -> (OverlayRouteKey, OverlayRouteValue) {
        (
            OverlayRouteKey::new(self.tenant_vni, self.virtual_ip),
            OverlayRouteValue {
                owner_node_ip_be: u32::from(self.owner_node_ip).to_be(),
                geneve_port: self.geneve_port,
                flags: self.flags,
                active_epoch: self.active_epoch,
                ifindex,
                _pad: 0,
            },
        )
    }
}

/// Result of an atomic overlay route update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayRouteUpdate {
    pub previous_owner_node: Option<String>,
    pub previous_epoch: Option<u64>,
    pub entry: OverlayRouteEntry,
}

/// Summary of a single-pass full-state overlay snapshot reconciliation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OverlayReconcileReport {
    pub authoritative: usize,
    pub upserted: usize,
    pub pruned: usize,
    pub invalid: usize,
}

/// Abstract eBPF-ready overlay dataplane managing tenant-scoped virtual-IP
/// routes and cryptographic epoch fencing across Talos metal workers.
pub trait OverlayDataplane: Send + Sync {
    /// Atomically install or cut over a VM's virtual-IP route after verifying
    /// the Ed25519 [`EpochCertificate`] and monotonic epoch progression.
    fn upsert_route(
        &self,
        cert: &EpochCertificate,
        owner_node_ip: Ipv4Addr,
        geneve_port: u16,
        now_unix_secs: i64,
    ) -> Result<OverlayRouteUpdate, WorkerError>;

    /// Look up the authoritative route for `(tenant_vni, virtual_ip)`.
    fn lookup_route(&self, tenant_vni: u32, virtual_ip: Ipv4Addr) -> Option<OverlayRouteEntry>;

    /// Look up the authoritative route by `vm_id`.
    fn lookup_by_vm(&self, vm_id: &str) -> Option<OverlayRouteEntry>;

    /// Enforce eBPF TC/XDP packet-level epoch fencing: returns `Ok(entry)` ONLY
    /// when `(tenant_vni, virtual_ip)` exists, `presented_epoch == active_epoch`,
    /// and `source_node == entry.owner_node`.
    fn verify_packet_epoch(
        &self,
        tenant_vni: u32,
        virtual_ip: Ipv4Addr,
        presented_epoch: u64,
        source_node: &str,
    ) -> Result<OverlayRouteEntry, WorkerError>;

    /// Remove a VM's route on teardown, requiring a valid certificate whose
    /// epoch is `>= active_epoch` so a fenced source worker cannot delete a
    /// live migrated VM's route.
    fn remove_route(&self, cert: &EpochCertificate, now_unix_secs: i64) -> Result<(), WorkerError>;

    /// Verify an [`EpochCertificate`] against this dataplane's [`EpochVerifier`]
    /// and tenant VNI derivation without mutating local route state.
    fn verify_certificate(
        &self,
        cert: &EpochCertificate,
        now_unix_secs: i64,
    ) -> Result<(), WorkerError>;

    /// Prune local routes whose `(key, vm_id)` pair is absent from
    /// `authoritative_owners` without writing or poisoning `epoch_watermarks`.
    fn prune_stale_routes(&self, authoritative_owners: &HashMap<OverlayRouteKey, String>) -> usize;

    /// Reconcile a full-state overlay snapshot (Valkey `HGETALL` or
    /// orchestration fallback) in a single pass:
    ///
    /// 1. Verify each certificate's Ed25519 signature and tenant VNI once,
    ///    ignoring short-lived TTL expiry so live VMs older than 5 minutes are
    ///    never rejected or pruned on reconnect resync.
    /// 2. When the verified snapshot is non-empty, prune local routes whose
    ///    `(key, vm_id)` does not match the snapshot before applying upserts
    ///    (handling VIP reuse after a missed `Remove`), without poisoning
    ///    `epoch_watermarks`.
    /// 3. Apply verified upserts without re-verifying Ed25519 signatures,
    ///    preserving higher local epochs and explicit-`Remove` watermarks.
    fn reconcile_snapshot(
        &self,
        routes: Vec<SyncOverlayRouteRequest>,
        now_unix_secs: i64,
    ) -> OverlayReconcileReport;

    /// Export a deterministic snapshot of all `(OverlayRouteKey, OverlayRouteValue)`
    /// entries ready to program into an `aya::maps::HashMap`.
    fn export_bpf_map_entries(&self) -> Vec<(OverlayRouteKey, OverlayRouteValue)>;

    /// Return all active overlay route entries for observability and sync checks.
    fn list_routes(&self) -> Vec<OverlayRouteEntry>;
}

#[derive(Default)]
struct OverlayTableState {
    routes: BTreeMap<OverlayRouteKey, OverlayRouteEntry>,
    vm_index: HashMap<String, OverlayRouteKey>,
    /// Bounded high-water mark per `vm_id` preserved after route removal (with
    /// TTL/LRU eviction for inactive VMs) so stale certificates cannot
    /// resurrect a deleted or migrated VM without leaking unbounded memory.
    epoch_watermarks: EpochWatermarkMap,
}

/// Thread-safe, lock-poison-recovering in-memory overlay dataplane that
/// enforces cryptographic Ed25519 epoch verification and monotonic fencing
/// with exact `aya` BPF map key/value export.
#[derive(Debug)]
pub struct InMemoryOverlayDataplane {
    verifier: EpochVerifier,
    state: Mutex<OverlayTableState>,
}

impl InMemoryOverlayDataplane {
    pub fn new(verifier: EpochVerifier) -> Self {
        Self {
            verifier,
            state: Mutex::new(OverlayTableState::default()),
        }
    }

    pub fn with_watermark_limits(
        verifier: EpochVerifier,
        max_watermarks: usize,
        watermark_ttl_secs: i64,
    ) -> Self {
        Self {
            verifier,
            state: Mutex::new(OverlayTableState {
                epoch_watermarks: EpochWatermarkMap::new(max_watermarks, watermark_ttl_secs),
                ..OverlayTableState::default()
            }),
        }
    }

    pub fn verifier(&self) -> &EpochVerifier {
        &self.verifier
    }

    pub fn route_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .routes
            .len()
    }

    pub fn watermark_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .epoch_watermarks
            .len()
    }

    fn verify_certificate_for_resync(&self, cert: &EpochCertificate) -> Result<(), WorkerError> {
        self.verifier.verify_certificate_ignoring_expiry(cert)?;
        let expected_vni = derive_tenant_vni(&cert.organization_id);
        if cert.tenant_vni != expected_vni {
            return Err(WorkerError::EpochFencingViolation(format!(
                "certificate tenant_vni {} does not match organization {} VNI {}",
                cert.tenant_vni, cert.organization_id, expected_vni
            )));
        }
        Ok(())
    }

    fn upsert_verified_locked(
        state: &mut OverlayTableState,
        cert: &EpochCertificate,
        owner_node_ip: Ipv4Addr,
        geneve_port: u16,
        now_unix_secs: i64,
    ) -> Result<OverlayRouteUpdate, WorkerError> {
        let key = OverlayRouteKey::new(cert.tenant_vni, cert.virtual_ip);

        // Enforce monotonic watermark recorded by explicit authoritative Remove
        // events so a deleted VM cannot be resurrected by stale certificates.
        let is_active = state.vm_index.contains_key(&cert.vm_id);
        if let Some(watermark) =
            state
                .epoch_watermarks
                .get_with_protected(&cert.vm_id, now_unix_secs, |_| is_active)
            && cert.epoch <= watermark
        {
            return Err(WorkerError::StaleEpoch {
                vm_id: cert.vm_id.clone(),
                active_epoch: watermark,
                presented_epoch: cert.epoch,
            });
        }

        // Prevent cross-VM or cross-tenant virtual IP hijacking.
        let (previous_owner_node, previous_epoch) = if let Some(existing) = state.routes.get(&key) {
            if existing.vm_id != cert.vm_id || existing.organization_id != cert.organization_id {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "virtual IP {} in VNI {} is owned by VM {} ({}), refusing hijack by VM {}",
                    cert.virtual_ip,
                    cert.tenant_vni,
                    existing.vm_id,
                    existing.organization_id,
                    cert.vm_id
                )));
            }
            if cert.epoch <= existing.active_epoch {
                return Err(WorkerError::StaleEpoch {
                    vm_id: cert.vm_id.clone(),
                    active_epoch: existing.active_epoch,
                    presented_epoch: cert.epoch,
                });
            }
            (
                Some(existing.owner_node.clone()),
                Some(existing.active_epoch),
            )
        } else {
            (None, None)
        };

        // Ensure a VM cannot silently switch its stable virtual IP mid-flight.
        if let Some(&existing_key) = state.vm_index.get(&cert.vm_id)
            && existing_key != key
        {
            return Err(WorkerError::EpochFencingViolation(format!(
                "VM {} attempted to change stable virtual IP from {} to {}",
                cert.vm_id,
                existing_key.virtual_ip(),
                cert.virtual_ip
            )));
        }

        let entry = OverlayRouteEntry {
            vm_id: cert.vm_id.clone(),
            organization_id: cert.organization_id.clone(),
            tenant_vni: cert.tenant_vni,
            virtual_ip: cert.virtual_ip,
            owner_node: cert.owner_node.clone(),
            owner_node_ip,
            geneve_port,
            active_epoch: cert.epoch,
            flags: OVERLAY_FLAG_ACTIVE | OVERLAY_FLAG_EPOCH_FENCED,
            updated_at: OffsetDateTime::now_utc(),
        };

        state.routes.insert(key, entry.clone());
        state.vm_index.insert(cert.vm_id.clone(), key);

        Ok(OverlayRouteUpdate {
            previous_owner_node,
            previous_epoch,
            entry,
        })
    }
}

impl std::fmt::Debug for OverlayTableState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverlayTableState")
            .field("route_count", &self.routes.len())
            .finish()
    }
}

impl OverlayDataplane for InMemoryOverlayDataplane {
    fn upsert_route(
        &self,
        cert: &EpochCertificate,
        owner_node_ip: Ipv4Addr,
        geneve_port: u16,
        now_unix_secs: i64,
    ) -> Result<OverlayRouteUpdate, WorkerError> {
        self.verify_certificate(cert, now_unix_secs)?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Self::upsert_verified_locked(&mut state, cert, owner_node_ip, geneve_port, now_unix_secs)
    }

    fn lookup_route(&self, tenant_vni: u32, virtual_ip: Ipv4Addr) -> Option<OverlayRouteEntry> {
        let key = OverlayRouteKey::new(tenant_vni, virtual_ip);
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .routes
            .get(&key)
            .cloned()
    }

    fn lookup_by_vm(&self, vm_id: &str) -> Option<OverlayRouteEntry> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let key = state.vm_index.get(vm_id)?;
        state.routes.get(key).cloned()
    }

    fn verify_packet_epoch(
        &self,
        tenant_vni: u32,
        virtual_ip: Ipv4Addr,
        presented_epoch: u64,
        source_node: &str,
    ) -> Result<OverlayRouteEntry, WorkerError> {
        let key = OverlayRouteKey::new(tenant_vni, virtual_ip);
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = state.routes.get(&key).ok_or_else(|| {
            WorkerError::Overlay(format!(
                "no active overlay route for VNI {tenant_vni} VIP {virtual_ip}"
            ))
        })?;
        if presented_epoch < entry.active_epoch {
            return Err(WorkerError::StaleEpoch {
                vm_id: entry.vm_id.clone(),
                active_epoch: entry.active_epoch,
                presented_epoch,
            });
        }
        if presented_epoch > entry.active_epoch {
            return Err(WorkerError::EpochFencingViolation(format!(
                "uncommitted future epoch {presented_epoch} presented for VM {} (active {})",
                entry.vm_id, entry.active_epoch
            )));
        }
        if entry.owner_node != source_node {
            return Err(WorkerError::EpochFencingViolation(format!(
                "node {source_node:?} is not the epoch-{} owner ({:?}) of VM {} ({virtual_ip})",
                entry.active_epoch, entry.owner_node, entry.vm_id
            )));
        }
        Ok(entry.clone())
    }

    fn remove_route(&self, cert: &EpochCertificate, now_unix_secs: i64) -> Result<(), WorkerError> {
        self.verify_certificate(cert, now_unix_secs)?;
        let key = OverlayRouteKey::new(cert.tenant_vni, cert.virtual_ip);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = state.routes.get(&key) {
            if existing.vm_id != cert.vm_id {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {} cannot remove route owned by VM {}",
                    cert.vm_id, existing.vm_id
                )));
            }
            if cert.epoch < existing.active_epoch {
                return Err(WorkerError::StaleEpoch {
                    vm_id: cert.vm_id.clone(),
                    active_epoch: existing.active_epoch,
                    presented_epoch: cert.epoch,
                });
            }
            state.routes.remove(&key);
            state.vm_index.remove(&cert.vm_id);
        }
        // Only explicit authoritative Remove events advance monotonic
        // watermarks so bulk resync diffs can never fence live VMs.
        let OverlayTableState {
            vm_index,
            epoch_watermarks,
            ..
        } = &mut *state;
        epoch_watermarks.record_with_protected(
            cert.vm_id.clone(),
            cert.epoch,
            now_unix_secs,
            |id| vm_index.contains_key(id),
        );
        Ok(())
    }

    fn verify_certificate(
        &self,
        cert: &EpochCertificate,
        now_unix_secs: i64,
    ) -> Result<(), WorkerError> {
        self.verifier.verify_certificate(cert, now_unix_secs)?;
        let expected_vni = derive_tenant_vni(&cert.organization_id);
        if cert.tenant_vni != expected_vni {
            return Err(WorkerError::EpochFencingViolation(format!(
                "certificate tenant_vni {} does not match organization {} VNI {}",
                cert.tenant_vni, cert.organization_id, expected_vni
            )));
        }
        Ok(())
    }

    fn prune_stale_routes(&self, authoritative_owners: &HashMap<OverlayRouteKey, String>) -> usize {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let stale_keys: Vec<OverlayRouteKey> = state
            .routes
            .iter()
            .filter(|(k, entry)| authoritative_owners.get(k) != Some(&entry.vm_id))
            .map(|(k, _)| *k)
            .collect();
        let mut pruned = 0_usize;
        for key in stale_keys {
            if let Some(entry) = state.routes.remove(&key) {
                if state.vm_index.get(&entry.vm_id) == Some(&key) {
                    state.vm_index.remove(&entry.vm_id);
                }
                pruned += 1;
            }
        }
        pruned
    }

    fn reconcile_snapshot(
        &self,
        routes: Vec<SyncOverlayRouteRequest>,
        now_unix_secs: i64,
    ) -> OverlayReconcileReport {
        let mut verified = Vec::with_capacity(routes.len());
        let mut invalid = 0_usize;
        for req in routes {
            if let Err(err) = self.verify_certificate_for_resync(&req.certificate) {
                tracing::warn!(
                    vm_id = %req.certificate.vm_id,
                    epoch = req.certificate.epoch,
                    error = %err,
                    "ignoring overlay resync route with invalid epoch certificate"
                );
                invalid += 1;
                continue;
            }
            verified.push(req);
        }

        let mut authoritative: HashMap<OverlayRouteKey, String> =
            HashMap::with_capacity(verified.len());
        for req in &verified {
            let key = OverlayRouteKey::new(req.certificate.tenant_vni, req.certificate.virtual_ip);
            authoritative.insert(key, req.certificate.vm_id.clone());
        }

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        // Prune stale `(key, vm_id)` entries before upserting so VIP reuse
        // after a missed Remove replaces the dead VM cleanly. Skip pruning on
        // an empty snapshot (e.g. Valkey restart) so live VMs are never wiped
        // or fenced.
        let mut pruned = 0_usize;
        if !authoritative.is_empty() {
            let stale_keys: Vec<OverlayRouteKey> = state
                .routes
                .iter()
                .filter(|(k, entry)| authoritative.get(k) != Some(&entry.vm_id))
                .map(|(k, _)| *k)
                .collect();
            for key in stale_keys {
                if let Some(entry) = state.routes.remove(&key) {
                    if state.vm_index.get(&entry.vm_id) == Some(&key) {
                        state.vm_index.remove(&entry.vm_id);
                    }
                    pruned += 1;
                }
            }
        }

        let mut upserted = 0_usize;
        for req in verified {
            let vm_id = req.certificate.vm_id.clone();
            let epoch = req.certificate.epoch;
            match Self::upsert_verified_locked(
                &mut state,
                &req.certificate,
                req.owner_node_ip,
                req.geneve_port,
                now_unix_secs,
            ) {
                Ok(_) => {
                    upserted += 1;
                }
                Err(WorkerError::StaleEpoch { .. }) => {
                    // Local route or explicit-Remove watermark is already at
                    // >= this epoch; keep local state without regressing.
                }
                Err(err) => {
                    tracing::debug!(
                        vm_id = %vm_id,
                        epoch,
                        error = %err,
                        "overlay resync route upsert rejected"
                    );
                }
            }
        }

        OverlayReconcileReport {
            authoritative: authoritative.len(),
            upserted,
            pruned,
            invalid,
        }
    }

    fn export_bpf_map_entries(&self) -> Vec<(OverlayRouteKey, OverlayRouteValue)> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .routes
            .values()
            .enumerate()
            .map(|(idx, entry)| {
                let ifindex = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
                entry.to_bpf_pair(ifindex)
            })
            .collect()
    }

    fn list_routes(&self) -> Vec<OverlayRouteEntry> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .routes
            .values()
            .cloned()
            .collect()
    }
}

/// Allocates stable tenant-scoped virtual IPs in `100.96.0.0/12`
/// (`100.96.0.1`..`100.111.255.254`), distinct from per-node netns IPs
/// (`100.64.x.y`).
#[derive(Debug, Default)]
pub struct VirtualIpAllocator {
    state: Mutex<VirtualIpAllocatorState>,
}

#[derive(Debug, Default)]
struct VirtualIpAllocatorState {
    next_offset: u32,
    allocated: HashSet<(u32, Ipv4Addr)>,
}

impl VirtualIpAllocator {
    /// Allocate a fresh, collision-free stable virtual IP for `tenant_vni`.
    pub fn allocate(&self, tenant_vni: u32) -> Result<Ipv4Addr, WorkerError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // `100.96.0.0/12` has 1,048,576 addresses; skip .0 and .255 host IDs.
        const MAX_HOST_SLOTS: u32 = 16 * 256 * 254;
        for _ in 0..MAX_HOST_SLOTS {
            let offset = state.next_offset % MAX_HOST_SLOTS;
            state.next_offset = offset.wrapping_add(1);
            let candidate = overlay_ip_from_offset(offset);
            if state.allocated.insert((tenant_vni, candidate)) {
                return Ok(candidate);
            }
        }
        Err(WorkerError::Overlay(format!(
            "virtual IP pool exhausted for tenant VNI {tenant_vni}"
        )))
    }

    /// Release a virtual IP when a VM is permanently destroyed (never called
    /// during live migration because the VIP moves with the VM).
    pub fn release(&self, tenant_vni: u32, virtual_ip: Ipv4Addr) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allocated
            .remove(&(tenant_vni, virtual_ip));
    }
}

fn overlay_ip_from_offset(offset: u32) -> Ipv4Addr {
    let host = (offset % 254) + 1;
    let subnet = offset / 254;
    let octet3 = subnet % 256;
    let octet2 = 96 + (subnet / 256);
    Ipv4Addr::new(
        100,
        u8::try_from(octet2).unwrap_or(111),
        u8::try_from(octet3).unwrap_or(254),
        u8::try_from(host).unwrap_or(1),
    )
}
