//! Session-preserving virtual-IP handoff registry for `cw-egress`, SSH/tailnet,
//! preview ingress, and raw TCP connections (#8109 Milestone 2).
//!
//! Active sessions key on `(tenant_vni, virtual_ip)` instead of an ephemeral
//! per-node Pod or netns IP. During a live migration cutover, once the control
//! plane mints a verified Ed25519 [`EpochCertificate`] for `epoch + 1` and flips
//! the overlay dataplane, [`SessionRegistry::handoff_vm_sessions`] atomically
//! rebinds all active sessions for that VM to the new owning node and epoch
//! without dropping sockets or rotating the guest's SSH host key.
//!
//! Packet and request authorization checks (`authorize_frame`) enforce strict
//! cryptographic epoch fencing against the [`OverlayDataplane`] so a fenced
//! source worker can never inject traffic or hijack a session after cutover.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::epoch_watermark::EpochWatermarkMap;
use crate::error::WorkerError;
use crate::migration::{EpochCertificate, EpochVerifier};
use crate::overlay::{OverlayDataplane, OverlayRouteKey, SessionIdentity, derive_tenant_vni};
use crate::types::validate_vm_id;

/// Protocol surface bound to a VM's stable tenant-scoped virtual IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// Interactive or forwarded SSH / tailnet proxy session.
    Ssh,
    /// `cw-egress` HTTP/HTTPS or MITM-inspected egress flow.
    EgressHttp,
    /// Preview ingress HTTP/WebSocket session.
    PreviewIngress,
    /// Raw TCP stream (database tunnel, language server, custom port forward).
    RawTcp,
}

impl SessionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::EgressHttp => "egress_http",
            Self::PreviewIngress => "preview_ingress",
            Self::RawTcp => "raw_tcp",
        }
    }
}

/// Request to register a live session bound to a VM's stable virtual IP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterSessionParams {
    pub session_id: String,
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub kind: SessionKind,
    /// Pinned SSH host key fingerprint (for [`SessionKind::Ssh`]); preserved
    /// verbatim across live migrations so clients never see a host-key mismatch.
    pub ssh_host_key_fingerprint: Option<String>,
}

/// Active proxy/egress session tracked across live migration epochs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSession {
    pub session_id: String,
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub kind: SessionKind,
    pub ssh_host_key_fingerprint: Option<String>,
    pub bound_owner_node: String,
    pub bound_owner_node_ip: Ipv4Addr,
    pub bound_epoch: u64,
    pub handoff_count: u64,
    #[serde(with = "crate::types::utc_rfc3339")]
    pub established_at: OffsetDateTime,
    #[serde(default, with = "crate::types::utc_rfc3339::option")]
    pub last_handoff_at: Option<OffsetDateTime>,
}

impl ActiveSession {
    pub fn identity(&self) -> SessionIdentity {
        SessionIdentity {
            organization_id: self.organization_id.clone(),
            tenant_vni: self.tenant_vni,
            virtual_ip: self.virtual_ip,
            migration_epoch: self.bound_epoch,
        }
    }
}

/// Verifiable receipt returned after atomically handing off a VM's active
/// sessions to a new node and migration epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHandoffReceipt {
    pub vm_id: String,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,
    pub previous_epoch: Option<u64>,
    pub new_epoch: u64,
    pub new_owner_node: String,
    pub new_owner_node_ip: Ipv4Addr,
    pub handed_off_sessions: usize,
    pub preserved_ssh_host_keys: usize,
}

#[derive(Default)]
struct RegistryState {
    sessions: BTreeMap<String, ActiveSession>,
    /// Index from `(tenant_vni, virtual_ip)` to active `session_id`s so
    /// cutover handoff is O(sessions-on-vm) rather than scanning all tenants.
    by_route: HashMap<OverlayRouteKey, Vec<String>>,
    /// Bounded per-VM highest handed-off epoch (TTL/LRU evicted when inactive)
    /// so a stale certificate can never rewind an active session back to a
    /// fenced source node without leaking unbounded memory.
    vm_epoch_watermarks: EpochWatermarkMap,
}

/// Thread-safe, lock-poison-recovering registry of active SSH, `cw-egress`,
/// preview ingress, and raw TCP sessions bound to stable VM virtual IPs.
#[derive(Default)]
pub struct SessionRegistry {
    state: Mutex<RegistryState>,
}

impl std::fmt::Debug for SessionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .len();
        f.debug_struct("SessionRegistry")
            .field("active_sessions", &count)
            .finish()
    }
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_watermark_limits(max_watermarks: usize, watermark_ttl_secs: i64) -> Self {
        Self {
            state: Mutex::new(RegistryState {
                vm_epoch_watermarks: EpochWatermarkMap::new(max_watermarks, watermark_ttl_secs),
                ..RegistryState::default()
            }),
        }
    }

    pub fn watermark_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .vm_epoch_watermarks
            .len()
    }

    /// Bind a new session to an active, epoch-fenced VM route in `overlay`.
    ///
    /// Fails closed if the VM has no active overlay route, if the tenant VNI
    /// or organization mismatches, or if `session_id` is already registered.
    pub fn register_session(
        &self,
        params: RegisterSessionParams,
        overlay: &dyn OverlayDataplane,
    ) -> Result<ActiveSession, WorkerError> {
        if params.session_id.trim().is_empty() {
            return Err(WorkerError::InvalidRequest(
                "session_id must be non-empty".into(),
            ));
        }
        validate_vm_id(&params.vm_id).map_err(WorkerError::InvalidRequest)?;
        let expected_vni = derive_tenant_vni(&params.organization_id);
        if params.tenant_vni != expected_vni {
            return Err(WorkerError::EpochFencingViolation(format!(
                "session tenant_vni {} does not match organization {} VNI {}",
                params.tenant_vni, params.organization_id, expected_vni
            )));
        }

        let route = overlay
            .lookup_route(params.tenant_vni, params.virtual_ip)
            .ok_or_else(|| {
                WorkerError::Overlay(format!(
                    "cannot register session {}: no active overlay route for VNI {} VIP {}",
                    params.session_id, params.tenant_vni, params.virtual_ip
                ))
            })?;
        if route.vm_id != params.vm_id || route.organization_id != params.organization_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "overlay route for VNI {} VIP {} belongs to VM {} ({}), refusing session for VM {} ({})",
                params.tenant_vni,
                params.virtual_ip,
                route.vm_id,
                route.organization_id,
                params.vm_id,
                params.organization_id
            )));
        }

        let key = OverlayRouteKey::new(params.tenant_vni, params.virtual_ip);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.sessions.contains_key(&params.session_id) {
            return Err(WorkerError::AlreadyExists(params.session_id));
        }

        let session = ActiveSession {
            session_id: params.session_id.clone(),
            vm_id: params.vm_id.clone(),
            organization_id: params.organization_id,
            tenant_vni: params.tenant_vni,
            virtual_ip: params.virtual_ip,
            kind: params.kind,
            ssh_host_key_fingerprint: params.ssh_host_key_fingerprint,
            bound_owner_node: route.owner_node,
            bound_owner_node_ip: route.owner_node_ip,
            bound_epoch: route.active_epoch,
            handoff_count: 0,
            established_at: OffsetDateTime::now_utc(),
            last_handoff_at: None,
        };
        state
            .sessions
            .insert(params.session_id.clone(), session.clone());
        state
            .by_route
            .entry(key)
            .or_default()
            .push(params.session_id);
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let RegistryState {
            sessions,
            vm_epoch_watermarks,
            ..
        } = &mut *state;
        vm_epoch_watermarks.record_with_protected(
            params.vm_id,
            route.active_epoch,
            now_unix,
            |id| sessions.values().any(|s| s.vm_id == id),
        );
        Ok(session)
    }

    /// Atomically rebind all active sessions for `(cert.tenant_vni, cert.virtual_ip)`
    /// to `(cert.owner_node, new_owner_node_ip, cert.epoch)` after verifying
    /// the Ed25519 [`EpochCertificate`] and monotonic epoch progression.
    ///
    /// Preserves every session ID and SSH host key fingerprint verbatim so
    /// active SSH, `cw-egress`, and preview ingress connections survive live
    /// migration without disconnecting.
    pub fn handoff_vm_sessions(
        &self,
        cert: &EpochCertificate,
        new_owner_node_ip: Ipv4Addr,
        verifier: &EpochVerifier,
        now_unix_secs: i64,
    ) -> Result<SessionHandoffReceipt, WorkerError> {
        verifier.verify_certificate(cert, now_unix_secs)?;
        let expected_vni = derive_tenant_vni(&cert.organization_id);
        if cert.tenant_vni != expected_vni {
            return Err(WorkerError::EpochFencingViolation(format!(
                "handoff certificate tenant_vni {} does not match organization {} VNI {}",
                cert.tenant_vni, cert.organization_id, expected_vni
            )));
        }

        let key = OverlayRouteKey::new(cert.tenant_vni, cert.virtual_ip);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let has_active_sessions = state.sessions.values().any(|s| s.vm_id == cert.vm_id);
        if let Some(watermark) =
            state
                .vm_epoch_watermarks
                .get_with_protected(&cert.vm_id, now_unix_secs, |_| has_active_sessions)
            && cert.epoch <= watermark
        {
            return Err(WorkerError::StaleEpoch {
                vm_id: cert.vm_id.clone(),
                active_epoch: watermark,
                presented_epoch: cert.epoch,
            });
        }

        let session_ids = state.by_route.get(&key).cloned().unwrap_or_default();
        // Validate every session on this route belongs to the certified VM/org
        // before mutating any entry (atomic all-or-nothing handoff).
        for session_id in &session_ids {
            if let Some(session) = state.sessions.get(session_id) {
                if session.vm_id != cert.vm_id || session.organization_id != cert.organization_id {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "session {} on VNI {} VIP {} belongs to VM {} ({}), refusing handoff for VM {}",
                        session.session_id,
                        cert.tenant_vni,
                        cert.virtual_ip,
                        session.vm_id,
                        session.organization_id,
                        cert.vm_id
                    )));
                }
                if cert.epoch <= session.bound_epoch {
                    return Err(WorkerError::StaleEpoch {
                        vm_id: cert.vm_id.clone(),
                        active_epoch: session.bound_epoch,
                        presented_epoch: cert.epoch,
                    });
                }
            }
        }

        let now_dt = OffsetDateTime::now_utc();
        let mut previous_epoch: Option<u64> = None;
        let mut handed_off_sessions = 0usize;
        let mut preserved_ssh_host_keys = 0usize;

        for session_id in &session_ids {
            if let Some(session) = state.sessions.get_mut(session_id) {
                previous_epoch = Some(session.bound_epoch);
                session.bound_owner_node.clone_from(&cert.owner_node);
                session.bound_owner_node_ip = new_owner_node_ip;
                session.bound_epoch = cert.epoch;
                session.handoff_count = session.handoff_count.saturating_add(1);
                session.last_handoff_at = Some(now_dt);
                handed_off_sessions = handed_off_sessions.saturating_add(1);
                if session.ssh_host_key_fingerprint.is_some() {
                    preserved_ssh_host_keys = preserved_ssh_host_keys.saturating_add(1);
                }
            }
        }

        let RegistryState {
            sessions,
            vm_epoch_watermarks,
            ..
        } = &mut *state;
        vm_epoch_watermarks.record_with_protected(
            cert.vm_id.clone(),
            cert.epoch,
            now_unix_secs,
            |id| sessions.values().any(|s| s.vm_id == id),
        );

        Ok(SessionHandoffReceipt {
            vm_id: cert.vm_id.clone(),
            tenant_vni: cert.tenant_vni,
            virtual_ip: cert.virtual_ip,
            previous_epoch,
            new_epoch: cert.epoch,
            new_owner_node: cert.owner_node.clone(),
            new_owner_node_ip,
            handed_off_sessions,
            preserved_ssh_host_keys,
        })
    }

    /// Authorize an in-flight packet or proxy frame for `session_id` against
    /// both the session's bound epoch and the authoritative [`OverlayDataplane`].
    ///
    /// Immediately rejects frames from a fenced source worker presenting a
    /// stale epoch or wrong `source_node`.
    pub fn authorize_frame(
        &self,
        session_id: &str,
        presented_epoch: u64,
        source_node: &str,
        overlay: &dyn OverlayDataplane,
    ) -> Result<ActiveSession, WorkerError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| WorkerError::NotFound(session_id.to_owned()))?;
        let route = overlay.verify_packet_epoch(
            session.tenant_vni,
            session.virtual_ip,
            presented_epoch,
            source_node,
        )?;
        if route.vm_id != session.vm_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "session {session_id} VM {} does not match overlay route VM {}",
                session.vm_id, route.vm_id
            )));
        }
        if session.bound_epoch != route.active_epoch || session.bound_owner_node != route.owner_node
        {
            return Err(WorkerError::EpochFencingViolation(format!(
                "session {session_id} bound to ({}, epoch {}) lags overlay ({}, epoch {})",
                session.bound_owner_node, session.bound_epoch, route.owner_node, route.active_epoch
            )));
        }
        Ok(session)
    }

    pub fn get_session(&self, session_id: &str) -> Option<ActiveSession> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .get(session_id)
            .cloned()
    }

    pub fn list_vm_sessions(&self, vm_id: &str) -> Vec<ActiveSession> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .values()
            .filter(|s| s.vm_id == vm_id)
            .cloned()
            .collect()
    }

    pub fn active_session_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .len()
    }

    /// Close a single session cleanly when the client disconnects.
    pub fn close_session(&self, session_id: &str) -> Option<ActiveSession> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let removed = state.sessions.remove(session_id)?;
        let key = OverlayRouteKey::new(removed.tenant_vni, removed.virtual_ip);
        if let Some(ids) = state.by_route.get_mut(&key) {
            ids.retain(|id| id != session_id);
            if ids.is_empty() {
                state.by_route.remove(&key);
            }
        }
        Some(removed)
    }

    /// Close all sessions for a permanently destroyed VM (never called during
    /// live migration).
    pub fn close_vm_sessions(&self, vm_id: &str) -> usize {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let to_remove: Vec<(String, OverlayRouteKey)> = state
            .sessions
            .values()
            .filter(|s| s.vm_id == vm_id)
            .map(|s| {
                (
                    s.session_id.clone(),
                    OverlayRouteKey::new(s.tenant_vni, s.virtual_ip),
                )
            })
            .collect();
        for (session_id, key) in &to_remove {
            state.sessions.remove(session_id);
            if let Some(ids) = state.by_route.get_mut(key) {
                ids.retain(|id| id != session_id);
                if ids.is_empty() {
                    state.by_route.remove(key);
                }
            }
        }
        to_remove.len()
    }
}
