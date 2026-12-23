//! Compiled-in eBPF TC TAP isolation, `BPF_MAP_TYPE_RINGBUF` flow/drop audit
//! logging (stdout -> Alloy -> Loki), and Prometheus drop/conntrack counters
//! for `cw-metal-worker` (#8109 Slice 8B — Cilium parity).
//!
//! Blocks lateral movement (RFC 1918, link-local, cloud metadata
//! `169.254.169.254`, loopback, host/node IP, cross-tenant `100.64.0.0/10`
//! VM/overlay traffic, IPv6, spoofed source IPs) at the per-VM TAP TC ingress
//! hook and enforces non-bypassable `cw-egress` routing.

pub mod bytecode;
#[cfg(target_os = "linux")]
pub mod linux;

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, PoisonError};

use prometheus::{Encoder as _, IntCounterVec, IntGauge, Opts, Registry, TextEncoder};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::WorkerError;
use bytecode::{
    CompiledTapProgram, TC_ACT_OK, TC_ACT_SHOT, compile_tap_ingress_program, eval_tap_bytecode,
};

/// Default node-local `cw-egress` proxy IPv4 address reachable from VM TAPs.
pub const DEFAULT_EGRESS_PROXY_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
/// Default node-local `cw-egress` TCP port.
pub const DEFAULT_EGRESS_PROXY_PORT: u16 = 15_001;
/// Default host node IP blocked from guest lateral access when not explicitly
/// configured.
pub const DEFAULT_NODE_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// Tracing target for structured JSON TAP eBPF drop audit events (Alloy -> Loki).
pub const TAP_AUDIT_TARGET: &str = "codewire_metal_worker::tap_ebpf_audit";
/// Policy name recorded in structured TAP eBPF audit events.
pub const TAP_POLICY_NAME: &str = "cw-metal-worker-tap-ebpf";

/// Prometheus metric names for Slice 8B TAP eBPF telemetry.
pub const TAP_DROPS_METRIC: &str = "metal_worker_tap_drops_total";
pub const TAP_ALLOWS_METRIC: &str = "metal_worker_tap_allows_total";
pub const TAP_ACTIVE_PROGRAMS_METRIC: &str = "metal_worker_tap_active_programs";
pub const TAP_CONNTRACK_ENTRIES_METRIC: &str = "metal_worker_tap_conntrack_entries";
pub const TAP_RINGBUF_EVENTS_METRIC: &str = "metal_worker_tap_ringbuf_events_total";

/// Direction of a TAP packet relative to the host TAP interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TapFlowDirection {
    /// Guest-transmitted packet arriving at the host TAP TC ingress hook.
    Ingress,
    /// Host-transmitted packet leaving toward the guest TAP TC egress hook.
    Egress,
}

impl TapFlowDirection {
    pub const fn code(self) -> u8 {
        match self {
            Self::Ingress => 1,
            Self::Egress => 2,
        }
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Ingress),
            2 => Some(Self::Egress),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
}

/// Finite, low-cardinality eBPF TC drop reasons for `BPF_MAP_TYPE_RINGBUF`,
/// Prometheus labels, and Loki audit logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TapDropReason {
    MalformedPacket,
    NonIpEthertype,
    Ipv6Blocked,
    SpoofedSourceIp,
    MetadataBlocked,
    LinkLocalBlocked,
    LoopbackBlocked,
    NodeIpBlocked,
    Rfc1918LateralBlocked,
    CrossTenantVmBlocked,
    ReservedAddressBlocked,
    DirectEgressBypassBlocked,
    VmQuarantined,
}

impl TapDropReason {
    pub const fn code(self) -> u8 {
        match self {
            Self::MalformedPacket => 1,
            Self::NonIpEthertype => 2,
            Self::Ipv6Blocked => 3,
            Self::SpoofedSourceIp => 4,
            Self::MetadataBlocked => 5,
            Self::LinkLocalBlocked => 6,
            Self::LoopbackBlocked => 7,
            Self::NodeIpBlocked => 8,
            Self::Rfc1918LateralBlocked => 9,
            Self::CrossTenantVmBlocked => 10,
            Self::ReservedAddressBlocked => 11,
            Self::DirectEgressBypassBlocked => 12,
            Self::VmQuarantined => 13,
        }
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::MalformedPacket),
            2 => Some(Self::NonIpEthertype),
            3 => Some(Self::Ipv6Blocked),
            4 => Some(Self::SpoofedSourceIp),
            5 => Some(Self::MetadataBlocked),
            6 => Some(Self::LinkLocalBlocked),
            7 => Some(Self::LoopbackBlocked),
            8 => Some(Self::NodeIpBlocked),
            9 => Some(Self::Rfc1918LateralBlocked),
            10 => Some(Self::CrossTenantVmBlocked),
            11 => Some(Self::ReservedAddressBlocked),
            12 => Some(Self::DirectEgressBypassBlocked),
            13 => Some(Self::VmQuarantined),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedPacket => "malformed_packet",
            Self::NonIpEthertype => "non_ip_ethertype",
            Self::Ipv6Blocked => "ipv6_blocked",
            Self::SpoofedSourceIp => "spoofed_source_ip",
            Self::MetadataBlocked => "metadata_blocked",
            Self::LinkLocalBlocked => "link_local_blocked",
            Self::LoopbackBlocked => "loopback_blocked",
            Self::NodeIpBlocked => "node_ip_blocked",
            Self::Rfc1918LateralBlocked => "rfc1918_lateral_blocked",
            Self::CrossTenantVmBlocked => "cross_tenant_vm_blocked",
            Self::ReservedAddressBlocked => "reserved_address_blocked",
            Self::DirectEgressBypassBlocked => "direct_egress_bypass_blocked",
            Self::VmQuarantined => "vm_quarantined",
        }
    }
}

/// Exact 32-byte `#[repr(C)]` event written by the eBPF TC program into
/// `BPF_MAP_TYPE_RINGBUF` on every dropped packet.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TapDropEvent {
    pub timestamp_ns: u64,
    pub src_ip_be: u32,
    pub dst_ip_be: u32,
    pub tenant_vni: u32,
    pub src_port_be: u16,
    pub dst_port_be: u16,
    pub proto: u8,
    pub direction: u8,
    pub reason: u8,
    pub _pad0: u8,
    pub _pad1: u32,
}

impl TapDropEvent {
    pub const SIZE: usize = 32;

    /// Decode a raw 32-byte `BPF_MAP_TYPE_RINGBUF` sample into a [`TapDropEvent`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        let timestamp_ns = u64::from_ne_bytes(bytes[0..8].try_into().ok()?);
        let src_ip_be = u32::from_ne_bytes(bytes[8..12].try_into().ok()?);
        let dst_ip_be = u32::from_ne_bytes(bytes[12..16].try_into().ok()?);
        let tenant_vni = u32::from_ne_bytes(bytes[16..20].try_into().ok()?);
        let src_port_be = u16::from_ne_bytes(bytes[20..22].try_into().ok()?);
        let dst_port_be = u16::from_ne_bytes(bytes[22..24].try_into().ok()?);
        let proto = bytes[24];
        let direction = bytes[25];
        let reason = bytes[26];
        let _pad0 = bytes[27];
        let _pad1 = u32::from_ne_bytes(bytes[28..32].try_into().ok()?);
        Some(Self {
            timestamp_ns,
            src_ip_be,
            dst_ip_be,
            tenant_vni,
            src_port_be,
            dst_port_be,
            proto,
            direction,
            reason,
            _pad0,
            _pad1,
        })
    }

    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0_u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.timestamp_ns.to_ne_bytes());
        out[8..12].copy_from_slice(&self.src_ip_be.to_ne_bytes());
        out[12..16].copy_from_slice(&self.dst_ip_be.to_ne_bytes());
        out[16..20].copy_from_slice(&self.tenant_vni.to_ne_bytes());
        out[20..22].copy_from_slice(&self.src_port_be.to_ne_bytes());
        out[22..24].copy_from_slice(&self.dst_port_be.to_ne_bytes());
        out[24] = self.proto;
        out[25] = self.direction;
        out[26] = self.reason;
        out[27] = self._pad0;
        out[28..32].copy_from_slice(&self._pad1.to_ne_bytes());
        out
    }

    pub fn src_ip(self) -> Ipv4Addr {
        Ipv4Addr::from(self.src_ip_be.to_ne_bytes())
    }

    pub fn dst_ip(self) -> Ipv4Addr {
        Ipv4Addr::from(self.dst_ip_be.to_ne_bytes())
    }

    pub fn src_port(self) -> u16 {
        u16::from_be_bytes(self.src_port_be.to_ne_bytes())
    }

    pub fn dst_port(self) -> u16 {
        u16::from_be_bytes(self.dst_port_be.to_ne_bytes())
    }

    pub fn direction_enum(self) -> Option<TapFlowDirection> {
        TapFlowDirection::from_code(self.direction)
    }

    pub fn reason_enum(self) -> Option<TapDropReason> {
        TapDropReason::from_code(self.reason)
    }
}

/// Per-VM TAP TC ingress isolation policy compiled into eBPF bytecode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapIsolationPolicy {
    pub node_name: String,
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    /// Per-node guest netns IPv4 address (`100.64.x.y`).
    pub guest_ip: Ipv4Addr,
    /// Stable tenant-scoped overlay virtual IP (`100.96.x.y`).
    pub virtual_ip: Ipv4Addr,
    /// Host node IPv4 address blocked from guest lateral access.
    pub node_ip: Ipv4Addr,
    /// Node-local `cw-egress` proxy IPv4 address explicitly allowed on
    /// `egress_proxy_port` (TCP).
    pub egress_proxy_ip: Ipv4Addr,
    /// Node-local `cw-egress` TCP listener port.
    pub egress_proxy_port: u16,
    /// Optional node-local gateway IP permitted to receive return TCP traffic
    /// from guest daemon (`7777`) and SSH (`2222`) ports.
    pub gateway_return_ip: Option<Ipv4Addr>,
    /// When `true` (default), drop all direct public internet traffic so every
    /// outbound flow must traverse `cw-egress` (non-bypassable egress).
    pub enforce_egress_only: bool,
}

/// Node-wide defaults for constructing per-VM [`TapIsolationPolicy`] instances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapIsolationConfig {
    pub node_name: String,
    pub node_ip: Ipv4Addr,
    pub egress_proxy_ip: Ipv4Addr,
    pub egress_proxy_port: u16,
    pub gateway_return_ip: Option<Ipv4Addr>,
    pub enforce_egress_only: bool,
    /// When `true` (production Linux nodes), attaching a real kernel TAP
    /// interface loads the compiled `BPF_PROG_TYPE_SCHED_CLS` program into the
    /// kernel and attaches it via `BPF_TCX_INGRESS` fail-closed.
    pub enforce_kernel_attach: bool,
}

impl TapIsolationConfig {
    pub fn for_node(node_name: impl Into<String>) -> Self {
        Self {
            node_name: node_name.into(),
            node_ip: DEFAULT_NODE_IP,
            egress_proxy_ip: DEFAULT_EGRESS_PROXY_IP,
            egress_proxy_port: DEFAULT_EGRESS_PROXY_PORT,
            gateway_return_ip: Some(DEFAULT_EGRESS_PROXY_IP),
            enforce_egress_only: true,
            enforce_kernel_attach: false,
        }
    }

    pub fn policy_for_vm(
        &self,
        vm_id: &str,
        organization_id: &str,
        tenant_vni: u32,
        guest_ip: Ipv4Addr,
        virtual_ip: Ipv4Addr,
    ) -> TapIsolationPolicy {
        TapIsolationPolicy {
            node_name: self.node_name.clone(),
            vm_id: vm_id.to_owned(),
            organization_id: organization_id.to_owned(),
            tenant_vni,
            guest_ip,
            virtual_ip,
            node_ip: self.node_ip,
            egress_proxy_ip: self.egress_proxy_ip,
            egress_proxy_port: self.egress_proxy_port,
            gateway_return_ip: self.gateway_return_ip,
            enforce_egress_only: self.enforce_egress_only,
        }
    }
}

/// Structured JSON audit event emitted on every TAP eBPF packet drop
/// (stdout -> Alloy -> Loki), matching Codewire's Cilium/Hubble drop audit contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapAuditEvent {
    pub event: String,
    pub policy: String,
    pub action: String,
    pub direction: TapFlowDirection,
    pub reason: String,
    pub node_name: String,
    pub vm_id: String,
    pub organization_id: String,
    pub tenant_vni: u32,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub kernel_timestamp_ns: u64,
    #[serde(with = "crate::types::utc_rfc3339")]
    pub timestamp: OffsetDateTime,
}

/// Sink for structured TAP eBPF drop audit events.
pub trait TapAuditSink: Send + Sync {
    fn record(&self, event: &TapAuditEvent);
}

/// Default production sink emitting structured JSON drop events via `tracing`
/// (captured from stdout by Alloy and shipped to Loki).
#[derive(Debug, Default)]
pub struct TracingTapAuditSink;

impl TapAuditSink for TracingTapAuditSink {
    fn record(&self, event: &TapAuditEvent) {
        tracing::warn!(
            target: TAP_AUDIT_TARGET,
            event = %event.event,
            policy = %event.policy,
            action = %event.action,
            direction = event.direction.as_str(),
            reason = %event.reason,
            node_name = %event.node_name,
            vm_id = %event.vm_id,
            organization_id = %event.organization_id,
            tenant_vni = event.tenant_vni,
            src_ip = %event.src_ip,
            dst_ip = %event.dst_ip,
            src_port = event.src_port,
            dst_port = event.dst_port,
            proto = event.proto,
            kernel_timestamp_ns = event.kernel_timestamp_ns,
            timestamp = %crate::types::utc_rfc3339::format(event.timestamp),
            "tap ebpf packet dropped"
        );
    }
}

/// In-memory TAP drop audit sink for deterministic unit and contract tests.
#[derive(Debug, Default)]
pub struct InMemoryTapAuditSink {
    events: Mutex<Vec<TapAuditEvent>>,
}

impl InMemoryTapAuditSink {
    pub fn events(&self) -> Vec<TapAuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl TapAuditSink for InMemoryTapAuditSink {
    fn record(&self, event: &TapAuditEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event.clone());
    }
}

/// Prometheus metrics registry for Slice 8B TAP eBPF isolation and conntrack.
#[derive(Debug)]
pub struct TapEbpfMetrics {
    registry: Registry,
    drops_total: IntCounterVec,
    allows_total: IntCounterVec,
    active_programs: IntGauge,
    conntrack_entries: IntGauge,
    ringbuf_events_total: IntCounterVec,
}

impl TapEbpfMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();
        let drops_total = IntCounterVec::new(
            Opts::new(
                TAP_DROPS_METRIC,
                "Total packets dropped by cw-metal-worker TAP eBPF TC isolation by direction and reason.",
            ),
            &["direction", "reason"],
        )
        .map_err(|err| WorkerError::Overlay(format!("create tap drops metric: {err}")))?;
        let allows_total = IntCounterVec::new(
            Opts::new(
                TAP_ALLOWS_METRIC,
                "Total packets allowed by cw-metal-worker TAP eBPF TC isolation by direction.",
            ),
            &["direction"],
        )
        .map_err(|err| WorkerError::Overlay(format!("create tap allows metric: {err}")))?;
        let active_programs = IntGauge::with_opts(Opts::new(
            TAP_ACTIVE_PROGRAMS_METRIC,
            "Active per-VM TAP eBPF TC isolation programs attached to kernel TAP interfaces on this worker.",
        ))
        .map_err(|err| WorkerError::Overlay(format!("create tap programs gauge: {err}")))?;
        let conntrack_entries = IntGauge::with_opts(Opts::new(
            TAP_CONNTRACK_ENTRIES_METRIC,
            "Active allowed TAP conntrack flow entries tracked across attached VMs.",
        ))
        .map_err(|err| WorkerError::Overlay(format!("create tap conntrack gauge: {err}")))?;
        let ringbuf_events_total = IntCounterVec::new(
            Opts::new(
                TAP_RINGBUF_EVENTS_METRIC,
                "Total BPF_MAP_TYPE_RINGBUF drop records processed by status.",
            ),
            &["status"],
        )
        .map_err(|err| WorkerError::Overlay(format!("create ringbuf events metric: {err}")))?;

        registry
            .register(Box::new(drops_total.clone()))
            .map_err(|err| WorkerError::Overlay(format!("register tap drops metric: {err}")))?;
        registry
            .register(Box::new(allows_total.clone()))
            .map_err(|err| WorkerError::Overlay(format!("register tap allows metric: {err}")))?;
        registry
            .register(Box::new(active_programs.clone()))
            .map_err(|err| WorkerError::Overlay(format!("register tap programs gauge: {err}")))?;
        registry
            .register(Box::new(conntrack_entries.clone()))
            .map_err(|err| WorkerError::Overlay(format!("register tap conntrack gauge: {err}")))?;
        registry
            .register(Box::new(ringbuf_events_total.clone()))
            .map_err(|err| {
                WorkerError::Overlay(format!("register ringbuf events metric: {err}"))
            })?;

        Ok(Self {
            registry,
            drops_total,
            allows_total,
            active_programs,
            conntrack_entries,
            ringbuf_events_total,
        })
    }

    pub fn record_drop(&self, direction: TapFlowDirection, reason: TapDropReason) {
        self.drops_total
            .with_label_values(&[direction.as_str(), reason.as_str()])
            .inc();
    }

    pub fn record_allow(&self, direction: TapFlowDirection) {
        self.allows_total
            .with_label_values(&[direction.as_str()])
            .inc();
    }

    pub fn record_ringbuf_status(&self, status: &'static str) {
        self.ringbuf_events_total.with_label_values(&[status]).inc();
    }

    pub fn set_active_programs(&self, count: usize) {
        self.active_programs
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    pub fn set_conntrack_entries(&self, count: usize) {
        self.conntrack_entries
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    pub fn drop_count(&self, direction: TapFlowDirection, reason: TapDropReason) -> u64 {
        self.drops_total
            .with_label_values(&[direction.as_str(), reason.as_str()])
            .get()
    }

    pub fn allow_count(&self, direction: TapFlowDirection) -> u64 {
        self.allows_total
            .with_label_values(&[direction.as_str()])
            .get()
    }

    pub fn active_programs(&self) -> i64 {
        self.active_programs.get()
    }

    pub fn conntrack_entries(&self) -> i64 {
        self.conntrack_entries.get()
    }

    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let encoder = TextEncoder::new();
        let mut buf = Vec::new();
        encoder
            .encode(&self.registry.gather(), &mut buf)
            .map_err(|err| WorkerError::Overlay(format!("encode tap prometheus metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Overlay(format!("utf8 tap prometheus metrics: {err}")))
    }
}

/// Flow 5-tuple tracked in the per-VM TAP conntrack set for allowed flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowTuple {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    proto: u8,
}

struct AttachedVmTap {
    policy: TapIsolationPolicy,
    program: CompiledTapProgram,
    conntrack: HashSet<FlowTuple>,
    quarantined: bool,
    drop_count: u64,
    /// Live kernel BPF program and TCX link FDs when attached to a real Linux
    /// TAP interface. Dropping these FDs atomically detaches the kernel filter.
    #[cfg(target_os = "linux")]
    kernel_handles: Option<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)>,
}

impl AttachedVmTap {
    fn has_kernel_attachment(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.kernel_handles.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

fn count_kernel_attached_programs(attached: &HashMap<String, AttachedVmTap>) -> usize {
    attached
        .values()
        .filter(|entry| entry.has_kernel_attachment())
        .count()
}

/// Per-node TAP eBPF isolation controller managing compiled TC ingress
/// programs, `BPF_MAP_TYPE_RINGBUF` drop event decoding, structured Loki audit
/// logs, and Prometheus drop/conntrack metrics.
pub struct TapIsolationEnforcer {
    config: TapIsolationConfig,
    metrics: Arc<TapEbpfMetrics>,
    audit_sink: Arc<dyn TapAuditSink>,
    attached: Mutex<HashMap<String, AttachedVmTap>>,
    #[cfg(target_os = "linux")]
    kernel_ringbuf: Mutex<Option<linux::KernelRingbufReader>>,
}

impl TapIsolationEnforcer {
    pub fn new(config: TapIsolationConfig) -> Result<Self, WorkerError> {
        Ok(Self {
            config,
            metrics: Arc::new(TapEbpfMetrics::new()?),
            audit_sink: Arc::new(TracingTapAuditSink),
            attached: Mutex::new(HashMap::new()),
            #[cfg(target_os = "linux")]
            kernel_ringbuf: Mutex::new(None),
        })
    }

    pub fn with_sink(
        config: TapIsolationConfig,
        metrics: Arc<TapEbpfMetrics>,
        audit_sink: Arc<dyn TapAuditSink>,
    ) -> Self {
        Self {
            config,
            metrics,
            audit_sink,
            attached: Mutex::new(HashMap::new()),
            #[cfg(target_os = "linux")]
            kernel_ringbuf: Mutex::new(None),
        }
    }

    pub fn config(&self) -> &TapIsolationConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<TapEbpfMetrics> {
        &self.metrics
    }

    /// Compile and attach a per-VM TC ingress eBPF isolation program.
    pub fn attach_vm(
        &self,
        vm_id: &str,
        organization_id: &str,
        tenant_vni: u32,
        guest_ip: Ipv4Addr,
        virtual_ip: Ipv4Addr,
    ) -> Result<TapIsolationPolicy, WorkerError> {
        let policy =
            self.config
                .policy_for_vm(vm_id, organization_id, tenant_vni, guest_ip, virtual_ip);
        // Compile with ringbuf slot enabled (synthetic FD `1` for deterministic
        // bytecode emission; real Linux attachment re-compiles with the live
        // kernel `BPF_MAP_TYPE_RINGBUF` FD).
        let program = compile_tap_ingress_program(&policy, Some(1));
        let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            vm_id.to_owned(),
            AttachedVmTap {
                policy: policy.clone(),
                program,
                conntrack: HashSet::new(),
                quarantined: false,
                drop_count: 0,
                #[cfg(target_os = "linux")]
                kernel_handles: None,
            },
        );
        self.metrics
            .set_active_programs(count_kernel_attached_programs(&guard));
        Ok(policy)
    }

    /// Load the compiled eBPF TC ingress program for `vm_id` into the Linux
    /// kernel with a live `BPF_MAP_TYPE_RINGBUF` FD and attach it fail-closed
    /// to TAP interface `ifindex` via `BPF_TCX_INGRESS`.
    #[cfg(target_os = "linux")]
    pub fn attach_vm_kernel_tap(&self, vm_id: &str, ifindex: u32) -> Result<(), WorkerError> {
        use std::os::fd::AsRawFd as _;

        let ringbuf_fd = {
            let mut rb_guard = self
                .kernel_ringbuf
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if rb_guard.is_none() {
                let reader = linux::KernelRingbufReader::create(linux::DEFAULT_RINGBUF_BYTES)
                    .map_err(|err| {
                        WorkerError::Overlay(format!(
                            "create kernel TAP BPF_MAP_TYPE_RINGBUF: {err}"
                        ))
                    })?;
                *rb_guard = Some(reader);
            }
            rb_guard.as_ref().map(|r| r.map_fd()).ok_or_else(|| {
                WorkerError::Overlay("kernel TAP ringbuf reader unavailable".into())
            })?
        };

        let policy = self.policy_for_vm(vm_id).ok_or_else(|| {
            WorkerError::NotFound(format!("no TAP eBPF policy attached for VM {vm_id}"))
        })?;
        let program = compile_tap_ingress_program(&policy, Some(ringbuf_fd));
        let prog_name = format!("cw_tap_{}", &vm_id[..vm_id.len().min(8)]);
        let prog_fd =
            linux::load_sched_cls_program(&program.instructions, &prog_name).map_err(|err| {
                WorkerError::Overlay(format!(
                    "load kernel TAP eBPF program for VM {vm_id}: {err}"
                ))
            })?;
        let link_fd = linux::attach_tcx_ingress(ifindex, prog_fd.as_raw_fd()).map_err(|err| {
            WorkerError::Overlay(format!(
                "attach kernel TAP eBPF TCX ingress on ifindex {ifindex} for VM {vm_id}: {err}"
            ))
        })?;

        let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get_mut(vm_id).ok_or_else(|| {
            WorkerError::NotFound(format!("VM {vm_id} detached during kernel TAP attach"))
        })?;
        entry.program = program;
        entry.kernel_handles = Some((prog_fd, link_fd));
        self.metrics
            .set_active_programs(count_kernel_attached_programs(&guard));
        Ok(())
    }

    /// Drain any pending kernel `BPF_MAP_TYPE_RINGBUF` drop records, matching
    /// each record to its attached VM policy by `(tenant_vni, src_ip)` and
    /// emitting Prometheus counters + structured Loki audit logs.
    #[cfg(target_os = "linux")]
    pub fn drain_kernel_ringbuf(&self) -> usize {
        let mut samples: Vec<Vec<u8>> = Vec::new();
        {
            let mut rb_guard = self
                .kernel_ringbuf
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(reader) = rb_guard.as_mut() else {
                return 0;
            };
            reader.drain_samples(|bytes| samples.push(bytes.to_vec()));
        }
        if samples.is_empty() {
            return 0;
        }
        let policies: Vec<TapIsolationPolicy> = self
            .attached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|v| v.policy.clone())
            .collect();
        let fallback_policy = self.config.policy_for_vm(
            "unknown",
            "unknown",
            0,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
        );
        let mut processed = 0usize;
        for sample in &samples {
            let matched = TapDropEvent::from_bytes(sample)
                .and_then(|ev| {
                    let src = ev.src_ip();
                    policies
                        .iter()
                        .find(|p| {
                            p.tenant_vni == ev.tenant_vni
                                && (p.guest_ip == src || p.virtual_ip == src)
                        })
                        .or_else(|| policies.iter().find(|p| p.tenant_vni == ev.tenant_vni))
                })
                .unwrap_or(&fallback_policy);
            if self.ingest_ringbuf_sample(matched, sample).is_ok() {
                processed = processed.saturating_add(1);
            }
        }
        processed
    }

    /// Detach a VM's TAP eBPF program and release its conntrack entries.
    pub fn detach_vm(&self, vm_id: &str) {
        let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(vm_id);
        self.metrics
            .set_active_programs(count_kernel_attached_programs(&guard));
        let total_conntrack: usize = guard.values().map(|v| v.conntrack.len()).sum();
        self.metrics.set_conntrack_entries(total_conntrack);
    }

    /// Return a copy of the attached [`TapIsolationPolicy`] for `vm_id`, if any.
    pub fn policy_for_vm(&self, vm_id: &str) -> Option<TapIsolationPolicy> {
        self.attached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map(|v| v.policy.clone())
    }

    /// Lock down or unlock a VM's TAP isolation policy for host-enforced
    /// quarantine containment (#8552). While quarantined, all guest ingress
    /// packets are dropped unconditionally and existing conntrack state is cleared.
    pub fn set_vm_quarantined(&self, vm_id: &str, quarantined: bool) -> Result<(), WorkerError> {
        let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get_mut(vm_id).ok_or_else(|| {
            WorkerError::NotFound(format!("no TAP eBPF program attached for VM {vm_id}"))
        })?;
        entry.quarantined = quarantined;
        if quarantined {
            entry.conntrack.clear();
            let total_conntrack: usize = guard.values().map(|v| v.conntrack.len()).sum();
            self.metrics.set_conntrack_entries(total_conntrack);
        }
        Ok(())
    }

    /// Return `true` when `vm_id` has TAP quarantine lockdown active.
    pub fn is_vm_quarantined(&self, vm_id: &str) -> bool {
        self.attached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .is_some_and(|v| v.quarantined)
    }

    /// Return the cumulative TAP drop count recorded for `vm_id`.
    pub fn vm_drop_count(&self, vm_id: &str) -> u64 {
        self.attached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .map_or(0, |v| v.drop_count)
    }

    /// Execute the compiled TC ingress eBPF bytecode for `vm_id` against a raw
    /// Ethernet frame, ingesting any emitted `BPF_MAP_TYPE_RINGBUF` drop event
    /// into Loki audit logs and Prometheus counters, and tracking allowed flows
    /// in conntrack.
    pub fn evaluate_ingress_frame(
        &self,
        vm_id: &str,
        frame: &[u8],
    ) -> Result<(u32, Option<TapDropReason>), WorkerError> {
        let (policy, program, quarantined) = {
            let guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = guard.get(vm_id).ok_or_else(|| {
                WorkerError::NotFound(format!("no TAP eBPF program attached for VM {vm_id}"))
            })?;
            (
                entry.policy.clone(),
                entry.program.clone(),
                entry.quarantined,
            )
        };

        if quarantined {
            self.increment_vm_drop_count(vm_id);
            self.metrics
                .record_drop(TapFlowDirection::Ingress, TapDropReason::VmQuarantined);
            let tuple = parse_ipv4_flow_tuple(frame);
            let audit = TapAuditEvent {
                event: "tap_ebpf_drop".to_owned(),
                policy: TAP_POLICY_NAME.to_owned(),
                action: "drop".to_owned(),
                direction: TapFlowDirection::Ingress,
                reason: TapDropReason::VmQuarantined.as_str().to_owned(),
                node_name: policy.node_name.clone(),
                vm_id: policy.vm_id.clone(),
                organization_id: policy.organization_id.clone(),
                tenant_vni: policy.tenant_vni,
                src_ip: tuple.map_or_else(|| policy.guest_ip.to_string(), |t| t.src_ip.to_string()),
                dst_ip: tuple.map_or_else(
                    || Ipv4Addr::UNSPECIFIED.to_string(),
                    |t| t.dst_ip.to_string(),
                ),
                src_port: tuple.map_or(0, |t| t.src_port),
                dst_port: tuple.map_or(0, |t| t.dst_port),
                proto: tuple.map_or(0, |t| t.proto),
                kernel_timestamp_ns: 0,
                timestamp: OffsetDateTime::now_utc(),
            };
            self.audit_sink.record(&audit);
            return Ok((TC_ACT_SHOT, Some(TapDropReason::VmQuarantined)));
        }

        let verdict = eval_tap_bytecode(&program, frame)
            .map_err(|err| WorkerError::Overlay(format!("eval TAP eBPF bytecode: {err}")))?;

        if verdict.tc_action == TC_ACT_OK {
            self.metrics.record_allow(TapFlowDirection::Ingress);
            if let Some(tuple) = parse_ipv4_flow_tuple(frame) {
                let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.get_mut(vm_id) {
                    entry.conntrack.insert(tuple);
                }
                let total_conntrack: usize = guard.values().map(|v| v.conntrack.len()).sum();
                self.metrics.set_conntrack_entries(total_conntrack);
            }
            return Ok((TC_ACT_OK, None));
        }

        if let Some(drop_event) = verdict.drop_event {
            let reason = self.ingest_ringbuf_sample(&policy, &drop_event.to_bytes())?;
            return Ok((verdict.tc_action, Some(reason)));
        }

        self.increment_vm_drop_count(vm_id);
        self.metrics.record_ringbuf_status("dropped");
        self.metrics
            .record_drop(TapFlowDirection::Ingress, TapDropReason::MalformedPacket);
        Ok((verdict.tc_action, Some(TapDropReason::MalformedPacket)))
    }

    fn increment_vm_drop_count(&self, vm_id: &str) {
        let mut guard = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(vm_id) {
            entry.drop_count = entry.drop_count.saturating_add(1);
        }
    }

    /// Decode a raw `BPF_MAP_TYPE_RINGBUF` sample, increment Prometheus drop
    /// counters, and emit a structured JSON audit event to [`TapAuditSink`].
    pub fn ingest_ringbuf_sample(
        &self,
        policy: &TapIsolationPolicy,
        sample: &[u8],
    ) -> Result<TapDropReason, WorkerError> {
        let Some(event) = TapDropEvent::from_bytes(sample) else {
            self.metrics.record_ringbuf_status("malformed");
            return Err(WorkerError::Overlay(format!(
                "malformed TAP ringbuf sample ({} bytes, expected >= {})",
                sample.len(),
                TapDropEvent::SIZE
            )));
        };
        let direction = event.direction_enum().unwrap_or(TapFlowDirection::Ingress);
        let reason = event
            .reason_enum()
            .unwrap_or(TapDropReason::MalformedPacket);

        self.increment_vm_drop_count(&policy.vm_id);
        self.metrics.record_ringbuf_status("decoded");
        self.metrics.record_drop(direction, reason);

        let audit = TapAuditEvent {
            event: "tap_ebpf_drop".to_owned(),
            policy: TAP_POLICY_NAME.to_owned(),
            action: "drop".to_owned(),
            direction,
            reason: reason.as_str().to_owned(),
            node_name: policy.node_name.clone(),
            vm_id: policy.vm_id.clone(),
            organization_id: policy.organization_id.clone(),
            tenant_vni: event.tenant_vni,
            src_ip: event.src_ip().to_string(),
            dst_ip: event.dst_ip().to_string(),
            src_port: event.src_port(),
            dst_port: event.dst_port(),
            proto: event.proto,
            kernel_timestamp_ns: event.timestamp_ns,
            timestamp: OffsetDateTime::now_utc(),
        };
        self.audit_sink.record(&audit);
        Ok(reason)
    }
}

fn parse_ipv4_flow_tuple(frame: &[u8]) -> Option<FlowTuple> {
    if frame.len() < 34 || frame[12] != 0x08 || frame[13] != 0x00 {
        return None;
    }
    let ihl = usize::from(frame[14] & 0x0f) * 4;
    let proto = frame[23];
    let src_ip = Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
    let dst_ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
    let (src_port, dst_port) = if (proto == 6 || proto == 17) && frame.len() >= 14 + ihl + 4 {
        let base = 14 + ihl;
        (
            u16::from_be_bytes([frame[base], frame[base + 1]]),
            u16::from_be_bytes([frame[base + 2], frame[base + 3]]),
        )
    } else {
        (0, 0)
    };
    Some(FlowTuple {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attach_vm_without_kernel_handles_keeps_active_programs_zero() {
        let enforcer =
            TapIsolationEnforcer::new(TapIsolationConfig::for_node("metal-node-test")).unwrap();
        assert_eq!(enforcer.metrics().active_programs(), 0);

        enforcer
            .attach_vm(
                "vm-1",
                "org-1",
                100,
                Ipv4Addr::new(100, 64, 1, 2),
                Ipv4Addr::new(100, 96, 1, 2),
            )
            .unwrap();
        enforcer
            .attach_vm(
                "vm-2",
                "org-1",
                100,
                Ipv4Addr::new(100, 64, 1, 3),
                Ipv4Addr::new(100, 96, 1, 3),
            )
            .unwrap();
        assert_eq!(enforcer.metrics().active_programs(), 0);
        let rendered = enforcer.metrics().render_prometheus().unwrap();
        assert!(
            rendered.contains(&format!("{TAP_ACTIVE_PROGRAMS_METRIC} 0")),
            "expected zero active programs gauge:\n{rendered}"
        );

        enforcer.detach_vm("vm-1");
        enforcer.detach_vm("vm-2");
        assert_eq!(enforcer.metrics().active_programs(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn active_programs_counts_only_entries_with_kernel_handles() {
        use std::os::fd::OwnedFd;

        let enforcer =
            TapIsolationEnforcer::new(TapIsolationConfig::for_node("metal-node-test")).unwrap();
        enforcer
            .attach_vm(
                "vm-in-memory",
                "org-1",
                100,
                Ipv4Addr::new(100, 64, 1, 2),
                Ipv4Addr::new(100, 96, 1, 2),
            )
            .unwrap();
        enforcer
            .attach_vm(
                "vm-kernel",
                "org-1",
                100,
                Ipv4Addr::new(100, 64, 1, 3),
                Ipv4Addr::new(100, 96, 1, 3),
            )
            .unwrap();
        assert_eq!(enforcer.metrics().active_programs(), 0);

        // Simulate kernel TAP attachment on one of the two VMs using real OwnedFds.
        let prog_fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        let link_fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        {
            let mut guard = enforcer
                .attached
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.get_mut("vm-kernel").unwrap().kernel_handles = Some((prog_fd, link_fd));
            enforcer
                .metrics
                .set_active_programs(count_kernel_attached_programs(&guard));
        }
        assert_eq!(enforcer.metrics().active_programs(), 1);

        // Detaching the in-memory-only VM leaves the kernel-attached count at 1.
        enforcer.detach_vm("vm-in-memory");
        assert_eq!(enforcer.metrics().active_programs(), 1);

        // Detaching the kernel-attached VM drops the gauge back to 0.
        enforcer.detach_vm("vm-kernel");
        assert_eq!(enforcer.metrics().active_programs(), 0);
    }
}
