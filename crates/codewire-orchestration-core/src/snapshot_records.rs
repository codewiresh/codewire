//! The `standard` runtime's own live-snapshot checkpoint, restore, and fallback
//! records (#7242, `docs/journeys/snapshots-and-forks.md`, `snap-capture-live`
//! and `snap-fork`): the lines `cw __pod-runtime` writes to its container's log
//! after capturing a live Cloud Hypervisor `vm.snapshot`, failing to capture
//! one, restoring a forked VM from one, or falling back to a cold boot.
//!
//! Guest output reaches that log only escaped and prefixed `guest-daemon: `, so
//! a line whose text starts with [`RECORD_MARKER`] was written by the host-side
//! runtime. Orchestration decides live-checkpoint clearing and fast fork
//! restore strictly from these host-observed lines plus the source's live
//! workspace binding `interception = true` decision (#4002).

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The marker of a live-snapshot capture, capture-failed, restored, or fallback
/// record written by `cw __pod-runtime`.
pub const RECORD_MARKER: &str = "standard runtime: vm-snapshot-record ";

/// How far back a read for live-snapshot capture or restore completion looks,
/// and how much it reads at most: guest output is capped at 64 KiB/s (11.25 MiB
/// raw over 180 s, plus kubelet RFC3339 timestamps and `guest-daemon: ` prefixes),
/// so 24 MiB prevents tail truncation on busy guests.
pub const READ_WINDOW: Duration = Duration::from_secs(180);
pub const READ_LIMIT_BYTES: i64 = 24 * 1024 * 1024;

/// Sentinel `image_disk_id` written by `cw __pod-runtime` for `oci-pull` custom
/// workspace disks (matching `codewire-local-vmm/src/image_disk.rs`).
pub const CUSTOM_IMAGE_DISK_ID_SENTINEL: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// A completed host-observed live snapshot capture record emitted by
/// `cw __pod-runtime` after `vm.snapshot` and durable `snapshot-checkpoint/`
/// metadata write succeed, BEFORE `vm-pause-record {"event":"paused"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedRecord {
    pub restore_generation: u64,
    pub vmm_sha256: String,
    pub runtime_image_digest: String,
    pub image_disk_id: String,
    pub build_id: String,
    pub config_sha256: String,
    pub state_sha256: String,
    pub memory_bytes: u64,
    pub at_unix_ms: u64,
    /// True ONLY when host `cw __pod-runtime` stripped any stale hibernate or
    /// staging trees, verified exact checkpoint entries and digests with
    /// `O_NOFOLLOW`, and synced parent directories while paused (#7140).
    #[serde(default)]
    pub verified_clean: bool,
}

impl CapturedRecord {
    fn is_valid(&self) -> bool {
        self.restore_generation >= 1
            && self.memory_bytes > 0
            && is_lowercase_hex(&self.vmm_sha256, 64)
            && is_sha256_digest(&self.runtime_image_digest)
            && is_lowercase_hex(&self.image_disk_id, 64)
            && is_lowercase_hex(&self.build_id, 32)
            && is_lowercase_hex(&self.config_sha256, 64)
            && is_lowercase_hex(&self.state_sha256, 64)
    }
}

/// Verified live-checkpoint metadata persisted in
/// `hosted_snapshots.live_checkpoint_record` combining the host-observed
/// [`CapturedRecord`] with the source VM's exact shape (`vcpu_count`,
/// `memory_mib`, `disk_gib`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveCheckpointMetadata {
    pub restore_generation: u64,
    pub vmm_sha256: String,
    pub runtime_image_digest: String,
    pub image_disk_id: String,
    pub build_id: String,
    pub config_sha256: String,
    pub state_sha256: String,
    pub memory_bytes: u64,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub at_unix_ms: u64,
    /// Public SHA-256 hex digest of the source Sandbox's active interception
    /// CA certificate (`platform_interception_cas.certificate_der`, never
    /// private key material) at capture time, used by same-Sandbox Checkpoint
    /// in-place restore to decide whether the live CA still matches (#6819).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_sha256: Option<String>,
}

impl LiveCheckpointMetadata {
    /// Builds persisted metadata from a validated [`CapturedRecord`] and the
    /// locked source environment's VM shape. Returns `None` if any field is out
    /// of bounds.
    pub fn from_captured(
        record: &CapturedRecord,
        vcpu_count: u8,
        memory_mib: u32,
        disk_gib: u32,
    ) -> Option<Self> {
        let meta = Self {
            restore_generation: record.restore_generation,
            vmm_sha256: record.vmm_sha256.clone(),
            runtime_image_digest: record.runtime_image_digest.clone(),
            image_disk_id: record.image_disk_id.clone(),
            build_id: record.build_id.clone(),
            config_sha256: record.config_sha256.clone(),
            state_sha256: record.state_sha256.clone(),
            memory_bytes: record.memory_bytes,
            vcpu_count,
            memory_mib,
            disk_gib,
            at_unix_ms: record.at_unix_ms,
            ca_cert_sha256: None,
        };
        meta.is_valid().then_some(meta)
    }

    /// Attaches the public SHA-256 hex digest of the source Sandbox's active
    /// interception CA certificate if valid, returning `self` unchanged when
    /// invalid or absent.
    pub fn with_ca_cert_sha256(mut self, ca_cert_sha256: Option<String>) -> Self {
        self.ca_cert_sha256 = ca_cert_sha256.filter(|hex| is_lowercase_hex(hex, 64));
        self
    }

    /// Checks whether this deployment's current `standard` `pod-runtime` digest
    /// can live-restore this checkpoint (`Ok(())`) or returns a stable machine
    /// reason when forks must fall back to a cold disk boot.
    pub fn runtime_live_restore_status(
        &self,
        current_runtime_digest: Option<&str>,
    ) -> Result<(), &'static str> {
        let Some(current) = current_runtime_digest else {
            return Err("standard_runtime_unavailable");
        };
        if self.runtime_image_digest != current {
            return Err("runtime_image_digest_mismatch");
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        self.restore_generation >= 1
            && self.memory_bytes > 0
            && (1..=32).contains(&self.vcpu_count)
            && (128..=65_536).contains(&self.memory_mib)
            && (1..=16_384).contains(&self.disk_gib)
            && is_lowercase_hex(&self.vmm_sha256, 64)
            && is_sha256_digest(&self.runtime_image_digest)
            && is_lowercase_hex(&self.image_disk_id, 64)
            && is_lowercase_hex(&self.build_id, 32)
            && is_lowercase_hex(&self.config_sha256, 64)
            && is_lowercase_hex(&self.state_sha256, 64)
            && self
                .ca_cert_sha256
                .as_deref()
                .is_none_or(|hex| is_lowercase_hex(hex, 64))
    }

    /// Serializes for `hosted_snapshots.live_checkpoint_record`.
    pub fn to_metadata_json(&self) -> serde_json::Value {
        let mut object = serde_json::json!({
            "restore_generation": self.restore_generation,
            "vmm_sha256": self.vmm_sha256,
            "runtime_image_digest": self.runtime_image_digest,
            "image_disk_id": self.image_disk_id,
            "build_id": self.build_id,
            "config_sha256": self.config_sha256,
            "state_sha256": self.state_sha256,
            "memory_bytes": self.memory_bytes,
            "vcpu_count": self.vcpu_count,
            "memory_mib": self.memory_mib,
            "disk_gib": self.disk_gib,
            "at_unix_ms": self.at_unix_ms,
        });
        if let Some(ca_cert_sha256) = &self.ca_cert_sha256
            && let Some(map) = object.as_object_mut()
        {
            map.insert(
                "ca_cert_sha256".to_owned(),
                serde_json::Value::String(ca_cert_sha256.clone()),
            );
        }
        object
    }

    /// Parses a stored `hosted_snapshots.live_checkpoint_record` JSONB payload
    /// strictly.
    pub fn from_metadata_json(value: &serde_json::Value) -> Option<Self> {
        let meta: Self = serde_json::from_value(value.clone()).ok()?;
        meta.is_valid().then_some(meta)
    }
}

/// Stable reason why a `standard` checkpoint cannot be restored live into its
/// target Sandbox (`allow_cold_fallback = false` refuses before stopping the
/// Sandbox with this code, #6819).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointLiveRestoreIncompatibility {
    UnsupportedRuntime,
    StandardRuntimeUnavailable,
    MissingMetadata,
    RuntimeImageDigestMismatch,
    ShapeMismatch,
    ImageDiskMismatch,
}

impl CheckpointLiveRestoreIncompatibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedRuntime => "unsupported_runtime",
            Self::StandardRuntimeUnavailable => "standard_runtime_unavailable",
            Self::MissingMetadata => "live_checkpoint_metadata_missing",
            Self::RuntimeImageDigestMismatch => "runtime_image_digest_mismatch",
            Self::ShapeMismatch => "shape_mismatch",
            Self::ImageDiskMismatch => "image_disk_mismatch",
        }
    }
}

/// Target Sandbox shape and runtime attributes evaluated against a checkpoint's
/// `live_checkpoint_record` (#6819).
#[derive(Debug, Clone, Copy)]
pub struct LiveRestoreTarget<'a> {
    pub runtime_profile: &'a str,
    pub isolation_tier: &'a str,
    pub image: &'a str,
    pub cpu_millicores: i64,
    pub memory_mib: i64,
    pub disk_gib: i64,
}

/// Evaluates whether a checkpoint's `live_checkpoint_record` can restore live
/// Cloud Hypervisor RAM into a target Sandbox (#6819, shared by API admission
/// and the worker restore planner so both decide identically).
pub fn plan_checkpoint_live_restore(
    target: &LiveRestoreTarget<'_>,
    standard_runtime: Option<&crate::sandbox::template::StandardRuntime>,
    live_checkpoint_record: Option<&serde_json::Value>,
) -> Result<u64, CheckpointLiveRestoreIncompatibility> {
    if target.isolation_tier != "standard" {
        return Err(CheckpointLiveRestoreIncompatibility::UnsupportedRuntime);
    }
    if target.runtime_profile == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2 {
        let Some(meta) =
            live_checkpoint_record.and_then(LiveCheckpointMetadata::from_metadata_json)
        else {
            return Err(CheckpointLiveRestoreIncompatibility::MissingMetadata);
        };
        if crate::sandbox::template::standard_vcpus_for_millicores(target.cpu_millicores)
            != i64::from(meta.vcpu_count)
            || target.memory_mib != i64::from(meta.memory_mib)
            || target.disk_gib != i64::from(meta.disk_gib)
        {
            return Err(CheckpointLiveRestoreIncompatibility::ShapeMismatch);
        }
        return Ok(meta.restore_generation);
    }
    if target.runtime_profile != crate::sandbox::template::RUNTIME_PROFILE_STANDARD {
        return Err(CheckpointLiveRestoreIncompatibility::UnsupportedRuntime);
    }
    let Some(runtime) = standard_runtime else {
        return Err(CheckpointLiveRestoreIncompatibility::StandardRuntimeUnavailable);
    };
    let Some(current_runtime_digest) = runtime.runtime_image_digest() else {
        return Err(CheckpointLiveRestoreIncompatibility::StandardRuntimeUnavailable);
    };
    let Some(meta) = live_checkpoint_record.and_then(LiveCheckpointMetadata::from_metadata_json)
    else {
        return Err(CheckpointLiveRestoreIncompatibility::MissingMetadata);
    };
    if meta.runtime_image_digest != current_runtime_digest {
        return Err(CheckpointLiveRestoreIncompatibility::RuntimeImageDigestMismatch);
    }
    if crate::sandbox::template::standard_vcpus_for_millicores(target.cpu_millicores)
        != i64::from(meta.vcpu_count)
        || target.memory_mib != i64::from(meta.memory_mib)
        || target.disk_gib != i64::from(meta.disk_gib)
    {
        return Err(CheckpointLiveRestoreIncompatibility::ShapeMismatch);
    }
    if runtime.uses_oci_pull(target.image) {
        if meta.image_disk_id != CUSTOM_IMAGE_DISK_ID_SENTINEL {
            return Err(CheckpointLiveRestoreIncompatibility::ImageDiskMismatch);
        }
    } else {
        let disk = runtime.disk_for_or_primary(target.image);
        if disk.verity_root_hash() != meta.image_disk_id || disk.verity_salt() != meta.build_id {
            return Err(CheckpointLiveRestoreIncompatibility::ImageDiskMismatch);
        }
    }
    Ok(meta.restore_generation)
}

/// A host-observed record emitted when live snapshot `vm.snapshot` failed or
/// timed out and `pod-runtime` cleaned up partial files, leaving the VM paused
/// for disk-only capture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureFailedRecord {
    pub reason: String,
    pub at_unix_ms: u64,
}

/// A completed host-observed snapshot-fork restore record emitted after
/// `rebind-ok\n` succeeds, the memory file is deleted, and Pod ports open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoredRecord {
    pub restore_generation: u64,
    pub at_unix_ms: u64,
}

/// A host-observed fallback record emitted when a forked Pod could not restore
/// the snapshot checkpoint and fell back to a clean cold disk boot.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackRecord {
    pub restore_generation: u64,
    pub reason: String,
    pub at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "event", deny_unknown_fields)]
pub enum SnapshotRecord {
    #[serde(rename = "captured")]
    Captured(CapturedRecord),
    #[serde(rename = "capture-failed")]
    CaptureFailed(CaptureFailedRecord),
    #[serde(rename = "restored")]
    Restored(RestoredRecord),
    #[serde(rename = "fallback")]
    Fallback(FallbackRecord),
}

impl SnapshotRecord {
    fn is_valid(&self) -> bool {
        match self {
            Self::Captured(record) => record.is_valid(),
            Self::CaptureFailed(record) => is_valid_reason_token(&record.reason),
            Self::Restored(record) => record.restore_generation >= 1,
            Self::Fallback(record) => {
                record.restore_generation >= 1 && is_known_fallback_reason(&record.reason)
            }
        }
    }
}

/// A record, with the time the kubelet logged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    pub at_unix_ms: i64,
    pub record: SnapshotRecord,
}

/// What a read of the runtime's log held.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Read {
    /// In the order they were logged.
    pub logged: Vec<Logged>,
    /// Marked lines that did not parse or validate strictly. Only the count is
    /// kept; nothing of any dropped or refused line is retained.
    pub refused: usize,
}

impl Read {
    pub fn records(&self) -> Vec<SnapshotRecord> {
        self.logged
            .iter()
            .map(|logged| logged.record.clone())
            .collect()
    }

    /// Returns the last host-observed `restored` or `fallback` record for
    /// `restore_generation`, if any.
    pub fn last_restore_outcome(&self, restore_generation: u64) -> Option<&SnapshotRecord> {
        self.logged
            .iter()
            .rev()
            .find_map(|entry| match &entry.record {
                SnapshotRecord::Restored(record)
                    if record.restore_generation == restore_generation =>
                {
                    Some(&entry.record)
                }
                SnapshotRecord::Fallback(record)
                    if record.restore_generation == restore_generation =>
                {
                    Some(&entry.record)
                }
                _ => None,
            })
    }

    /// Returns the last host-observed `restored` or `fallback` record of any
    /// generation in the log, if any.
    pub fn last_any_restore_outcome(&self) -> Option<&SnapshotRecord> {
        self.logged
            .iter()
            .rev()
            .find_map(|entry| match &entry.record {
                SnapshotRecord::Restored(_) | SnapshotRecord::Fallback(_) => Some(&entry.record),
                _ => None,
            })
    }
}

/// The records in `log`, the runtime container's log read with timestamps:
/// each line is the kubelet's RFC 3339 time, a space, then what the runtime
/// wrote. A line is read only when its text after the time starts with
/// [`RECORD_MARKER`], and then only when the rest is exactly one valid record's
/// JSON: unknown fields, wrong types, duplicates, invalid digests/reasons, and
/// trailing text are refused.
pub fn read(log: &[u8]) -> Read {
    let mut read = Read::default();
    for line in log.split(|byte| *byte == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let Some((time, text)) = line.split_once(' ') else {
            continue;
        };
        let Some(at_unix_ms) = kubelet_time(time) else {
            continue;
        };
        let Some(json) = text.strip_prefix(RECORD_MARKER) else {
            continue;
        };
        match serde_json::from_str::<SnapshotRecord>(json) {
            Ok(record) if record.is_valid() => {
                read.logged.push(Logged { at_unix_ms, record });
            }
            _ => read.refused += 1,
        }
    }
    read
}

fn kubelet_time(time: &str) -> Option<i64> {
    crate::time_util::parse_rfc3339_utc(time)
        .ok()
        .map(crate::time_util::unix_timestamp_millis)
}

fn is_lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_sha256_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| is_lowercase_hex(hex, 64))
}

fn is_known_fallback_reason(reason: &str) -> bool {
    matches!(
        reason,
        "generation-consumed"
            | "generation-mismatch"
            | "vmm-digest-mismatch"
            | "runtime-image-digest-mismatch"
            | "image-disk-mismatch"
            | "vm-config-mismatch"
            | "damaged-memory-file"
            | "restore-failed"
            | "rebind-failed"
    )
}

fn is_valid_reason_token(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= 64
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_captured_json() -> String {
        format!(
            r#"{{"event":"captured","restore_generation":3,"vmm_sha256":"{}","runtime_image_digest":"sha256:{}","image_disk_id":"{}","build_id":"{}","config_sha256":"{}","state_sha256":"{}","memory_bytes":4294967296,"at_unix_ms":1764249000000}}"#,
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(32),
            "e".repeat(64),
            "f".repeat(64),
        )
    }

    #[test]
    fn parses_captured_failed_restored_and_fallback_and_ignores_guest_spoofs() {
        let log = format!(
            "2026-12-06T12:00:00.000Z guest-daemon: {RECORD_MARKER}{}\n\
             2026-12-06T12:00:01.000Z {RECORD_MARKER}{}\n\
             2026-12-06T12:00:02.000Z {RECORD_MARKER}{{\"event\":\"capture-failed\",\"reason\":\"capture-timed-out\",\"at_unix_ms\":1764249002000}}\n\
             2026-12-06T12:00:03.000Z {RECORD_MARKER}{{\"event\":\"restored\",\"restore_generation\":3,\"at_unix_ms\":1764249003000}}\n\
             2026-12-06T12:00:04.000Z {RECORD_MARKER}{{\"event\":\"fallback\",\"restore_generation\":4,\"reason\":\"vm-config-mismatch\",\"at_unix_ms\":1764249004000}}\n",
            sample_captured_json(),
            sample_captured_json(),
        );
        let parsed = read(log.as_bytes());
        assert_eq!(parsed.refused, 0);
        assert_eq!(parsed.logged.len(), 4);
        assert!(matches!(
            &parsed.logged[0].record,
            SnapshotRecord::Captured(c) if c.restore_generation == 3 && c.memory_bytes == 4_294_967_296
        ));
        assert!(matches!(
            &parsed.logged[1].record,
            SnapshotRecord::CaptureFailed(f) if f.reason == "capture-timed-out"
        ));
        assert!(matches!(
            parsed.last_restore_outcome(3),
            Some(SnapshotRecord::Restored(r)) if r.restore_generation == 3
        ));
        assert!(matches!(
            parsed.last_restore_outcome(4),
            Some(SnapshotRecord::Fallback(f)) if f.reason == "vm-config-mismatch"
        ));
        assert!(parsed.last_restore_outcome(99).is_none());
    }

    #[test]
    fn refuses_malformed_unknown_fields_and_invalid_digests() {
        let bad_lines = [
            // Unknown field
            r#"{"event":"restored","restore_generation":1,"at_unix_ms":1,"extra":true}"#.to_owned(),
            // Zero generation
            r#"{"event":"restored","restore_generation":0,"at_unix_ms":1}"#.to_owned(),
            // Zero memory_bytes
            format!(
                r#"{{"event":"captured","restore_generation":1,"vmm_sha256":"{}","runtime_image_digest":"sha256:{}","image_disk_id":"{}","build_id":"{}","config_sha256":"{}","state_sha256":"{}","memory_bytes":0,"at_unix_ms":1}}"#,
                "a".repeat(64),
                "b".repeat(64),
                "c".repeat(64),
                "d".repeat(32),
                "e".repeat(64),
                "f".repeat(64),
            ),
            // Uppercase hex digest
            format!(
                r#"{{"event":"captured","restore_generation":1,"vmm_sha256":"{}","runtime_image_digest":"sha256:{}","image_disk_id":"{}","build_id":"{}","config_sha256":"{}","state_sha256":"{}","memory_bytes":4096,"at_unix_ms":1}}"#,
                "A".repeat(64),
                "b".repeat(64),
                "c".repeat(64),
                "d".repeat(32),
                "e".repeat(64),
                "f".repeat(64),
            ),
            // Unknown fallback reason
            r#"{"event":"fallback","restore_generation":1,"reason":"bogus","at_unix_ms":1}"#
                .to_owned(),
            // Malformed JSON
            "{not json".to_owned(),
            // Trailing text
            r#"{"event":"capture-failed","reason":"capture-failed","at_unix_ms":1} trailing"#
                .to_owned(),
        ];
        let mut log = String::new();
        for json in &bad_lines {
            log.push_str(&format!("2026-12-06T12:00:00.000Z {RECORD_MARKER}{json}\n"));
        }
        let parsed = read(log.as_bytes());
        assert!(parsed.logged.is_empty());
        assert_eq!(parsed.refused, bad_lines.len());
    }

    #[test]
    fn live_checkpoint_metadata_round_trips_and_validates_bounds() {
        let captured: CapturedRecord = serde_json::from_str(&format!(
            r#"{{"restore_generation":3,"vmm_sha256":"{}","runtime_image_digest":"sha256:{}","image_disk_id":"{}","build_id":"{}","config_sha256":"{}","state_sha256":"{}","memory_bytes":4294967296,"at_unix_ms":1764249000000}}"#,
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(32),
            "e".repeat(64),
            "f".repeat(64),
        ))
        .unwrap();
        let meta = LiveCheckpointMetadata::from_captured(&captured, 2, 4096, 120).unwrap();
        let json = meta.to_metadata_json();
        assert_eq!(
            LiveCheckpointMetadata::from_metadata_json(&json),
            Some(meta.clone())
        );
        assert!(LiveCheckpointMetadata::from_captured(&captured, 0, 4096, 120).is_none());
        assert!(LiveCheckpointMetadata::from_captured(&captured, 33, 4096, 120).is_none());
        assert!(LiveCheckpointMetadata::from_captured(&captured, 2, 64, 120).is_none());
        assert!(LiveCheckpointMetadata::from_captured(&captured, 2, 65_537, 120).is_none());
        assert!(LiveCheckpointMetadata::from_captured(&captured, 2, 4096, 0).is_none());
        assert!(LiveCheckpointMetadata::from_captured(&captured, 2, 4096, 16_385).is_none());
        assert!(LiveCheckpointMetadata::from_metadata_json(&serde_json::json!({})).is_none());

        // Optional `ca_cert_sha256` round-trips when valid and rejects malformed values.
        let ca_hex = "9".repeat(64);
        let with_ca = meta.clone().with_ca_cert_sha256(Some(ca_hex.clone()));
        assert_eq!(with_ca.ca_cert_sha256.as_deref(), Some(ca_hex.as_str()));
        let with_ca_json = with_ca.to_metadata_json();
        assert_eq!(
            LiveCheckpointMetadata::from_metadata_json(&with_ca_json),
            Some(with_ca.clone())
        );
        let mut bad_ca_json = with_ca_json;
        bad_ca_json["ca_cert_sha256"] = serde_json::json!("not-hex");
        assert!(LiveCheckpointMetadata::from_metadata_json(&bad_ca_json).is_none());

        // Runtime digest compatibility status.
        assert_eq!(
            with_ca.runtime_live_restore_status(Some(&with_ca.runtime_image_digest)),
            Ok(())
        );
        assert_eq!(
            with_ca.runtime_live_restore_status(None),
            Err("standard_runtime_unavailable")
        );
        assert_eq!(
            with_ca.runtime_live_restore_status(Some(&format!("sha256:{}", "0".repeat(64)))),
            Err("runtime_image_digest_mismatch")
        );
    }

    #[test]
    fn captured_record_defaults_verified_clean_false_and_accepts_true() {
        let base_json = serde_json::json!({
            "event": "captured",
            "restore_generation": 2,
            "vmm_sha256": "a".repeat(64),
            "runtime_image_digest": format!("sha256:{}", "b".repeat(64)),
            "image_disk_id": "c".repeat(64),
            "build_id": "d".repeat(32),
            "config_sha256": "e".repeat(64),
            "state_sha256": "f".repeat(64),
            "memory_bytes": 4_294_967_296_u64,
            "at_unix_ms": 1_764_500_000_000_u64,
        });
        let legacy_line = format!("2026-12-11T12:00:00Z {RECORD_MARKER}{base_json}\n");
        let parsed = read(legacy_line.as_bytes());
        assert_eq!(parsed.refused, 0);
        let SnapshotRecord::Captured(legacy) = &parsed.logged[0].record else {
            panic!("expected captured");
        };
        assert!(!legacy.verified_clean);

        let mut clean_json = base_json;
        clean_json["verified_clean"] = serde_json::json!(true);
        let clean_line = format!("2026-12-11T12:00:01Z {RECORD_MARKER}{clean_json}\n");
        let parsed_clean = read(clean_line.as_bytes());
        assert_eq!(parsed_clean.refused, 0);
        let SnapshotRecord::Captured(clean) = &parsed_clean.logged[0].record else {
            panic!("expected captured");
        };
        assert!(clean.verified_clean);
    }

    #[test]
    fn plan_checkpoint_live_restore_supports_metal_v2_and_enforces_shape_and_isolation() {
        let meta = LiveCheckpointMetadata {
            restore_generation: 5,
            vmm_sha256: "a".repeat(64),
            runtime_image_digest: format!("sha256:{}", "b".repeat(64)),
            image_disk_id: "c".repeat(64),
            build_id: "d".repeat(32),
            config_sha256: "e".repeat(64),
            state_sha256: "f".repeat(64),
            memory_bytes: 2_147_483_648,
            vcpu_count: 2,
            memory_mib: 2048,
            disk_gib: 20,
            at_unix_ms: 1_764_500_000_000,
            ca_cert_sha256: None,
        }
        .to_metadata_json();

        let ok_target = LiveRestoreTarget {
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
            isolation_tier: "standard",
            image: "registry.example/workspace:latest",
            cpu_millicores: 2000,
            memory_mib: 2048,
            disk_gib: 20,
        };
        assert_eq!(
            plan_checkpoint_live_restore(&ok_target, None, Some(&meta)),
            Ok(5)
        );

        let wrong_shape = LiveRestoreTarget {
            memory_mib: 4096,
            ..ok_target
        };
        assert_eq!(
            plan_checkpoint_live_restore(&wrong_shape, None, Some(&meta)),
            Err(CheckpointLiveRestoreIncompatibility::ShapeMismatch)
        );

        let confidential = LiveRestoreTarget {
            isolation_tier: "confidential",
            ..ok_target
        };
        assert_eq!(
            plan_checkpoint_live_restore(&confidential, None, Some(&meta)),
            Err(CheckpointLiveRestoreIncompatibility::UnsupportedRuntime)
        );

        assert_eq!(
            plan_checkpoint_live_restore(&ok_target, None, None),
            Err(CheckpointLiveRestoreIncompatibility::MissingMetadata)
        );
    }
}
