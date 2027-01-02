//! Fail-closed VMM UID resolution and candidate-UID extraction for
//! `cw-metal-worker` startup re-adoption from `cw-metal-holder`.

use std::path::Path;

use codewire_metal_holder::protocol::{AdoptedVmEntry, VmRole};

use crate::control_manifest::VmControlManifest;
use crate::uid_pool::{UidSlot, is_warm_pool_standby_uid};

/// Parse the unprivileged per-VM UID from a hosted-guest socket path shaped
/// `<socket_base>/cw-<uid>/.../<socket>` (only considering parent directory
/// components so a socket filename can never match).
pub(super) fn parse_uid_from_socket_path(path: &Path, uid_base: u32) -> Option<u32> {
    for ancestor in path.ancestors().skip(1) {
        let Some(name) = ancestor.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(raw_uid) = name.strip_prefix("cw-") else {
            continue;
        };
        if !raw_uid.is_empty() && raw_uid.bytes().all(|b| b.is_ascii_digit()) {
            let uid = raw_uid.parse::<u32>().ok()?;
            return (uid >= uid_base).then_some(uid);
        }
    }
    None
}

pub(super) fn manifest_socket_uids(manifest: &VmControlManifest, uid_base: u32) -> Vec<u32> {
    let mut uids = Vec::new();
    for path in [
        manifest.vsock_socket.as_deref(),
        manifest.ch_api_socket.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(uid) = parse_uid_from_socket_path(path, uid_base)
            && !uids.contains(&uid)
        {
            uids.push(uid);
        }
    }
    uids
}

pub(super) fn manifest_candidate_uids(
    manifest: &VmControlManifest,
    uid_base: u32,
    entry_uid: Option<u32>,
) -> Vec<u32> {
    let mut uids = Vec::new();
    let mut push_uid = |uid: u32| {
        if uid > 0 && !uids.contains(&uid) {
            uids.push(uid);
        }
    };
    if let Some(uid) = entry_uid {
        push_uid(uid);
    }
    if let Some(uid) = manifest.vmm_uid {
        push_uid(uid);
    }
    for uid in manifest_socket_uids(manifest, uid_base) {
        push_uid(uid);
    }
    push_uid(manifest.uid);
    uids
}

fn is_standby_runtime_dir_name(name: &str) -> bool {
    let Some(hex) = name.strip_prefix('w') else {
        return false;
    };
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

struct VerifiedUidSignals {
    holder_uid: Option<u32>,
    manifest_sock_uid: Option<u32>,
}

fn cross_check_uid_signals(
    manifest: &VmControlManifest,
    entry: &AdoptedVmEntry,
    uid_base: u32,
    enforce_peer_uid: bool,
) -> Result<VerifiedUidSignals, String> {
    if let Some(m_uid) = manifest.vmm_uid
        && m_uid < uid_base
    {
        return Err(format!(
            "manifest vmm_uid {m_uid} is below uid_base {uid_base}"
        ));
    }
    if let Some(m_gid) = manifest.vmm_gid {
        if manifest.vmm_uid.is_none() {
            return Err("manifest sets vmm_gid without vmm_uid".to_owned());
        }
        if m_gid < uid_base {
            return Err(format!(
                "manifest vmm_gid {m_gid} is below uid_base {uid_base}"
            ));
        }
        if manifest.vmm_uid != Some(m_gid) {
            return Err(format!(
                "manifest vmm_gid {m_gid} disagrees with vmm_uid {:?}",
                manifest.vmm_uid
            ));
        }
    }

    if enforce_peer_uid
        && let Some(raw_holder_uid) = entry.uid
        && raw_holder_uid < uid_base
    {
        return Err(format!(
            "holder reported privileged or out-of-range uid {raw_holder_uid} (uid_base={uid_base})"
        ));
    }
    let holder_uid = entry.uid.filter(|&uid| uid >= uid_base);

    let ch_sock_uid = manifest
        .ch_api_socket
        .as_deref()
        .and_then(|p| parse_uid_from_socket_path(p, uid_base));
    let vsock_sock_uid = manifest
        .vsock_socket
        .as_deref()
        .and_then(|p| parse_uid_from_socket_path(p, uid_base));
    if let (Some(ch_u), Some(vsock_u)) = (ch_sock_uid, vsock_sock_uid)
        && ch_u != vsock_u
    {
        return Err(format!(
            "manifest ch_api_socket uid {ch_u} disagrees with vsock_socket uid {vsock_u}"
        ));
    }
    let manifest_sock_uid = vsock_sock_uid.or(ch_sock_uid);

    if let (Some(m_uid), Some(h_uid)) = (manifest.vmm_uid, holder_uid)
        && m_uid != h_uid
    {
        return Err(format!(
            "adopted VMM UID mismatch: manifest.vmm_uid={m_uid}, holder.uid={h_uid}"
        ));
    }
    if let (Some(m_uid), Some(s_uid)) = (manifest.vmm_uid, manifest_sock_uid)
        && m_uid != s_uid
    {
        return Err(format!(
            "adopted VMM UID mismatch: manifest.vmm_uid={m_uid}, socket_path_uid={s_uid}"
        ));
    }
    if let (Some(h_uid), Some(s_uid)) = (holder_uid, manifest_sock_uid)
        && h_uid != s_uid
    {
        return Err(format!(
            "adopted VMM UID mismatch: holder.uid={h_uid}, socket_path_uid={s_uid}"
        ));
    }

    Ok(VerifiedUidSignals {
        holder_uid,
        manifest_sock_uid,
    })
}

/// Fail-closed resolution of the actual `(owner_uid, owner_gid)` running the
/// adopted VMM process across `cw-metal-worker` restarts.
///
/// Cross-checks every available trusted signal:
/// - `manifest.vmm_uid` (worker-only `0600 root:root` control manifest),
/// - `entry.uid` (from `cw-metal-holder`'s `AdoptInventory`),
/// - `cw-<uid>` parent directory in tamper-isolated manifest socket paths
///   (backward-compatibility recovery for pre-fix manifests paired with older
///   `OnDelete` holders whose `AdoptInventory` omits `uid`, and for restarted
///   standby-claimed VMs running as `VmRole::Workload`), and
/// - kernel `SO_PEERCRED` UID observed on the live `ch_api_socket` when
///   running as root with real artifacts (`enforce_peer_uid == true`).
pub(super) fn resolve_adopted_vmm_owner_uid(
    manifest: &VmControlManifest,
    entry: &AdoptedVmEntry,
    uid_slot: UidSlot,
    uid_base: u32,
    ch_peer_uid: Option<u32>,
    enforce_peer_uid: bool,
) -> Result<(u32, u32), String> {
    let is_standby_backed = entry.vm_id != manifest.vm_id
        || manifest.holder_vm_id.is_some()
        || entry.role == VmRole::Standby;
    let signals = cross_check_uid_signals(manifest, entry, uid_base, enforce_peer_uid)?;
    let has_standby_runtime_dir = manifest
        .runtime_dir_name
        .as_deref()
        .is_some_and(is_standby_runtime_dir_name);

    let owner_uid = if let Some(resolved) = manifest
        .vmm_uid
        .or(signals.holder_uid)
        .or(signals.manifest_sock_uid)
    {
        if resolved != uid_slot.uid {
            if !is_warm_pool_standby_uid(resolved, uid_base) {
                return Err(format!(
                    "adopted VMM UID mismatch: expected uid_slot.uid={}, got foreign uid {resolved} outside warm-pool standby range",
                    uid_slot.uid
                ));
            }
            // Distinct warm-pool standby UIDs require worker-only manifest or
            // standby-role provenance (covering live standbys AND restarted
            // standby-claimed workloads preserving `cw-<uid>` / `w<hex>`).
            let has_standby_provenance = manifest.vmm_uid.is_some()
                || is_standby_backed
                || signals.manifest_sock_uid == Some(resolved)
                || has_standby_runtime_dir;
            if !has_standby_provenance {
                return Err(format!(
                    "non-standby adopted VMM UID mismatch: expected uid_slot.uid={}, got {resolved}",
                    uid_slot.uid
                ));
            }
        }
        resolved
    } else if is_standby_backed {
        if enforce_peer_uid {
            match ch_peer_uid {
                Some(peer_uid)
                    if peer_uid == uid_slot.uid || is_warm_pool_standby_uid(peer_uid, uid_base) =>
                {
                    peer_uid
                }
                Some(peer_uid) => {
                    return Err(format!(
                        "claimed warm standby ch_api socket peer UID {peer_uid} is outside uid_slot ({}) and warm-pool standby range (uid_base={uid_base})",
                        uid_slot.uid
                    ));
                }
                None => {
                    return Err(
                        "claimed warm standby missing verified VMM UID in manifest, holder inventory, and ch_api socket"
                            .to_owned(),
                    );
                }
            }
        } else {
            uid_slot.uid
        }
    } else {
        uid_slot.uid
    };

    if enforce_peer_uid {
        match ch_peer_uid {
            Some(peer_uid) if peer_uid == owner_uid => {}
            Some(peer_uid) => {
                return Err(format!(
                    "adopted VMM ch_api socket peer UID mismatch: expected {owner_uid}, got {peer_uid}"
                ));
            }
            None => {
                return Err("failed reading SO_PEERCRED from adopted VMM ch_api socket".to_owned());
            }
        }
    }

    let owner_gid = if let Some(m_gid) = manifest.vmm_gid {
        m_gid
    } else if owner_uid == uid_slot.uid {
        uid_slot.gid
    } else {
        owner_uid
    };
    Ok((owner_uid, owner_gid))
}
