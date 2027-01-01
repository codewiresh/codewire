//! Cloud Hypervisor CLI option contract validator for the pinned release (#8109).
//!
//! String-based unit tests alone cannot catch an invented or removed option key
//! inside a comma-separated Cloud Hypervisor flag value such as `--disk`
//! (`#8662` / `#8674`: `disable_io_uring=off` passed unit tests and failed at
//! boot with `Unknown option: disable_io_uring` on Cloud Hypervisor `v55.0.0`).
//!
//! This module provides two layers of protection:
//! 1. An exact static schema of the pinned Cloud Hypervisor `v55.0` CLI flags
//!    and comma-separated option keys (derived from `cloud-hypervisor v55.0.0
//!    --help` / `vmm/src/config.rs`), invoked by `CommandSpec::validate_allowlist`
//!    and contract tests.
//! 2. A real-binary invocation helper (`verify_args_with_binary`) that, when
//!    the pinned `cloud-hypervisor` binary is present in CI or local dev, runs
//!    it directly with a guaranteed-nonexistent `--api-socket` parent directory
//!    so Cloud Hypervisor executes its full `clap` + `VmConfig::parse` pipeline
//!    and exits immediately at `CreateApiServerSocket` without touching
//!    `/dev/kvm` or booting a VM.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::artifact::CLOUD_HYPERVISOR_RELEASE;

/// Cloud Hypervisor release whose CLI option schema is encoded below.
/// Must match [`CLOUD_HYPERVISOR_RELEASE`]; a version bump fails unit tests
/// until the schema is re-audited against the new release.
pub const CONTRACT_CLOUD_HYPERVISOR_RELEASE: &str = "v55.0";

/// Optional environment variable pointing directly at a `cloud-hypervisor`
/// binary for real-binary CLI contract verification.
pub const CLOUD_HYPERVISOR_BIN_ENV: &str = "CODEWIRE_CLOUD_HYPERVISOR_BIN";

const PROBE_NONEXISTENT_API_SOCKET: &str = "/nonexistent/cw-ch-cli-contract/api.sock";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagValueKind {
    Switch,
    OpaqueValue,
    EnumValue(&'static [&'static str]),
    OptionList {
        allowed_keys: &'static [&'static str],
        allowed_bare_tokens: &'static [&'static str],
        allow_bare_path: bool,
    },
}

struct FlagSpec {
    flag: &'static str,
    kind: FlagValueKind,
}

const FLAG_SPECS: &[FlagSpec] = &[
    FlagSpec {
        flag: "--api-socket",
        kind: FlagValueKind::OptionList {
            allowed_keys: &["path", "fd"],
            allowed_bare_tokens: &[],
            allow_bare_path: true,
        },
    },
    FlagSpec {
        flag: "--balloon",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "size",
                "deflate_on_oom",
                "free_page_reporting",
                "iommu",
                "id",
                "pci_segment",
                "pci_device_id",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--cmdline",
        kind: FlagValueKind::OpaqueValue,
    },
    FlagSpec {
        flag: "--console",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "file",
                "socket",
                "tcp",
                "server",
                "iommu",
                "id",
                "pci_segment",
                "pci_device_id",
            ],
            allowed_bare_tokens: &["off", "null", "pty", "tty"],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--cpus",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "boot",
                "max",
                "topology",
                "kvm_hyperv",
                "kvm_hint_realtime",
                "max_phys_bits",
                "affinity",
                "features",
                "nested",
                "core_scheduling",
                "profile",
                "x-cpuid-overrides",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--debug-console",
        kind: FlagValueKind::OptionList {
            allowed_keys: &["file", "iobase"],
            allowed_bare_tokens: &["off", "null", "pty", "tty"],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--device",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "path",
                "fd",
                "iommu",
                "id",
                "pci_segment",
                "pci_device_id",
                "x_nv_gpudirect_clique",
                "x_exclude_mmap_bars",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--disk",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "path",
                "readonly",
                "direct",
                "iommu",
                "num_queues",
                "queue_size",
                "vhost_user",
                "socket",
                "bw_size",
                "bw_one_time_burst",
                "bw_refill_time",
                "bw_burst_rate",
                "bw_burst_seconds",
                "bw_burst_recharge_seconds",
                "ops_size",
                "ops_one_time_burst",
                "ops_refill_time",
                "ops_burst_rate",
                "ops_burst_seconds",
                "ops_burst_recharge_seconds",
                "id",
                "pci_segment",
                "pci_device_id",
                "rate_limit_group",
                "queue_affinity",
                "serial",
                "backing_files",
                "sparse",
                "image_type",
                "lock_granularity",
                "guest_block_size",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--event-monitor",
        kind: FlagValueKind::OptionList {
            allowed_keys: &["path", "fd"],
            allowed_bare_tokens: &[],
            allow_bare_path: true,
        },
    },
    FlagSpec {
        flag: "--firmware",
        kind: FlagValueKind::OpaqueValue,
    },
    FlagSpec {
        flag: "--fs",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "tag",
                "socket",
                "num_queues",
                "queue_size",
                "id",
                "pci_segment",
                "pci_device_id",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--fw-cfg-config",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "e820",
                "kernel",
                "cmdline",
                "initramfs",
                "acpi_table",
                "items",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--generic-vhost-user",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "device_type",
                "socket",
                "queue_sizes",
                "id",
                "pci_segment",
                "pci_device_id",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--guest-reset-action",
        kind: FlagValueKind::EnumValue(&["reset-vm", "exit-vmm", "shutdown-vm"]),
    },
    FlagSpec {
        flag: "--guest-shutdown-action",
        kind: FlagValueKind::EnumValue(&["exit-vmm", "shutdown-vm"]),
    },
    FlagSpec {
        flag: "--host-data",
        kind: FlagValueKind::OpaqueValue,
    },
    FlagSpec {
        flag: "--igvm",
        kind: FlagValueKind::OpaqueValue,
    },
    FlagSpec {
        flag: "--initramfs",
        kind: FlagValueKind::OpaqueValue,
    },
    FlagSpec {
        flag: "--kernel",
        kind: FlagValueKind::OpaqueValue,
    },
    FlagSpec {
        flag: "--landlock",
        kind: FlagValueKind::Switch,
    },
    FlagSpec {
        flag: "--landlock-rules",
        kind: FlagValueKind::OptionList {
            allowed_keys: &["path", "access"],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--log-file",
        kind: FlagValueKind::OpaqueValue,
    },
    FlagSpec {
        flag: "--log-format",
        kind: FlagValueKind::OpaqueValue,
    },
    FlagSpec {
        flag: "--memory",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "size",
                "mergeable",
                "shared",
                "hugepages",
                "hugepage_size",
                "hotplug_method",
                "hotplug_size",
                "hotplugged_size",
                "prefault",
                "reserve",
                "thp",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--memory-zone",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "size",
                "file",
                "shared",
                "hugepages",
                "hugepage_size",
                "host_numa_node",
                "id",
                "hotplug_size",
                "hotplugged_size",
                "prefault",
                "reserve",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--net",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "tap",
                "ip",
                "mask",
                "mac",
                "host_mac",
                "fd",
                "iommu",
                "mtu",
                "num_queues",
                "queue_size",
                "id",
                "vhost_user",
                "socket",
                "vhost_mode",
                "bw_size",
                "bw_one_time_burst",
                "bw_refill_time",
                "bw_burst_rate",
                "bw_burst_seconds",
                "bw_burst_recharge_seconds",
                "ops_size",
                "ops_one_time_burst",
                "ops_refill_time",
                "ops_burst_rate",
                "ops_burst_seconds",
                "ops_burst_recharge_seconds",
                "pci_segment",
                "pci_device_id",
                "offload_tso",
                "offload_ufo",
                "offload_csum",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--no-shutdown",
        kind: FlagValueKind::Switch,
    },
    FlagSpec {
        flag: "--numa",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "guest_numa_id",
                "cpus",
                "distances",
                "device_id",
                "memory_zones",
                "pci_segments",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--pci-segment",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "pci_segment",
                "mmio32_aperture_weight",
                "mmio64_aperture_weight",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--platform",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "num_pci_segments",
                "iommu_segments",
                "iommu_address_width",
                "iommufd",
                "iommufd_fd",
                "vfio_p2p_dma",
                "system_manufacturer",
                "system_product_name",
                "system_version",
                "system_serial_number",
                "system_uuid",
                "system_sku_number",
                "system_family",
                "oem_strings",
                "chassis_asset_tag",
                "sev_snp",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--pmem",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "file",
                "size",
                "iommu",
                "discard_writes",
                "id",
                "pci_segment",
                "pci_device_id",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--pvpanic",
        kind: FlagValueKind::Switch,
    },
    FlagSpec {
        flag: "--rate-limit-group",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "bw_size",
                "bw_one_time_burst",
                "bw_refill_time",
                "bw_burst_rate",
                "bw_burst_seconds",
                "bw_burst_recharge_seconds",
                "ops_size",
                "ops_one_time_burst",
                "ops_refill_time",
                "ops_burst_rate",
                "ops_burst_seconds",
                "ops_burst_recharge_seconds",
                "id",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--restore",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "source_url",
                "prefault",
                "memory_restore_mode",
                "ready_fd",
                "external_fds",
                "resume",
                "zone_updates",
                "serial_file",
                "serial_socket",
                "serial_tcp",
                "console_file",
                "console_socket",
                "console_tcp",
                "net_fds",
                "vfio_fds",
                "iommufd_fd",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--rng",
        kind: FlagValueKind::OptionList {
            allowed_keys: &["src", "iommu", "pci_segment", "pci_device_id"],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--seccomp",
        kind: FlagValueKind::EnumValue(&["true", "false", "log", "errno"]),
    },
    FlagSpec {
        flag: "--serial",
        kind: FlagValueKind::OptionList {
            allowed_keys: &["file", "socket", "tcp", "server"],
            allowed_bare_tokens: &["off", "null", "pty", "tty"],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--tpm",
        kind: FlagValueKind::OptionList {
            allowed_keys: &["socket"],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--user-device",
        kind: FlagValueKind::OptionList {
            allowed_keys: &["socket", "id", "pci_segment", "pci_device_id"],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--vdpa",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "path",
                "num_queues",
                "iommu",
                "id",
                "pci_segment",
                "pci_device_id",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--vsock",
        kind: FlagValueKind::OptionList {
            allowed_keys: &[
                "cid",
                "socket",
                "socket_type",
                "iommu",
                "id",
                "pci_segment",
                "pci_device_id",
            ],
            allowed_bare_tokens: &[],
            allow_bare_path: false,
        },
    },
    FlagSpec {
        flag: "--watchdog",
        kind: FlagValueKind::Switch,
    },
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CliContractError {
    #[error("non-UTF-8 Cloud Hypervisor CLI argument at index {index}")]
    NonUtf8Argument { index: usize },
    #[error("unknown Cloud Hypervisor {CONTRACT_CLOUD_HYPERVISOR_RELEASE} CLI flag: {flag}")]
    UnknownFlag { flag: String },
    #[error("Cloud Hypervisor flag {flag} requires a non-empty value")]
    MissingValue { flag: String },
    #[error("Cloud Hypervisor flag {flag} takes no value")]
    UnexpectedValue { flag: String },
    #[error(
        "invalid value {value:?} for Cloud Hypervisor {CONTRACT_CLOUD_HYPERVISOR_RELEASE} flag {flag}"
    )]
    InvalidEnumValue { flag: String, value: String },
    #[error("empty option token in Cloud Hypervisor {flag} value: {raw}")]
    EmptyOptionToken { flag: String, raw: String },
    #[error(
        "unknown option key {key:?} for Cloud Hypervisor {CONTRACT_CLOUD_HYPERVISOR_RELEASE} flag {flag}"
    )]
    UnknownOptionKey { flag: String, key: String },
    #[error("empty value for option key {key:?} in Cloud Hypervisor flag {flag}")]
    EmptyOptionValue { flag: String, key: String },
    #[error(
        "invalid bare token {token:?} for Cloud Hypervisor {CONTRACT_CLOUD_HYPERVISOR_RELEASE} flag {flag}"
    )]
    InvalidBareToken { flag: String, token: String },
    #[error("invalid value {value:?} for option key {key:?} in Cloud Hypervisor flag {flag}")]
    InvalidOptionValue {
        flag: String,
        key: String,
        value: String,
    },
    #[error(
        "Cloud Hypervisor --disk num_queues ({num_queues}) must not exceed --cpus boot ({boot_vcpus})"
    )]
    DiskQueuesExceedBootVcpus { num_queues: u32, boot_vcpus: u32 },
    #[error("configured {CLOUD_HYPERVISOR_BIN_ENV} binary failed: {detail}")]
    BinaryUnavailable { detail: String },
    #[error("cloud-hypervisor binary rejected CLI arguments: {stderr}")]
    BinaryRejectedArgs { stderr: String },
    #[error("cloud-hypervisor binary did not reach post-parse VMM startup: {stderr}")]
    UnexpectedBinaryOutcome { stderr: String },
}

/// Validate a Cloud Hypervisor `OsString` argument slice against the pinned
/// `v55.0` CLI flag and option-key schema.
pub fn validate_os_args(args: &[OsString]) -> Result<(), CliContractError> {
    let mut utf8 = Vec::with_capacity(args.len());
    for (index, arg) in args.iter().enumerate() {
        let text = arg
            .to_str()
            .ok_or(CliContractError::NonUtf8Argument { index })?;
        utf8.push(text);
    }
    validate_args(&utf8)
}

/// Validate a Cloud Hypervisor string argument slice against the pinned
/// `v55.0` CLI flag and option-key schema.
pub fn validate_args<S: AsRef<str>>(args: &[S]) -> Result<(), CliContractError> {
    let mut boot_vcpus: Option<u32> = None;
    let mut disk_num_queues: Vec<u32> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_ref();
        let (flag, inline_value) = match token.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (token, None),
        };
        let Some(spec) = FLAG_SPECS.iter().find(|entry| entry.flag == flag) else {
            return Err(CliContractError::UnknownFlag {
                flag: flag.to_owned(),
            });
        };
        index += 1;

        match spec.kind {
            FlagValueKind::Switch => {
                if inline_value.is_some() {
                    return Err(CliContractError::UnexpectedValue {
                        flag: flag.to_owned(),
                    });
                }
            }
            FlagValueKind::OpaqueValue
            | FlagValueKind::EnumValue(_)
            | FlagValueKind::OptionList { .. } => {
                let value = match inline_value {
                    Some(v) => v,
                    None => {
                        let next = args.get(index).map(AsRef::as_ref).ok_or_else(|| {
                            CliContractError::MissingValue {
                                flag: flag.to_owned(),
                            }
                        })?;
                        if next.starts_with("--") {
                            return Err(CliContractError::MissingValue {
                                flag: flag.to_owned(),
                            });
                        }
                        index += 1;
                        next
                    }
                };
                if value.is_empty() {
                    return Err(CliContractError::MissingValue {
                        flag: flag.to_owned(),
                    });
                }
                validate_flag_value(spec.flag, spec.kind, value)?;
                if spec.flag == "--cpus" {
                    for part in split_top_level_commas(value) {
                        if let Some(("boot", raw)) = part.split_once('=') {
                            let parsed =
                                raw.parse::<u32>().ok().filter(|&n| n >= 1).ok_or_else(|| {
                                    CliContractError::InvalidOptionValue {
                                        flag: "--cpus".to_owned(),
                                        key: "boot".to_owned(),
                                        value: raw.to_owned(),
                                    }
                                })?;
                            boot_vcpus = Some(parsed);
                        }
                    }
                } else if spec.flag == "--disk" {
                    for part in split_top_level_commas(value) {
                        if let Some(("num_queues", raw)) = part.split_once('=') {
                            let parsed =
                                raw.parse::<u32>().ok().filter(|&n| n >= 1).ok_or_else(|| {
                                    CliContractError::InvalidOptionValue {
                                        flag: "--disk".to_owned(),
                                        key: "num_queues".to_owned(),
                                        value: raw.to_owned(),
                                    }
                                })?;
                            disk_num_queues.push(parsed);
                        }
                    }
                }
            }
        }
    }
    if let Some(boot) = boot_vcpus {
        for queues in disk_num_queues {
            if queues > boot {
                return Err(CliContractError::DiskQueuesExceedBootVcpus {
                    num_queues: queues,
                    boot_vcpus: boot,
                });
            }
        }
    }
    Ok(())
}

fn validate_flag_value(
    flag: &str,
    kind: FlagValueKind,
    value: &str,
) -> Result<(), CliContractError> {
    match kind {
        FlagValueKind::Switch | FlagValueKind::OpaqueValue => Ok(()),
        FlagValueKind::EnumValue(allowed) => {
            if allowed.contains(&value) {
                Ok(())
            } else {
                Err(CliContractError::InvalidEnumValue {
                    flag: flag.to_owned(),
                    value: value.to_owned(),
                })
            }
        }
        FlagValueKind::OptionList {
            allowed_keys,
            allowed_bare_tokens,
            allow_bare_path,
        } => {
            let parts = split_top_level_commas(value);
            if allow_bare_path
                && parts.len() == 1
                && !parts[0].contains('=')
                && parts[0].starts_with('/')
            {
                return Ok(());
            }
            for part in parts {
                if part.is_empty() {
                    return Err(CliContractError::EmptyOptionToken {
                        flag: flag.to_owned(),
                        raw: value.to_owned(),
                    });
                }
                if let Some((key, val)) = part.split_once('=') {
                    if !allowed_keys.contains(&key) {
                        return Err(CliContractError::UnknownOptionKey {
                            flag: flag.to_owned(),
                            key: key.to_owned(),
                        });
                    }
                    if val.is_empty() {
                        return Err(CliContractError::EmptyOptionValue {
                            flag: flag.to_owned(),
                            key: key.to_owned(),
                        });
                    }
                } else if !allowed_bare_tokens.contains(&part) {
                    return Err(CliContractError::InvalidBareToken {
                        flag: flag.to_owned(),
                        token: part.to_owned(),
                    });
                }
            }
            Ok(())
        }
    }
}

/// Split `value` on commas that are not nested inside `[...]` brackets.
fn split_top_level_commas(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth: usize = 0;
    let mut start = 0;
    for (idx, ch) in value.char_indices() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&value[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&value[start..]);
    parts
}

/// Return the expected `--disk` option keys supported by Cloud Hypervisor `v55.0`.
pub fn supported_disk_option_keys() -> &'static [&'static str] {
    FLAG_SPECS
        .iter()
        .find(|spec| spec.flag == "--disk")
        .and_then(|spec| match spec.kind {
            FlagValueKind::OptionList { allowed_keys, .. } => Some(allowed_keys),
            _ => None,
        })
        .unwrap_or(&[])
}

/// Discover a locally installed `cloud-hypervisor` binary matching
/// [`CLOUD_HYPERVISOR_RELEASE`], if one is available in CI or dev.
///
/// If [`CLOUD_HYPERVISOR_BIN_ENV`] is set, it must point to an executable
/// matching the pinned release or an error is returned.
pub fn discover_cloud_hypervisor_binary() -> Result<Option<PathBuf>, CliContractError> {
    if let Ok(explicit) = std::env::var(CLOUD_HYPERVISOR_BIN_ENV)
        && !explicit.trim().is_empty()
    {
        let path = PathBuf::from(explicit);
        if !binary_matches_pinned_release(&path)? {
            return Err(CliContractError::BinaryUnavailable {
                detail: format!(
                    "{} does not report Cloud Hypervisor {CLOUD_HYPERVISOR_RELEASE}",
                    path.display()
                ),
            });
        }
        return Ok(Some(path));
    }

    let mut candidates = Vec::new();
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            candidates.push(dir.join("cloud-hypervisor"));
        }
    }
    if let Ok(xdg_cache) = std::env::var("XDG_CACHE_HOME")
        && !xdg_cache.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(xdg_cache).join("codewire/local-vmm-v1/artifacts/cloud-hypervisor"),
        );
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(home).join(".cache/codewire/local-vmm-v1/artifacts/cloud-hypervisor"),
        );
    }
    candidates.push(PathBuf::from(
        "/opt/codewire/runtime/artifacts/cloud-hypervisor",
    ));

    for candidate in candidates {
        if candidate.is_file() && binary_matches_pinned_release(&candidate).unwrap_or(false) {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn binary_matches_pinned_release(binary: &Path) -> Result<bool, CliContractError> {
    let output = Command::new(binary)
        .arg("--version")
        .output()
        .map_err(|err| CliContractError::BinaryUnavailable {
            detail: format!("failed to execute {}: {err}", binary.display()),
        })?;
    if !output.status.success() {
        return Ok(false);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    let exact = format!("cloud-hypervisor {CLOUD_HYPERVISOR_RELEASE}");
    let patch_zero = format!("cloud-hypervisor {CLOUD_HYPERVISOR_RELEASE}.0");
    Ok(trimmed == exact || trimmed == patch_zero)
}

/// Invoke a real `cloud-hypervisor` binary with `args` (with `--api-socket`
/// redirected to a nonexistent parent directory and `--log-file` stripped) to
/// prove that `clap` and `VmConfig::parse` / `RestoreConfig::parse` accept
/// every flag and option key with zero `Unknown option` or parse errors.
pub fn verify_args_with_binary<S: AsRef<str>>(
    binary: &Path,
    args: &[S],
) -> Result<(), CliContractError> {
    let probe_args = rewrite_args_for_parse_probe(args);
    let output = Command::new(binary)
        .args(&probe_args)
        .output()
        .map_err(|err| CliContractError::BinaryUnavailable {
            detail: format!("failed to execute {}: {err}", binary.display()),
        })?;

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let combined = if stdout.is_empty() {
        stderr
    } else {
        format!("{stdout}\n{stderr}")
    };

    const PARSE_FAILURE_MARKERS: &[&str] = &[
        "Error parsing config",
        "Error parsing restore",
        "Error parsing --",
        "Unknown option:",
        "error: unexpected argument",
        "error: invalid value",
        "error: a value is required",
        "error: the following required arguments",
        "error: the argument",
    ];
    if PARSE_FAILURE_MARKERS
        .iter()
        .any(|marker| combined.contains(marker))
    {
        return Err(CliContractError::BinaryRejectedArgs { stderr: combined });
    }

    const POST_PARSE_MARKERS: &[&str] = &[
        "CreateApiServerSocket",
        "Error creation API server's socket",
        "StartVmmThread",
    ];
    if !POST_PARSE_MARKERS
        .iter()
        .any(|marker| combined.contains(marker))
    {
        return Err(CliContractError::UnexpectedBinaryOutcome { stderr: combined });
    }

    Ok(())
}

/// Verify that `cloud-hypervisor --help` documents every option key in our
/// static schema for the checked option-list flags.
pub fn verify_binary_help_matches_schema(binary: &Path) -> Result<(), CliContractError> {
    let output = Command::new(binary).arg("--help").output().map_err(|err| {
        CliContractError::BinaryUnavailable {
            detail: format!("failed to execute {} --help: {err}", binary.display()),
        }
    })?;
    if !output.status.success() {
        return Err(CliContractError::BinaryUnavailable {
            detail: format!("{} --help exited with {}", binary.display(), output.status),
        });
    }
    let help = String::from_utf8_lossy(&output.stdout);
    const CHECKED_FLAGS: &[&str] = &[
        "--balloon",
        "--cpus",
        "--disk",
        "--fs",
        "--fw-cfg-config",
        "--landlock-rules",
        "--memory",
        "--platform",
        "--rate-limit-group",
        "--restore",
        "--rng",
        "--vsock",
    ];
    for flag in CHECKED_FLAGS {
        let Some(spec) = FLAG_SPECS.iter().find(|entry| entry.flag == *flag) else {
            continue;
        };
        let FlagValueKind::OptionList { allowed_keys, .. } = spec.kind else {
            continue;
        };
        let section = extract_help_section(&help, flag).ok_or_else(|| {
            CliContractError::BinaryUnavailable {
                detail: format!("missing {flag} section in cloud-hypervisor --help"),
            }
        })?;
        for key in allowed_keys {
            let needle = format!("{key}=");
            if !section.contains(&needle) {
                return Err(CliContractError::UnknownOptionKey {
                    flag: (*flag).to_owned(),
                    key: (*key).to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn extract_help_section<'a>(help: &'a str, flag: &str) -> Option<&'a str> {
    let header = format!("      {flag} ");
    let start = help.find(&header)?;
    let rest = &help[start + header.len()..];
    let end = rest
        .find("\n      --")
        .or_else(|| rest.find("\n  -"))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

fn rewrite_args_for_parse_probe<S: AsRef<str>>(args: &[S]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 2);
    let mut saw_api_socket = false;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_ref();
        if token == "--api-socket" {
            saw_api_socket = true;
            out.push(token.to_owned());
            if let Some(val) = args.get(index + 1).map(AsRef::as_ref) {
                let replacement = if val.starts_with("path=") {
                    format!("path={PROBE_NONEXISTENT_API_SOCKET}")
                } else {
                    PROBE_NONEXISTENT_API_SOCKET.to_owned()
                };
                out.push(replacement);
                index += 2;
                continue;
            }
        } else if let Some(val) = token.strip_prefix("--api-socket=") {
            saw_api_socket = true;
            let replacement = if val.starts_with("path=") {
                format!("--api-socket=path={PROBE_NONEXISTENT_API_SOCKET}")
            } else {
                format!("--api-socket={PROBE_NONEXISTENT_API_SOCKET}")
            };
            out.push(replacement);
            index += 1;
            continue;
        } else if token == "--landlock-rules" {
            out.push(token.to_owned());
            if let Some(val) = args.get(index + 1).map(AsRef::as_ref) {
                out.push(rewrite_landlock_rule_path(val));
                index += 2;
                continue;
            }
        } else if let Some(val) = token.strip_prefix("--landlock-rules=") {
            out.push(format!(
                "--landlock-rules={}",
                rewrite_landlock_rule_path(val)
            ));
            index += 1;
            continue;
        } else if token == "--log-file" {
            index += 2;
            continue;
        } else if token.starts_with("--log-file=") {
            index += 1;
            continue;
        }
        out.push(token.to_owned());
        index += 1;
    }
    if !saw_api_socket {
        out.push("--api-socket".to_owned());
        out.push(format!("path={PROBE_NONEXISTENT_API_SOCKET}"));
    }
    out
}

/// Cloud Hypervisor validates that `--landlock-rules` `path=` exists before
/// reaching `CreateApiServerSocket`. Replace only the `path=` value with `/tmp`
/// while preserving all other keys verbatim so unknown keys still fail.
fn rewrite_landlock_rule_path(value: &str) -> String {
    split_top_level_commas(value)
        .into_iter()
        .map(|part| {
            if part.starts_with("path=") {
                "path=/tmp"
            } else {
                part
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_release_matches_pinned_cloud_hypervisor_release() {
        assert_eq!(CONTRACT_CLOUD_HYPERVISOR_RELEASE, CLOUD_HYPERVISOR_RELEASE);
    }

    #[test]
    fn rejects_disable_io_uring_on_disk() {
        let args = [
            "--api-socket",
            "path=/tmp/api.sock",
            "--kernel",
            "/tmp/vmlinux",
            "--disk",
            "path=/tmp/state.raw,readonly=off,direct=on,disable_io_uring=off,id=cw-state,serial=CWSTATE1,image_type=raw,sparse=on",
        ];
        let err = validate_args(&args).unwrap_err();
        assert_eq!(
            err,
            CliContractError::UnknownOptionKey {
                flag: "--disk".to_owned(),
                key: "disable_io_uring".to_owned(),
            }
        );
    }

    #[test]
    fn rejects_unknown_flag_and_unknown_option_key() {
        assert_eq!(
            validate_args(&["--nonexistent-flag", "foo"]).unwrap_err(),
            CliContractError::UnknownFlag {
                flag: "--nonexistent-flag".to_owned(),
            }
        );
        assert_eq!(
            validate_args(&["--memory", "size=512M,bogus_mem_opt=on"]).unwrap_err(),
            CliContractError::UnknownOptionKey {
                flag: "--memory".to_owned(),
                key: "bogus_mem_opt".to_owned(),
            }
        );
        assert_eq!(
            validate_args(&["--restore", "source_url=file:///tmp/snap,bogus=1"]).unwrap_err(),
            CliContractError::UnknownOptionKey {
                flag: "--restore".to_owned(),
                key: "bogus".to_owned(),
            }
        );
    }

    #[test]
    fn handles_bracketed_lists_with_inner_commas() {
        let args = [
            "--restore",
            "source_url=file:///tmp/snap,external_fds=[net(net0)@[3,4],iommu@[5]],resume=true",
            "--fw-cfg-config",
            "e820=on,kernel=on,cmdline=on,initramfs=on,acpi_table=on,items=[name=opt/a,string=1:name=opt/b,string=2]",
            "--landlock-rules",
            "path=/tmp/vm,access=[rw]",
        ];
        validate_args(&args).expect("valid bracketed option lists must pass");
    }

    #[test]
    fn supported_disk_keys_do_not_include_disable_io_uring() {
        let keys = supported_disk_option_keys();
        assert!(keys.contains(&"direct"));
        assert!(keys.contains(&"num_queues"));
        assert!(keys.contains(&"sparse"));
        assert!(keys.contains(&"rate_limit_group"));
        assert!(!keys.contains(&"disable_io_uring"));
    }

    #[test]
    fn rejects_disk_num_queues_exceeding_boot_vcpus_and_accepts_valid_mq() {
        // Warm standby (boot=1, max=32) with num_queues=1 passes.
        validate_args(&[
            "--cpus",
            "boot=1,max=32",
            "--disk",
            "path=/tmp/state.raw,readonly=off,direct=on,num_queues=1,id=cw-state,serial=CWSTATE1,image_type=raw,sparse=on",
        ])
        .expect("boot=1 with num_queues=1 must pass");

        // Cold boot (boot=4, max=32) with num_queues=4 passes.
        validate_args(&[
            "--cpus",
            "boot=4,max=32",
            "--disk",
            "path=/tmp/state.raw,readonly=off,direct=on,num_queues=4,id=cw-state,serial=CWSTATE1,image_type=raw,sparse=on",
        ])
        .expect("boot=4 with num_queues=4 must pass");

        // Warm standby (boot=1, max=32) with num_queues=4 must fail closed.
        let err = validate_args(&[
            "--cpus",
            "boot=1,max=32",
            "--disk",
            "path=/tmp/state.raw,readonly=off,direct=on,num_queues=4,id=cw-state,serial=CWSTATE1,image_type=raw,sparse=on",
        ])
        .unwrap_err();
        assert_eq!(
            err,
            CliContractError::DiskQueuesExceedBootVcpus {
                num_queues: 4,
                boot_vcpus: 1,
            }
        );

        // Zero queues must fail closed.
        let zero_err = validate_args(&[
            "--cpus",
            "boot=2,max=32",
            "--disk",
            "path=/tmp/state.raw,num_queues=0,image_type=raw",
        ])
        .unwrap_err();
        assert_eq!(
            zero_err,
            CliContractError::InvalidOptionValue {
                flag: "--disk".to_owned(),
                key: "num_queues".to_owned(),
                value: "0".to_owned(),
            }
        );
    }
}
