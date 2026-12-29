---
title: Resources and limits
description: Default CPU, memory, and disk sizes, min/max ranges, resizing rules, organization quotas, and billing by state.
updated: 2026-12-29
weight: 2
---

Every environment starts with default CPU, memory, and disk settings that you can override at creation or change later with `cw resize`.

```sh
cw create --cloud --name app --repo https://github.com/octocat/Hello-World --cpu 4 --memory 16GB
cw create --local --name app --path . --cpu 4 --memory 8GB --disk 40GB
cw resize app --cpu 8 --memory 32GB
```

## Defaults

CLI flags override `codewire.yaml` and presets; anything unset uses these defaults:

| Resource | Cloud sandbox | Local VM |
| --- | --- | --- |
| vCPU | 2 | 2 |
| Memory | 8 GiB | 4 GiB |
| Disk | 120 GiB *(50 GiB confidential)* | 20 GiB |
| Docker data disk | Shared inside main disk (all but 2 GiB) | 8 GiB separate disk |
| Lifetime | Runs until stopped or `--ttl` expires | Runs until stopped |

## Min and max limits

Sizes outside these ranges are refused (never silently clamped). CPU is in cores (`0.5` or `500m` allowed on cloud sandboxes); memory and disk use `MB`/`GB` (quoted strings in `codewire.yaml`).

| Resource | Cloud sandbox | Local VM |
| --- | --- | --- |
| vCPU | 0.1 – 256 | 1 – 32 (whole cores) |
| Memory | 128 MiB – 1 TiB | 128 MiB – 64 GiB |
| Disk | 1 – 200 GiB *(confidential: ≤ 50 GiB)* | 1 GiB – 1 TiB |

- **Disks only grow.** Shrinking is refused. Confidential cloud disks cannot grow.
- **Resizing a cloud sandbox:** applies on next start when stopped; running sandboxes grow disks in place where supported, and ask before restarting for memory/CPU changes (`--allow-restart` approves in advance).
- **Resizing a local VM:** stops the VM, grows the disk offline, and restarts it (ending active sessions).

## Organization limits (cloud)

Active cloud sandboxes (`starting`, `running`, `stopping`) count toward your organization's limits; stopped sandboxes do not.

| Limit | Default |
| --- | --- |
| Active sandboxes | Set by your plan (see **Billing** in the dashboard) |
| Total active CPU | 32 vCPU |
| Total active memory | 64 GiB *(8 default sandboxes)* |
| Rate limit | 10 creates and 10 starts per minute, per user |
| Application secrets | Up to 256 per environment, 64 KiB per value |

Exceeding a limit returns `quota_exceeded`, `resource_limit_exceeded`, or `rate_limited` ([Errors](@/reference/errors.md)). Email `hello@codewire.sh` to raise org limits.

## States and billing

| State | Keeps | Counts toward limits | Billed (cloud) |
| --- | --- | --- | --- |
| **Running** | Everything | Yes | Per second (vCPU, memory, disk) |
| **Stopped** | Disk, settings, agent sessions | No | Nothing |
| **Removed** | Nothing | No | Nothing |

Local VMs are free. When a cloud sandbox's `--ttl` expires, it is **removed** (not stopped) unless protected with `cw protect`. See [Lifecycle](@/environments/lifecycle.md) and [Usage and costs](@/organizations/usage.md).

## Preflight capabilities and pricing (`cw runtime capabilities`)

Before creating a cloud sandbox, query your organization's enabled runtime capabilities, per-sandbox CPU/RAM/disk ceilings, available regions, and live hourly compute/storage rates without incurring charges:

```sh
cw runtime capabilities
cw runtime capabilities -o json
cw runtime capabilities --org my-org --output json
```

`cw runtime capabilities -o json` returns:

```json
{
  "organization_id": "org_123",
  "organization_slug": "acme",
  "organization_name": "Acme",
  "nested_kvm_enabled": true,
  "nested_kvm_requests": [],
  "capabilities": {
    "nested_kvm": true,
    "confidential": false,
    "gvisor": false
  },
  "plan": {
    "key": "pro",
    "display_name": "Pro",
    "status": "active",
    "unmetered": false,
    "billing_enabled": true,
    "has_payment_method": true,
    "cloud_activation_pending": false,
    "credit_enforced": true,
    "credit_balance_nano_usd": 25000000000,
    "credit_balance_usd": 25.0,
    "usage_discount_bps": 0
  },
  "limits": {
    "max_vcpu": 16,
    "max_memory_gib": 64,
    "max_disk_gib": 200,
    "confidential_max_disk_gib": 50,
    "max_concurrent_sandboxes": 10,
    "storage_gb": 200,
    "team_members_used": 3,
    "team_members_max": null
  },
  "regions": [
    {
      "id": "eu",
      "label": "Europe",
      "preview_base_domain": "eu.preview.codewire.sh",
      "is_default": true
    }
  ],
  "rates": {
    "currency": "USD",
    "unmetered": false,
    "cpu_nano_usd_per_vcpu_hour": 27000000,
    "cpu_usd_per_vcpu_hour": 0.027,
    "gvisor_cpu_nano_usd_per_vcpu_hour": 18900000,
    "gvisor_cpu_usd_per_vcpu_hour": 0.0189,
    "reserved_cpu_nano_usd_per_vcpu_hour": 20000000,
    "reserved_cpu_usd_per_vcpu_hour": 0.02,
    "confidential_cpu_nano_usd_per_vcpu_hour": 40000000,
    "confidential_cpu_usd_per_vcpu_hour": 0.04,
    "memory_nano_usd_per_gib_hour": 4500000,
    "memory_usd_per_gib_hour": 0.0045,
    "disk_nano_usd_per_gib_hour": 87000,
    "disk_usd_per_gib_hour": 0.000087,
    "parked_storage_nano_usd_per_gib_hour": 0,
    "parked_storage_usd_per_gib_hour": 0.0,
    "snapshot_storage_nano_usd_per_gib_hour": 109589,
    "snapshot_storage_usd_per_gib_hour": 0.000109589,
    "snapshot_free_tier_gib": 10
  }
}
```

A `null` value for `max_concurrent_sandboxes` or `team_members_max` indicates no cap on the active plan.

## In-sandbox runtime probe (`cw runtime probe`)

Inside a sandbox or Linux VM, run `cw runtime probe` to inspect what the current user can actually access without mutating process state:

```sh
cw runtime probe
cw runtime probe -o json
```

It checks `/dev/kvm`, `/dev/vhost-net`, `/dev/fuse`, unprivileged user namespace creation (`unshare(CLONE_NEWUSER)` in a short-lived child), cgroup v2 delegation (creating and removing a temporary child cgroup), IPv6 loopback bind (`[::1]:0`), readable and enforceable container memory limits (`memory.max`), and `/dev/dri/renderD*` render nodes.

`cw runtime probe -o json` returns:

```json
{
  "os": "linux",
  "arch": "x86_64",
  "user": {
    "uid": 1000,
    "gid": 1000,
    "username": "user",
    "is_root": false
  },
  "probes": {
    "kvm": {
      "path": "/dev/kvm",
      "exists": true,
      "available": true,
      "detail": "accessible (rw)"
    },
    "vhost_net": {
      "path": "/dev/vhost-net",
      "exists": true,
      "available": true,
      "detail": "accessible (rw)"
    },
    "fuse": {
      "path": "/dev/fuse",
      "exists": true,
      "available": true,
      "detail": "accessible (rw)"
    },
    "user_namespaces": {
      "available": true,
      "detail": "unshare(CLONE_NEWUSER) succeeded"
    },
    "cgroup_v2_delegation": {
      "available": true,
      "cgroup_path": "/sandbox",
      "controllers": ["cpu", "memory", "pids"],
      "subtree_control": ["memory", "pids"],
      "detail": "delegated (child cgroup creation succeeded)"
    },
    "ipv6_loopback": {
      "available": true,
      "detail": "bind succeeded ([::1]:42815)"
    },
    "memory_limit": {
      "readable": true,
      "enforceable": true,
      "limit_bytes": 8589934592,
      "current_bytes": 104857600,
      "raw": "8589934592",
      "path": "/sys/fs/cgroup/memory.max",
      "detail": "enforced (8589934592 bytes)"
    },
    "dri_render_nodes": {
      "available": false,
      "nodes": [],
      "detail": "/dev/dri not found"
    }
  }
}
```
