---
title: Resources and limits
description: Default CPU, memory, and disk sizes, min/max ranges, resizing rules, organization quotas, and billing by state.
updated: 2026-12-05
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
