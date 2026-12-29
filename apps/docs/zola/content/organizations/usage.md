---
title: Usage and costs
description: Per-second billing for cloud sandboxes, checking balance with cw cost, what happens when credit runs out, and the Billing page.
updated: 2026-12-29
weight: 4
aliases: ["/reference/subscription-plans"]
---

Cloud sandboxes are billed per second while **running** against your organization's prepaid compute credit. New cloud organizations start on active Pay-as-you-go with **$3 free signup credit** (no credit card required up front) and receive **$20 bonus compute credit** when adding a card. Local VMs, trusted hosts, stopped sandboxes, team members, and agents cost nothing.

```sh
cw cost                    # balance, month-to-date usage, and rates
cw cost --org SLUG         # pick an organization
cw cost --output json      # machine-readable output
```

### Example `cw cost --output json` payload

`cw cost --output json` returns an array of organization reports with separate fields for billable running disk, free stopped/paused disk (`$0`), and stored snapshot storage (including the 10 GiB concurrent free tier and hourly rate):

```json
[
  {
    "org": {
      "id": "org_01example",
      "name": "Example Org",
      "slug": "example",
      "role": "owner"
    },
    "billing": {
      "plan": "payg",
      "plan_display_name": "Pay as you go",
      "status": "active",
      "credit_balance_nano_eur": 42500000000,
      "month_usage_nano_eur": 3100000000,
      "current_month_usage": {
        "cpu_hours": 12.5,
        "memory_gb_hours": 32.0,
        "storage_gb_hours": 90.25
      },
      "running_disk_gb_hours": 90.25,
      "running_disk_cost_nano_usd": 7851750,
      "parked_disk_gb_hours": 240.0,
      "parked_disk_cost_nano_usd": 0,
      "snapshot_storage_gb_hours": 36.0,
      "snapshot_free_tier_gib": 10,
      "snapshot_storage_cost_nano_usd": 1095890,
      "snapshot_storage_rate_nano_usd_per_gib_hour": 109589,
      "rates": {
        "cpu_per_vcpu_hour": 43800000,
        "memory_per_gib_hour": 14100000,
        "disk_per_gib_hour": 87000,
        "parked_storage_per_gib_hour": 0,
        "snapshot_storage_per_gib_hour": 109589
      }
    }
  }
]
```

## How billing works

- **No seats or minimums:** you only pay for active cloud sandbox compute (vCPU, memory, and disk, metered per second).
- **Stopped sandboxes are free:** stopping a sandbox keeps its disk and stops billing immediately.
- **Snapshot storage:** the first **10 GiB/month** of stored cloud snapshots per organization is free; additional stored snapshot capacity is billed at **$0.08/GiB-month** and stops immediately when you delete a snapshot.
- **Rates:** standard rates are on the [pricing page](https://codewire.sh/pricing); your org's exact rates appear in `cw cost` and the dashboard's **Billing** page.

See [Resources and limits](@/environments/resources.md) for active sandbox quotas.

## When credit runs out

When an organization's credit reaches zero, `cw create`, `cw start`, and `cw --cloud snapshot create` exit `1` (with JSON error code `credit_exhausted`), and running cloud sandboxes stop 24 hours later. Local VMs (`cw create --local`) stay free and unaffected.

## Per-sandbox spend ceiling (`--max-cost`)

You can cap the cumulative compute spend of an individual cloud sandbox or CI job at creation time with `--max-cost <USD>` and optional `--on-budget stop|hibernate`:

```sh
cw create --max-cost 2.50                           # stop when cumulative spend reaches $2.50 (default)
cw create --max-cost 5.00 --on-budget hibernate     # hibernate a standard cloud VM at $5.00
```

During each billing metering tick, Codewire compares the sandbox's cumulative metered compute spend (vCPU, memory, and running disk) against `max_cost_nano_usd`. When the ceiling is reached:

- **What stops:** the sandbox's running compute (vCPU, memory, and active runtime) is stopped (default, `stop_reason: budget_exceeded`) or hibernated (`--on-budget hibernate`, `hibernate_reason: budget`, supported on standard cloud VMs).
- **What stays intact at $0:** the sandbox's workspace disk remains intact and costs **$0** while stopped or hibernated, so you can inspect files, restart, or snapshot your work later.
- **Audit and inspection:** Codewire emits a `budget_exceeded` audit event, exposes `stop_reason`, `max_cost_nano_usd`, `budget_action`, `cumulative_cost_nano_usd`, and `budget_exceeded_at` in `cw info [-o json]`, and surfaces the `stop_reason` in `cw wait` if a sandbox stops while a command is waiting on it.
- **Local VMs:** local VMs (`cw create --local`) are free, so `--max-cost` and `--on-budget` apply only to cloud sandboxes.

## The Billing page

Organization owners and admins can view balances, download invoices/receipts, add a card, buy one-time credit (€5–€1,000), and configure automatic top-up on the dashboard's **Billing** page. Email `hello@codewire.sh` for billing or invoice questions.
