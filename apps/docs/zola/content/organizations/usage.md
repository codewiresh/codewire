---
title: Usage and costs
description: Per-second billing for cloud sandboxes, checking balance with cw cost, what happens when credit runs out, and the Billing page.
updated: 2026-12-27
weight: 4
aliases: ["/reference/subscription-plans"]
---

Cloud sandboxes are billed per second while **running** against your organization's prepaid compute credit. New cloud organizations start on active Pay-as-you-go with **$3 free signup credit** (no credit card required up front) and receive **$20 bonus compute credit** when adding a card. Local VMs, trusted hosts, stopped sandboxes, team members, and agents cost nothing.

```sh
cw cost                    # balance, month-to-date usage, and rates
cw cost --org SLUG         # pick an organization
cw cost --output json      # machine-readable output
```

## How billing works

- **No seats or minimums:** you only pay for active cloud sandbox compute (vCPU, memory, and disk, metered per second).
- **Stopped sandboxes are free:** stopping a sandbox keeps its disk and stops billing immediately.
- **Snapshot storage:** the first **10 GiB/month** of stored cloud snapshots per organization is free; additional stored snapshot capacity is billed at **$0.08/GiB-month** and stops immediately when you delete a snapshot.
- **Rates:** standard rates are on the [pricing page](https://codewire.sh/pricing); your org's exact rates appear in `cw cost` and the dashboard's **Billing** page.

See [Resources and limits](@/environments/resources.md) for active sandbox quotas.

## When credit runs out

When an organization's credit reaches zero, `cw create`, `cw start`, and `cw --cloud snapshot create` exit `1` (with JSON error code `credit_exhausted`), and running cloud sandboxes stop 24 hours later. Local VMs (`cw create --local`) stay free and unaffected.

## The Billing page

Organization owners and admins can view balances, download invoices/receipts, add a card, buy one-time credit (€5–€1,000), and configure automatic top-up on the dashboard's **Billing** page. Email `hello@codewire.sh` for billing or invoice questions.
