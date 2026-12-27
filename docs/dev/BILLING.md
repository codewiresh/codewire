# Billing sessions

A cloud Sandbox is charged for the time it runs, at its allocated size. This
page is the contract for when that time starts and ends. The writer is the
billing-session loop in `crates/codewire-orchestration-worker/src/worker/billing_sessions.rs`;
the charge is drawn by `crates/codewire-billing/src/credit.rs`. The journey is
[`docs/journeys/billing-and-credits.md`](../journeys/billing-and-credits.md).

## A session

Each stretch of time a Sandbox runs for an environment is one row in
`sandbox_running_sessions`: its start, its last observation, its end and
the reason it ended, and the vCPU, memory and disk allocated to it.

- **It opens** when the environment's binding names this Sandbox, at the
  binding's time, for a cold Sandbox and a warm-pool one alike. An unclaimed
  warm-pool member has no binding and is never charged. A session never
  starts before the same Sandbox's previous session ended.
- **While it runs**, the orchestration leader lists the Sandbox objects every
  60 seconds and records each running one's last observation and current
  size. A Pod replaced while its Sandbox runs keeps the same session, with
  no gap.
- **It closes** when its Sandbox object stops running, is deleted or is
  gone, at the time below. A session never ends before its last
  observation.

## A suspended stretch (`standard`, #5529)

**Built (#5529), not yet observed.** Nothing suspends a Sandbox until its
`idle_suspend` is set, and the split hasn't been walked on Dev. A
`standard` Sandbox whose VM is paused inside its
Pod ([IDLE-STOP.md](IDLE-STOP.md), "Suspend") is charged as suspended,
only for the seconds between its runtime's own record of a pause and its
record of the resume. Nothing the guest says moves a second between rates.

- **A session has a kind,** `running` or `paused`. The loop reads each
  `standard` Sandbox's new pause records at every poll, through its Pod's
  log, and splits its session at each one: a `paused` record closes the
  running session at the record's time, with `end_reason` `vm_paused`, and
  opens a `paused` one at the same instant and size; a `resumed` record
  closes it (`vm_resumed`) and opens a running one. A split never ends a
  session before its last observation.
- **Where the loop is:** each session carries the last pause record's
  generation and sequence the loop applied, carried over at each split, so
  a record is never applied twice. A poll that can't read the records
  doesn't move a `standard` session's last observation, so no second past
  an unread record is drawn at either rate. A paused session is observed
  only up to its latest record; the next record, or the session's end,
  settles the time after it.
- **A paused session draws only its disk,** at the rate card's storage
  rate, which is 0 until an administrator sets one ("Prices"). Its vCPU and
  memory draw nothing.
- **A gap** (IDLE-STOP.md, "A gap"): one of 60 seconds or less is billed as
  paused. A longer one closes the paused session at the last state record
  before it, with `end_reason` `pause_records_gap`, and opens a running
  session there marked for review; a record that says paused again after
  it opens a paused session from that record. A gap while the session is
  running changes nothing: it stays running. The loop logs the Sandbox, the
  generation and the missing sequence numbers, and counts it in
  `codewire_billing_pause_record_gaps_total`. An operator reviews every
  marked session and refunds it when the Sandbox was in fact paused.
- **A stop** of a suspended Sandbox wakes its VM: the runtime resumes it at
  the Pod's SIGTERM and records the resume. When the loop sees the Sandbox
  stopped, it reads the Pod's last lines before it closes the session, so
  the last record says running and the session ends as a running one does,
  at the Sandbox's stop ("When it ends, and why"). If those lines can't be
  read, the time from the last record seen to the stop is a gap.
- **A boot that ends paused** (an eviction or a lost node, not
  orchestration's stop) is paused at most up to the next boot's first
  record, or the session's end when that comes first. The time from the
  last record seen to there is a gap, settled as above. A Sandbox that
  carries on in a new Pod turns running where the new boot starts, with
  `end_reason` `vm_boot_ended`, and the new boot's records, a new
  generation, split it from there.

## A hibernated stretch (`standard`, `#6647`)

**Target, not shipped (`#6647`).** A `standard` Sandbox hibernated to its
encrypted volume ([`SANDBOX-SLEEP.md`](SANDBOX-SLEEP.md)) has no Pod running.
Its charge follows the same host-observed rule as suspend: nothing the guest
says moves a second between rates.

- **Opening:** when orchestration observes the runtime's `vm-hibernate-record`
  `"event":"hibernated"` Pod log line at the Pod's stop, its running or paused
  session closes at the hibernate stop as any stop does, and the billing loop
  opens a `hibernated` session (`rate_kind = 'hibernated'`) at the Sandbox's
  allocated `disk_gib`.
- **Rate:** a `hibernated` session draws only its allocated disk, at the rate
  card's storage rate (`parked_storage_per_gib_hour`, `0` until an
  administrator sets one in ["Prices"](#prices)). Its vCPU and memory draw
  nothing, and the unbilled volume headroom reserved for the memory file is
  not added to `disk_gib`.
- **Closing:** the `hibernated` session closes when the Sandbox starts
  (restoring or falling back to a cold boot, where its new running session
  opens at bind), when `cw stop` clears its hibernate state, or when the
  Sandbox is destroyed.

## When it ends, and why

A session opens and ends from the Sandbox object, never from its Pod or
VM. So the charge ends when the product stops or deletes the Sandbox, not
when its Pod or VM finally goes. Only a `standard` Sandbox's split between
running and `paused` ("A suspended stretch") and its transition into a
`hibernated` stretch ("A hibernated stretch") come from its runtime's Pod
log.

| `end_reason` | What happened | `ended_at` |
| --- | --- | --- |
| `suspended` | The Sandbox was stopped: by a person (`cw stop`, the dashboard), for running out of credit, or for being idle ([IDLE-STOP.md](IDLE-STOP.md)). Its disk is kept. | When its Ready condition turned off; if that isn't recorded yet, the poll that saw the stop. |
| `deleting` | `cw rm`: the Sandbox object has a deletion time, and may still be listed while its Pod ends. | The earlier of its deletion time and when its Ready condition turned off. |
| `controller_lost_track` | The Sandbox object is gone. | Its last observation, at most one 60-second poll before. |
| `Failed`, `Error`, `Evicted`, `Expired`, `DeadlineExceeded`, `SandboxFailed`, `PodFailed`, `NodeLost` | The Sandbox's Ready condition gives a reason it can't recover from. | When its Ready condition turned off. |
| `environment_destroyed` | `cw rm` finished, its Pod gone, before the billing loop's next poll saw the delete. This is the usual end of a quick delete. | Its last observation, at most one 60-second poll before. |

A session the billing loop closed keeps its end; the destroy never moves
it. When a Pod outlives its delete, the next poll closes the session as
`deleting`, at the delete, before the destroy can finish. If no poll ran
meanwhile, for example with no leader, the destroy still ends it at its
last observation, so the charge never runs to the Pod's end (#5675).

## What is charged

Every 60 seconds, `codewire-billing`'s metering draws each session's
allocated vCPU, memory and disk, per second, from its organization's credit
at the organization's rate card. One draw writes one `usage` ledger entry
per organization, for all its due sessions. An open session is drawn only
through its last observation, so a Sandbox whose observations stop is never
charged past them; a closed one is drawn through its end. An organization
on the Unlimited card is never charged.

A plain stopped Sandbox has no open session and draws nothing, its kept
disk included. A start opens a new session. A `paused` or `hibernated`
session draws only its allocated disk, at the storage rate ("A suspended
stretch", "A hibernated stretch").

## Prices

**Built (#5782), not yet observed.** The `billing-admin-prices` journey
hasn't been walked on Dev.

Every price is a row of `billing_rate_cards`, one per rate card: Regular
and Unlimited (#5782). Per-organization custom discounts live on
`organizations.usage_discount_bps` (`0..=10000`, where `3000` is `30%` off)
and scale every metered unit-hour rate on `Regular` (all vCPU tiers, memory,
disk, parked storage, snapshot storage, and cache storage overage) across
metering, Billing page rate displays, and runway estimates. `Unlimited` is
always `0`.

- **What a card holds:** a vCPU-hour, a GiB-hour of memory and a GiB-hour of
  disk while a Sandbox runs, a GiB-hour of storage while it is suspended
  or hibernated (#5484), and a GiB-hour of stored hosted snapshot storage
  (`snapshot_storage_nano_eur_per_gib_hour`, initialized at parity with
  `parked_storage_nano_eur_per_gib_hour` and independently configurable), in
  nano-dollars (`USD`, migrated from EUR in #6659).
  The storage rate starts at 0 on every card. Unlimited's rates are all 0 and
  stay 0. No rate is negative or above $10 a unit-hour; the call and the
  database both refuse one, so a price typed with extra zeros can't reach
  every organization.
- **Who changes them:** a platform administrator, on the admin panel's
  Pricing page, through an admin-only call. A change made from a stale read
  of the card is refused, never applied over a newer one. Nothing else
  writes a price. A migration creates the rows and never sets a price again,
  and no template or document repeats a number.
- **When a change applies:** each metering draw reads its organization's
  card when it runs, so a change applies from the next draw, within a
  minute. That draw prices the time since each session's last draw, which
  can include up to one draw interval before the change. Usage already in
  the ledger keeps its amount; nothing is re-priced.
- **What it records:** each change writes one audit entry, with the
  administrator, the card, the rate, and its old and new value.
- **What shows a price:** the public pricing page, the Billing page and
  the Sandboxes menu's estimate read the live cards (the public pricing page
  shows Regular). The public pages read Regular's rates through billing's
  unauthenticated `GetPublicRates`, which answers only those four rates.
  The pricing page asks at most once a minute. When billing doesn't answer
  it shows the last rates it read, and no prices if it has read none since
  it started; it never shows a copied number. The usage documentation points
  to the pricing page.

## Plans and monthly allowances (#6659, #7412)

Journeys live in
[`docs/journeys/billing-and-credits.md`](../journeys/billing-and-credits.md)
and [`docs/journeys/onboarding.md`](../journeys/onboarding.md).

Every metered Cloud organization runs on one of four USD plans defined in
`billing_plan_definitions`:

- **`payg` (Pay as you go, $0/month):** no monthly allowance; requires a saved
  card and draws per-second usage directly from prepaid credit (`$20` default
  automatic top-up). Up to 10 concurrent cloud Sandboxes, up to 8 vCPU / 16 GB
  RAM / 120 GB disk per Sandbox, 1 member.
- **`pro` (Pro, $40/month):** includes `$100/month` of cloud compute allowance
  per billing cycle (does not roll over). Up to 50 concurrent cloud Sandboxes,
  up to 8 vCPU / 16 GB RAM / 120 GB disk per Sandbox, up to 5 team members.
- **`max` (Max, $100/month):** includes `$250/month` of cloud compute
  allowance per billing cycle (does not roll over). Unlimited concurrent cloud
  Sandboxes, up to 16 vCPU / 32 GB RAM / 200 GB disk per Sandbox, unlimited
  team members.
- **`ultra` (Ultra, $500/month, #7412):** includes
  `$1,250/month` of cloud compute allowance per billing cycle (does not roll
  over). Unlimited concurrent cloud Sandboxes, up to 16 vCPU / 32 GB RAM /
  200 GB disk per Sandbox, unlimited team members.

Metering draws each organization's running usage from its active
`billing_plan_allowances` period row first, then from its non-expiring
`billing_credit_balances` prepaid ledger once the monthly allowance reaches
`$0`. Organizations on the `unlimited` rate card, and self-hosted deployments
without Stripe configured, bypass plan gating and quotas. Local VMs
(`cw create --local`) remain free with no account or plan required.

## Stored snapshot storage metering

Every ready hosted snapshot (`hosted_snapshots.state = 'ready'` with
`size_bytes > 0`) is metered per GiB-hour on the same 60-second credit draw
loop as `sandbox_running_sessions`, using the snapshot's recorded billed size
(`hosted_snapshots.size_bytes`, which excludes internal PVC headroom) at
`billing_rate_cards.snapshot_storage_nano_eur_per_gib_hour` (default `$0.08/GiB-month`
on `regular` at 730 hours/month, scaled by `organizations.usage_discount_bps`;
`0` on `unlimited`).

The first **10 GiB** of concurrent ready snapshot storage per organization is
free; only stored bytes above 10 GiB accrue charges. Each snapshot tracks its
own `hosted_snapshots.credit_drawn_through` watermark inside the same
transaction as the `usage` ledger draw so restarts and concurrent ticks never
double-charge. Snapshots in `capturing`, `failed`, or `deleting` state—and
deleted snapshots—accrue nothing.

## Build cache storage metering (#7880)

Each self-serve cloud plan includes a base Codewire Cache storage quota in
`billing_plan_definitions.included_cache_storage_gib` (`payg`: 10 GiB, `pro`:
25 GiB, `max`: 50 GiB, `ultra`: 100 GiB) with `$0` egress.

When `CACHE_INDEX_DATABASE_URL` is configured on `codewire-billing`, the
leader-gated `cache-storage-metering` loop samples each organization's active
(non-expired) stored bytes from `codewire-cache-db` (`cache_objects`) every 5
minutes, tracks per-organization watermarks in
`cache_storage_billing_watermarks`, and bills active stored GiB-hours above the
organization's included plan quota at
`billing_rate_cards.cache_storage_nano_eur_per_gib_hour` (`regular`: 100,000
nano-EUR/GiB-hr, `discounted`: 50,000 nano-EUR/GiB-hr, `unlimited`: 0).
Overage draws from the organization's active monthly plan allowance first and
then prepaid credit in `billing_credit_ledger` (`entry_kind = 'usage'`).

