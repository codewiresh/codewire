# Admin Overview

This walk proves what a platform administrator reads on Admin → Overview
(#5304), where the Sandboxes figure is the ones active now, never a lifetime
count, and the month's cost is compute credit in US dollars (#5318, #6659), and on
Admin → Organizations (#6086), where each organization's Sandboxes are
counted.
The format is in [README.md](README.md).

## `admin-overview-sandboxes`: the card shows the Sandboxes active now

Issue: #5304. Code: `crates/codewire-dashboard-web/templates/admin-overview.html`,
`get_admin_stats_core` in `crates/codewire-orchestration/src/api/admin.rs`.

- **Entry points:** Admin → Overview (`/admin/`), signed in as a platform
  administrator.
- **States to exercise:**
  - an install with running, starting, stopped and deleted Sandboxes;
  - one where every Sandbox has been deleted;
  - one with none ever created.
- **Driving it:** on Kind or Dev, sign in as an administrator, note
  `cw list` across the organizations (or the database's own count), and open
  `/admin/`.
- **Proof:**
  - The card reads "Active Sandboxes" and one number: every Sandbox that is
    not stopped, deleted, being deleted, archived or in error. There is no
    other line on the card.
  - With every Sandbox deleted, the number is 0.
- **Gotchas:** a deleted Sandbox keeps its row, so any count of the
  `environments` table without a state filter is the lifetime count.
- **Observed:** not yet observed.

## `admin-overview-month`: this month's cost and hours, from what organizations see

Issue: #5318. Code: `monthly_usage` in
`crates/codewire-orchestration/src/api/admin.rs`, and `stats` in
`crates/codewire-dashboard-web/src/admin_connect.rs`.

- **Entry points:** Admin → Overview (`/admin/`), signed in as a platform
  administrator.
- **States to exercise:**
  - an install where Sandboxes in two organizations ran this month;
  - an install with one organization, beside that organization's Home;
  - a month with no usage yet.
- **Driving it:** on Kind or Dev, run a Sandbox in two organizations for a
  few minutes, read each organization's Home ("This month") or `cw cost`, then
  open `/admin/`.
- **Proof:**
  - Monthly Cost is in US dollars (`$`), never euros (`€`), and equals the sum of each
    organization's "This month". With one organization the two read the same.
  - CPU Hours and Memory GB-Hours are the month's running Sandboxes across
    every organization, the sum of what `cw cost` prints for each (paused and
    hibernated stretches do not add vCPU or memory hours, #5529, #6647).
  - With no usage this month, all three read 0.
- **Gotchas:**
  - Before #5318 the three cards summed a record that stopped being written
    when billing moved to compute credit, so they read $0.00 and 0.0 whatever
    ran.
  - An organization deleted this month still counts: its credit ledger is
    kept (#4823).
- **Observed:**
  - Partly observed on Dev, 2026-12-06, Dev running source `eb8ae62169`
    (`codewire/deploy` `3a8f9c12`, `services` `sha256:e7d138fb5e48`, `dashboard`
    `sha256:ce0fbccc7fa2`, `cw v0.4.51`, #5318, #7181):
    - As synthetic `personal-walk` (`codewire-dev-personal-walk`): `cw cost`
      printed `Balance $2.040505`, `This month $1.214793`, `CPU hrs 10.2`,
      `Mem GB·hrs 40.3`; Organization Billing (`GET /codewire-dev-personal-walk/billing/`,
      HTTP 200) showed `Current Month $1.214793`, `CPU Hours 10.2`,
      `Memory GiB-Hours 40.3` (`$` present, `€` absent); Organization Home
      (`GET /dashboard/_fragments/overview`, HTTP 200) showed `Balance $2.04`,
      `This month $1.21` (`$` present, `€` absent).
    - As synthetic `ci-smoke` (`codewire-dev-smoke`, Unlimited rate card):
      `cw cost` printed `This month $0.00`, `CPU hrs 329.9`, `Mem GB·hrs 659.6`,
      excluding its 4 paused sessions (`0.5784` raw CPU h, `0.5907` raw GiB-h)
      and 1 hibernated session.
    - Non-admin refusal verified as `personal-walk`: `GET /admin/` redirected
      to `/dashboard/`, and `POST /codewire.admin.v1.AdminService/GetStats`
      returned HTTP 403 (`permission_denied`).
    - Read-only Dev database verification of December 2026 rows matched both
      queries: `billing_credit_ledger` (`entry_kind = 'usage'`) summed
      `1,229,215,845` nano-USD (`$1.229215`) across 3 organizations (including
      `codewire-dev-personal-walk`'s `1,214,793,815` nano-USD);
      `sandbox_running_sessions` held 942 `running` sessions (`787.7921` CPU h,
      `3876.9386` GiB-h), 22 `paused` sessions (`0.7477` raw CPU h, `1.3334` raw
      GiB-h, zeroed by #7181), and 5 `hibernated` sessions (`0.0000` raw CPU h,
      `0.0000` raw GiB-h, zeroed by #7181).
    - Missing half (not yet observed): authenticated platform-admin render of
      `GET /admin/` and `AdminService/GetStats` on live Dev (Dev currently has
      0 synthetic platform-admin accounts; requires an owner check of `/admin/`
      or a provisioned synthetic Dev admin account). The figures and paused /
      hibernated exclusion are also pinned on disposable PostgreSQL by
      `db_the_month_figures_sum_every_organization_s_draw_and_sessions`
      (`crates/codewire-orchestration/src/api/admin/credit_database_tests.rs`)
      and `admin_overview_shows_the_month_s_cost_in_dollars_from_compute_credit`
      (`crates/codewire-dashboard-web/src/tests.rs`).

## `admin-organizations-sandboxes`: each organization's Sandboxes are counted

Issue: #6086. Code: `crates/codewire-dashboard-web/templates/admin-organizations.html`,
`list_organization_sandbox_counts_core` in
`crates/codewire-orchestration/src/api/admin.rs`; the counts are defined on
`SandboxCounts` in `proto/codewire/admin/v1/admin.proto`.

- **Entry points:** Admin → Organizations (`/admin/organizations/`), signed in
  as a platform administrator.
- **States to exercise:**
  - an organization with running, starting, failed, stopped, archived and
    deleted Sandboxes;
  - an organization that has never created one;
  - the counts failing to load;
  - a phone-width window.
- **Driving it:** on Kind or Dev, sign in as an administrator. Read each
  organization's rows in `environments` by state, then open
  `/admin/organizations/`.
- **Proof:**
  - Five totals above "All organizations" count every organization's
    Sandboxes: created, running, stopped, failed and deleted.
  - Each organization's row has those five columns and when it last created a
    Sandbox. The states behind each count are on `SandboxCounts` in the
    proto:
    - Created is every Sandbox it ever created.
    - Running is running or on its way there, starting included.
    - Stopped is stopping, stopped, archiving or archived.
    - Failed is in error, failed to build or in an unknown state.
    - Deleted is being deleted or deleted.
  - Running, Stopped, Failed and Deleted add up to Created.
  - An organization that never created a Sandbox shows 0 in each column and
    "Never" for the last one.
  - When the counts can't be read, the page still renders: the totals and each
    column say "Unavailable".
  - A non-administrator is refused, as for the rest of Admin.
  - At 390 px the table scrolls inside its card and the page doesn't scroll
    sideways.
- **Gotchas:** the counts come from one query for every organization, not one
  per row; a deleted Sandbox keeps its row, so Created never goes down.
- **Observed:** not yet observed.
