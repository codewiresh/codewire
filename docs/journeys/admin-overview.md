# Admin Overview

This walk proves how a platform administrator enters Admin from the account
menu and navigates across its secondary screen sidebar (#7772), what they read
on Admin → Overview (#5304), where the Sandboxes figure is the ones active now,
never a lifetime count, and the month's cost is compute credit in US dollars
(#5318, #6659), and on Admin → Organizations (#6086), where each organization's
Sandboxes are counted.
The format is in [README.md](README.md).

## `admin-secondary-sidebar`: Admin lives in the unified Settings secondary sidebar

Issue: #7772. Code: `crates/codewire-dashboard-web/templates/sidebar.html`,
`crates/codewire-dashboard-web/templates/admin-nav.html`,
`crates/codewire-dashboard-web/templates/settings-navigation.html`,
`packages/codewire-design/components.css`.

- **Entry points:** the Settings screen's secondary sidebar (`Personal` →
  `Organization` → `Admin`), the primary sidebar's footer Account menu
  (`Admin`), and Quick Search (`Cmd/Ctrl+K`), signed in as a platform
  administrator with 2FA. On mobile, `.cw-mobile-dock` keeps its 3-icon toolbar
  (`Settings`, `Search`, `Attention`); tapping `Settings` opens the unified
  secondary sidebar containing `Admin`.
- **States to exercise:**
  - desktop (`1440×900` and short `1440×480`), tablet (`900×900`), and phone
    (`390×844`) viewports;
  - every top-level Admin section inside the `Admin` group of `.cw-context-nav`
    (`Overview`, `Accounts`, `Organizations`, `Rate limits`, `Billing catalog`,
    `Pricing`, `Audit log`, `Feedback`) plus 2-level child pages
    (`/admin/accounts/{id}/delete`, `/admin/organizations/{id}/`,
    `/admin/organizations/{id}/delete`) and `/admin/pricing/` review mode;
  - switching between `Personal`, `Organization`, and `Admin` inside the same
    `.cw-context-nav` sidebar;
  - a non-administrator account (zero `Admin` entries in the account menu,
    Settings secondary sidebar, or Quick Search, and `303` redirect from
    `/admin/*` to `/dashboard/`).
- **Driving it:** on Kind or Dev, sign in as a platform administrator:
  1. Confirm the primary `.cw-console-sidebar` renders no inline Admin section
     between Sandboxes and the workspace/docs footer links.
  2. Open the footer Account menu and click `Admin` (or open `Settings` and
     select `Overview` under `Admin`), and confirm `/admin/` opens with the
     shared `<aside class="cw-context-nav">` (`Settings`: `Personal`,
     `Organization`, `Admin`) beside the Overview column, while the primary
     sidebar keeps the remembered organization and live Sandboxes rail.
  3. Navigate through each link in the `Admin` group (`Overview`, `Accounts`,
     `Organizations`, `Rate limits`, `Billing catalog`, `Pricing`, `Audit log`,
     `Feedback`), drill into an organization (`/admin/organizations/{id}/`) and
     its delete confirmation (`/admin/organizations/{id}/delete`), and follow
     their top `Back` links.
  4. Resize to `900×900` and `390×844` and confirm `.cw-context-nav` collapses
     into a horizontal scrollable pill strip above the content with zero
     horizontal page overflow, and `.cw-mobile-dock` keeps its 3-icon layout.
- **Proof:**
  - Exactly one pill in `.cw-context-nav` carries `aria-current="page"` on
    every `/admin/*` route (including child drill-ins and Pricing review),
    styled with `--bg-selected` pill highlight and `--pill-text-pad-x`
    alignment matching Settings.
  - At `1440×900`, `.cw-context-nav` stays sticky below `.cw-console-header`
    while main content scrolls; at `<= 64rem`, it becomes a horizontal strip.
  - Non-administrators see no `Admin` control anywhere in the console shell.
- **Gotchas:** switching organization via the primary sidebar's switcher sets
  `codewire.selected_organization` and `303`-redirects back to the clean bare
  `/admin/…/` path without dropping the active Admin page.
- **Observed:** not yet observed.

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
- **Observed:**
  - Dev, 2026-12-07, Dev running source `ea9855ea7d` (`codewire/deploy`
    `a5a87821`, `dashboard` `sha256:00de0ada002e`, `services`
    `sha256:599047805aeb`, #5304): signed in as dedicated synthetic Dev-only
    platform admin (`success+codewire-dev-admin-walk@simulator.amazonses.com`,
    2FA enrolled for the walk and demoted/disabled afterwards), `GET /admin/`
    (HTTP 200 at `1440×900` and `390×844`) rendered **Active Sandboxes `1`**,
    matching `AdminService/GetStats` (`activeEnvironments: "1"`,
    `totalEnvironments: "8019"`) and the live read-only Dev DB `environments`
    count (`1` running, `1` stopped, `4` error, `8013` destroyed).

## `admin-overview-month`: this month's cost and hours, from what organizations see

Issue: #5318. Code: `monthly_usage` in
`crates/codewire-orchestration/src/api/admin.rs`, and `stats` in
`crates/codewire-dashboard-core/src/admin_connect.rs`.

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
  - Observed end-to-end on Dev, 2026-12-07, Dev running source `ea9855ea7d`
    (`codewire/deploy` `a5a87821`, `dashboard` `sha256:00de0ada002e`,
    `services` `sha256:599047805aeb`, `cw v0.4.51`, #5318; owner approval on
    #3013):
    - Authenticated as dedicated synthetic Dev-only platform admin
      (`success+codewire-dev-admin-walk@simulator.amazonses.com`, 2FA enrolled,
      demoted/disabled after walk): `GET /admin/` returned HTTP 200 in headless
      Chromium at `1440×900` and `390×844` with zero console/page errors and
      zero horizontal overflow (`1440/1440`, `390/390`).
    - Rendered cards: **Active Sandboxes `1`**, **Monthly Cost `$1.784583`**
      (`$` present; zero `€` or `EUR` signs on the page), **CPU Hours `892.1`**,
      and **Memory GB-Hours `4104.8`**.
    - Direct `POST /codewire.admin.v1.AdminService/GetStats` returned
      `{"totalEnvironments":"8019","activeEnvironments":"1","monthlyCpuHours":892.0977947663889,"monthlyMemoryGbHours":4104.875028451389,"monthlyUsageNanoEur":"1784583200"}`.
    - Live read-only Dev DB check reconciled every figure: December 2026
      `billing_credit_ledger` (`entry_kind = 'usage'`) summed
      `1,784,583,200` nano-USD (`$1.784583`) across 3 organizations
      (`codewire-dev-personal-walk` `$1.770161` matching its `cw cost`
      `This month $1.770161`, `w6934-vis-vb1dylx` `$0.014388`, and
      `w6934-vis-vb1nuoz` `$0.000034`); `sandbox_running_sessions` held
      `1317` `running` sessions (`892.0858` CPU hrs, `4104.8510` GiB-hrs),
      excluding `28` `paused` sessions (`0.7812` raw CPU hrs, `1.4675` raw
      GiB-hrs) and `5` `hibernated` sessions (`0.0000`).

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
- **Observed:**
  - Dev, 2026-12-07, Dev running source `ea9855ea7d` (`codewire/deploy`
    `a5a87821`, `dashboard` `sha256:00de0ada002e`, `services`
    `sha256:599047805aeb`, #6086; owner approval on #3013):
    - Authenticated as dedicated synthetic Dev-only platform admin
      (`success+codewire-dev-admin-walk@simulator.amazonses.com`, demoted and
      disabled after the walk): `GET /admin/organizations/` returned HTTP 200
      in headless Chromium at `1440×900` and `390×844` with zero console/page
      errors.
    - Five totals above "All organizations" rendered **8019** created, **1**
      running, **1** stopped, **4** failed, and **8013** deleted
      (`1 + 1 + 4 + 8013 = 8019`), matching the live read-only Dev DB
      `environments` aggregate exactly.
    - Two-row layout per organization (`25` organizations / `50` `<tbody>`
      rows): `Codewire Dev Smoke` (`codewire-dev-smoke`) showed **4398**
      created, **1** running, **0** stopped, **3** failed, **4394** deleted,
      and Last Sandbox `Dec 7, 2026, 18:01 UTC`, matching the direct Dev DB
      count (`4398 | 1 | 0 | 3 | 4394 | 2026-12-07 18:01:03Z`) exactly.
      Zero-sandbox organizations (such as `codewire-dev-billing-rehearsal-2`
      and `cli-refusal-walk`) showed `0` across all five columns and `Never`
      for Last Sandbox.
    - At `390×844`, the table scrolled inside its card container
      (`overflow-x: auto`, `scrollWidth = 795`, `clientWidth = 366`) while the
      page had zero horizontal overflow (`scrollWidth = 390`,
      `innerWidth = 390`).
    - Non-admin refusal verified as synthetic `personal-walk`:
      `GET /admin/organizations/` redirected `303` to `/dashboard/`, and
      `POST /codewire.admin.v1.AdminService/ListOrganizationSandboxCounts`
      returned HTTP `403` (`permission_denied`).
