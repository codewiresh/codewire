# Admin Rate Limits

This walk proves that a platform administrator can inspect and adjust global
rate limits, per-user rate-limit overrides, plan rate-limit defaults, and live
active rate-limit windows from `/admin/rate-limits/` and `/admin/accounts/`
without running raw SQL (#7540). Specification:
[`docs/CONFIGURATION.md`](../CONFIGURATION.md) ("Sandbox creation limits").
The format is in [README.md](README.md).

## `admin-rate-limits-global`: inspect, override, and reset global named limits

Issue: #7540. Code:
`crates/codewire-orchestration/src/api/admin/rate_limits.rs`,
`crates/codewire-orchestration/src/connect/admin.rs`,
`crates/codewire-dashboard-web/src/routes/admin/rate_limits.rs`,
`crates/codewire-dashboard-web/templates/admin-rate-limits.html`.

- **Entry points:** Admin → Rate Limits (`/admin/rate-limits/`), signed in as a
  platform administrator with 2FA; direct Connect RPCs
  `AdminService/GetRateLimits`, `AdminService/SetGlobalRateLimit`, and
  `AdminService/ClearGlobalRateLimit`.
- **States to exercise:**
  - default state where all limits in `rate_limit::LIMITS` use code/plan
    defaults (no `rate_limit_settings` rows);
  - setting a global override on one named limit (including `0` to pause an
    action and a raised count), verifying `updated_by` and `updated_at`;
  - resetting (clearing) that global override back to its default;
  - attempting to set a negative count or a fixed security limit not in
    `rate_limit::LIMITS` (such as `admin_account_delete` or
    `user_token_issue`): refused with `invalid_argument` and no row written;
  - non-admin session or organization API key calling `/admin/rate-limits/` or
    `AdminService/SetGlobalRateLimit`: refused (`303` redirect / `403
    permission_denied`), and POST without valid CSRF refused (`403`).
- **Driving it:** on Kind or Dev, sign in as a platform administrator and open
  `/admin/rate-limits/`.
  1. Confirm every limit in `rate_limit::LIMITS` appears with its window, code
     default, and "Default" status.
  2. Set a global override on `snapshot_create` to `25`, submit, and reload
     `/admin/rate-limits/` and `/admin/audit/`.
  3. Click Reset on `snapshot_create`, submit, and reload `/admin/rate-limits/`
     and `/admin/audit/`.
  4. Verify via `curl` with a non-admin session and an invalid limit name that
     `POST /codewire.admin.v1.AdminService/SetGlobalRateLimit` refuses with
     `403 permission_denied` (non-admin) and `400 invalid_argument` (fixed
     limit `admin_account_delete`).
- **Proof:**
  - Setting `snapshot_create` to `25` displays `25` as the active global
    override with actor and timestamp, writes one
    `admin.rate_limit.global_set` row to `audit_logs` (`severity = 'warn'`)
    recording `previous_max_requests: null` and `max_requests: 25`, and is
    enforced by `rate_limit::max_in_force`.
  - Resetting `snapshot_create` returns the row to "Default" and writes one
    `admin.rate_limit.global_clear` row to `audit_logs` recording
    `previous_max_requests: 25`.
  - Fixed security limits not in `LIMITS` cannot be inserted into
    `rate_limit_settings` through the API.
- **Gotchas:** a global `rate_limit_settings` row overrides plan defaults for
  every user who has no per-user override; test with `snapshot_create` or a
  disposable test environment rather than leaving a low global `sandbox_create`
  cap on a shared cluster.
- **Observed:** not yet observed (Dev and Production not yet observed).

## `admin-rate-limits-user-overrides`: search users, set and remove overrides, and inspect on Accounts

Issue: #7540. Code:
`crates/codewire-orchestration/src/api/admin/rate_limits.rs`,
`crates/codewire-dashboard-web/src/routes/admin/rate_limits.rs`,
`crates/codewire-dashboard-web/src/routes/admin/account_list.rs`,
`crates/codewire-dashboard-web/templates/admin-rate-limits.html`,
`crates/codewire-dashboard-web/templates/admin-accounts.html`.

- **Entry points:** Admin → Rate Limits (`/admin/rate-limits/`) and Admin →
  Accounts (`/admin/accounts/`); direct Connect RPCs
  `AdminService/SetUserRateLimitOverride` and
  `AdminService/ClearUserRateLimitOverride`.
- **States to exercise:**
  - empty overrides state (no rows in `rate_limit_overrides`);
  - searching for a synthetic test user by email substring on
    `/admin/rate-limits/?q=...` and setting a raised override (e.g.
    `sandbox_create = 250`);
  - updating that override to a throttled value (e.g. `sandbox_create = 2` or
    `0`);
  - inspecting `/admin/accounts/` (and `/admin/accounts/?account=<id>`) to see
    the user's active override badges and the Per-user rate-limit overrides
    section;
  - removing the override from `/admin/accounts/` or `/admin/rate-limits/`;
  - attempting to set a per-user override for a non-per-user limit (such as
    `signup` or `signup_address`) or an unknown `user_id`: refused with
    `invalid_argument` / `not_found`.
- **Driving it:** on Kind or Dev, sign in as a platform administrator:
  1. Open `/admin/rate-limits/`, search for a synthetic test user in the
     Per-user overrides search form, and set `sandbox_create` to `250`.
  2. Open `/admin/accounts/` and verify the user's row and the Per-user
     rate-limit overrides section display `sandbox_create: 250 / min`.
  3. Update the override to `2`, then remove it, and inspect `/admin/audit/`.
- **Proof:**
  - Setting and updating each write an `admin.rate_limit.override_set` audit
    entry (`severity = 'warn'`) with `target_user_id`, `limit_name`,
    `previous_max_requests`, and `max_requests`.
  - `/admin/accounts/` displays the active override for that user without
    breaking the Accounts table when no overrides exist or when orchestration
    is temporarily unavailable.
  - Removing deletes the `rate_limit_overrides` row and writes an
    `admin.rate_limit.override_clear` audit entry.
- **Gotchas:** only limits in `rate_limit::LIMITS` with `per_user = true`
  (`sandbox_create`, `sandbox_create_hourly`, `sandbox_start`,
  `snapshot_create`, `org_create`) accept per-user overrides.
- **Observed:** not yet observed (Dev and Production not yet observed).

## `admin-rate-limits-plan-defaults`: view and edit plan rate-limit defaults

Issue: #7540. Code:
`crates/codewire-billing/src/catalog_admin.rs`,
`crates/codewire-billing/src/connect/catalog.rs`,
`crates/codewire-dashboard-web/src/routes/admin/rate_limits.rs`,
`crates/codewire-dashboard-web/templates/admin-rate-limits.html`.

- **Entry points:** Admin → Rate Limits (`/admin/rate-limits/`, "Plan
  defaults" section); direct Connect RPCs
  `BillingCatalogService/ListPlanDefinitions` and
  `BillingCatalogService/UpdatePlanDefinition`.
- **States to exercise:**
  - listing `payg`, `pro`, `max`, and `ultra` with current
    `max_creates_per_minute`, `max_creates_per_hour`, and
    `max_starts_per_minute`;
  - updating one plan's rate limits and restoring the previous values
    afterwards;
  - submitting a stale `expected_updated_at`: refused with
    `failed_precondition` and a reload banner;
  - submitting a zero or negative limit: refused with `invalid_argument`;
  - verifying `/pricing` reflects the updated live value via `GetPublicRates`.
- **Driving it:** on Kind or Dev, sign in as a platform administrator and open
  `/admin/rate-limits/`.
  1. Note `pro`'s current `max_creates_per_minute`, `max_creates_per_hour`, and
     `max_starts_per_minute` (`120`, `1200`, `120`).
  2. Save an updated value (e.g. `130`), verify `/admin/rate-limits/`,
     `/admin/audit/`, and `/pricing`, then restore `120`.
- **Proof:**
  - `UpdatePlanDefinition` preserves the plan's resource/concurrency caps when
    only rate limits change (and `/admin/pricing` preserves rate limits when
    only resource caps change).
  - An `admin.billing.plan_definition_updated` audit row records
    `previous_value` and `value` for each changed rate-limit column.
  - Stale `expected_updated_at` returns `failed_precondition` without modifying
    `billing_plan_definitions`.
- **Gotchas:** restore any edited plan values on Dev immediately after the walk
  so `/pricing` and admission remain at canonical tier numbers.
- **Observed:** not yet observed (Dev and Production not yet observed).

## `admin-rate-limits-live-usage`: live active rate-limit windows and responsive layout

Issue: #7540. Code:
`crates/codewire-orchestration/src/api/admin/rate_limits.rs`,
`crates/codewire-dashboard-web/templates/admin-rate-limits.html`,
`apps/dashboard/e2e/ssr-dashboard.admin-rate-limits.ssr.ts`.

- **Entry points:** Admin → Rate Limits (`/admin/rate-limits/`, "Live active
  windows" section); direct Connect RPC `AdminService/GetRateLimits`.
- **States to exercise:**
  - no active windows (empty state);
  - active windows after creating or starting a Sandbox, including a window
    near or at its effective cap;
  - expired windows excluded automatically once `last_request + window_secs *
    1000 <= clock_timestamp()`;
  - orchestration or billing unavailable (error banner rendered without 500);
  - desktop (`1440×900`) and mobile (`390×844`) viewports with zero page
    horizontal overflow.
- **Driving it:** on Kind or Dev, trigger a Sandbox create or start with a
  synthetic test account, then open `/admin/rate-limits/` at desktop and mobile
  widths.
- **Proof:**
  - The Live active windows table shows the counter `key`, resolved limit name,
    user/subject, current `count`, `effective_cap` with source badge (override,
    global, plan, default, fixed), and window reset UTC timestamp.
  - Rows at or over their effective cap show a danger status indicator; rows at
    or above 80% show a warning indicator.
  - At `390×844`, wide tables scroll inside `.cw-table-wrap` and the page has
    zero horizontal overflow (`scrollWidth <= clientWidth`).
- **Gotchas:** fixed windows expire naturally after 60 seconds for per-minute
  limits, so inspect `/admin/rate-limits/` right after the create/start action.
- **Observed:** not yet observed (Dev and Production not yet observed).
