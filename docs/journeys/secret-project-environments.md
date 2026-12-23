# Secret project environments

A secrets project works on its own with no environments by default; users can
optionally add named environments under a project, each holding its own
override secrets, and a Sandbox selects either the project alone or one of its
environments (#6314). The specification is in
[`docs/dev/SECRETS-AND-CREDENTIALS.md`](../dev/SECRETS-AND-CREDENTIALS.md),
"Project environments (#6314)". The format is in [README.md](README.md).

## Where it stands

Written first, 2026-11-29. Dev CLI walks (`65f460959c`) and Linux local VM walks
(`cw v0.4.106`, `03b09ad944`) are recorded below; macOS local VM, Linux local VM
`platform:` delegation, Dev admin-browser interactive dashboard CRUD / 390 px
viewport, and Production remain unobserved.

| ID | Linux local VM | macOS local VM | Dev | Production |
| --- | --- | --- | --- | --- |
| `proj-env-lifecycle` | observed 2026-12-23 (`cw v0.4.106`, `03b09ad944`) | not yet observed | observed 2026-11-30 (`65f460959c`) | not yet observed |
| `proj-env-keys` | observed 2026-12-23 (`cw v0.4.106`, `03b09ad944`; bound-host swap on Dev) | not yet observed | observed 2026-11-30 (`65f460959c`) | not yet observed |
| `proj-env-selection` | local sources observed 2026-12-23 (`cw v0.4.106`, `03b09ad944`); `platform:` delegation not yet observed | not yet observed | observed 2026-11-30 (`65f460959c`) | not yet observed |
| `proj-env-dashboard` | n/a | n/a | GET `/secrets/` & `/new/` 200 on `65f460959c`; admin interactive CRUD & 390 px not yet observed | not yet observed |

## Before the walk

- **Accounts and isolation.** Use synthetic canary values only, passed on
  stdin. For `--local` on Linux (#5255), a scratch `HOME` alone still writes
  to the host keyring: either set `local_credential_store = "file"` in a
  `0600` `$HOME/.codewire/config.toml` with `DBUS_SESSION_BUS_ADDRESS` unset,
  or run inside a private D-Bus / Secret Service session
  (`scripts/ci/verify/lib/local-smoke-isolation.sh` or `dbus-run-session`; see
  `docs/dev/LINUX-LOCAL-VMS.md`), never against the host's keyring (#5256). For
  `--cloud` on Dev, use an admin account (and a plain member account for
  role-refusal checks) with a scratch `HOME` and `CW_CONFIG_DIR`.
- **Clean up** every project, environment and Sandbox created by the walk by
  exact name afterwards.
- **What to record:** `cw version`, the source commit Dev was running, and the
  hashes compared (never raw secret values).

## `proj-env-lifecycle`: create, list, rename and delete project environments

- **Entry points:** `cw secrets --cloud projects env create|list|rename|delete`,
  `cw secrets --local projects env create|list|rename|delete`, and the
  dashboard project page.
- **States to exercise:** a project with no environments; creating `prod` and
  `stg`; listing with and without `--output json`; renaming `stg` to `staging`;
  deleting an unused environment; deleting an environment selected by a running
  Sandbox (refused without `--yes`, allowed with `--yes`); refusals (invalid
  name, duplicate name case-insensitively, unknown environment with suggestion,
  `--env` without `--project`, non-admin member on `--cloud`).
- **Driving it:**
  1. Create a project `walk-envs` (`cw secrets --PLACEMENT projects create
     walk-envs`). List environments:
     `cw secrets --PLACEMENT projects env list --project=walk-envs`.
  2. Create `prod` and `stg`:
     `cw secrets --PLACEMENT projects env create --project=walk-envs prod` and
     `stg`. Run `projects env list --project=walk-envs` and with
     `--output json`.
  3. Try invalid name (`-bad`), duplicate name (`PROD`), unknown environment
     (`--project=walk-envs --env=prd list`), and `--env=prod list` without
     `--project`. On `--cloud`, repeat `create` as a plain member.
  4. Rename `stg` to `staging`:
     `cw secrets --PLACEMENT projects env rename --project=walk-envs stg staging`.
  5. Delete unused `staging` interactively and with `--yes`.
  6. Start a Sandbox selecting `walk-envs/prod`, confirm `projects env list`
     shows it under `SELECTED BY`, run `projects env delete --project=walk-envs
     prod` without `--yes`, then with `--yes`, and then stop and start that
     Sandbox.
- **Proof:**
  - step 1 prints `walk-envs has no environments.` with a `→` create hint, and
    `--output json` prints `[]`;
  - step 2 creates both environments with `✓ Environment prod created in
    walk-envs` and two `→` hints; `list` shows `ENV`, `OWN KEYS`,
    `SELECTED BY`, and JSON matches
    `[{"id", "name", "own_keys", "selected_by": [{"id", "name"}]}]`;
  - step 3 refuses each invalid call with its exact message (including
    `did you mean prod?` for `prd`, and `--env names an environment of a
    project; add --project=NAME`), changing nothing;
  - step 4 prints `✓ Environment stg renamed to staging in walk-envs` and keeps
    the same environment ID;
  - step 6 refuses deletion without `--yes` naming the running Sandbox,
    deletes it with `--yes`, leaves the running Sandbox's existing process
    values intact until restart, and refuses the subsequent start with
    `secrets_environment_missing`.
- **Gotchas:** test both `--local` and `--cloud` placements separately; a pass
  on one does not prove the other.
- **Observed:**
  - Linux local VM (`cw v0.4.106`, `03b09ad944`, isolated `local_credential_store = "file"`, `DBUS_SESSION_BUS_ADDRESS` unset), 2026-12-23: created `walk-envs` (`a50f143f-a410-477e-a329-dabca212d655`); `projects env list` printed `walk-envs has no environments.` and `[]` in JSON; created `prod` (`d8056ca8-b553-4baa-8c07-cc5a0fa1e8b5`) and `stg` (`90dfebbe-6a4f-4ff7-a3d7-8e04b546fe6c`); refusals verified for `-bad` (exit 2), duplicate `PROD` (exit 1), unknown `prd` (`did you mean prod?`, exit 1), and `--env=prod` without `--project` (exit 1); renamed `stg` -> `staging` preserving ID `90dfebbe-6a4f-4ff7-a3d7-8e04b546fe6c`; deleted unused `staging`; with running VM `walk-yaml` selecting `prod`, `projects env delete prod` refused without `--yes` naming `walk-yaml` and its 3 own keys, succeeded with `--yes`, and subsequent `cw stop` + `cw start` refused with `the secrets environment selected by this Sandbox no longer exists; update its secrets selection before starting`. Cleaned up all scratch VMs and projects.
  - Dev (`65f460959c`, `codewire/deploy` `343031a2`, `cw 0.1.0` built from `65f460959c`), 2026-11-30: created `walk-6314`, verified empty list (`[]`), created `dev`/`prod`/`stg`, verified refusals (`-bad`, `PROD`, `prd` -> `did you mean prod?`, `--env` without `--project`, non-admin member refusal), renamed `stg` -> `staging` preserving ID `046a7a07-c29d-40e0-bf31-bdb971887bf8`, deleted unused `staging`, and verified running-Sandbox delete guard + post-delete start refusal on `walk-6314-env`. Cleaned up by exact ID/name.
  - macOS local VM, Production: not yet observed.

## `proj-env-keys`: project keys, environment overrides and host-bound keys

- **Entry points:** `cw secrets --cloud|--local --project=NAME [--env=ENV]
  set|list|delete|rename`, with plain and `--host` bound secrets.
- **States to exercise:** a project with no environments (`list` unchanged); a
  project with environments (matrix `list` with `✓`, `own`, `·`, `-` and
  `DELIVERY`, plus JSON `project` and `environments` fields); `--env=prod list`
  showing effective keys with `SOURCE`; overriding a project key in `prod`;
  adding a `prod`-only key; deleting an override falls back to the project key;
  a host-bound key in `prod` overriding a project key of the same name keeps
  its own placeholder and host binding.
- **Driving it:**
  1. On a project `walk-plain` with no environments, set `SENTRY_DSN` and run
     `cw secrets --PLACEMENT --project=walk-plain list`.
  2. On `walk-envs` with `prod` and `stg`, set project keys `DATABASE_URL` and
     `SENTRY_DSN`, set `DATABASE_URL` and `FEATURE_X` in `--env=prod`, and bind
     `STRIPE_KEY` to a walk echo host in both the project and `--env=prod` with
     distinct synthetic values.
  3. Run `cw secrets --PLACEMENT --project=walk-envs list`, with
     `--output json`, and with `--env=prod list`.
  4. Delete `DATABASE_URL` from `--env=prod` and re-run `--env=prod list`.
- **Proof:**
  - step 1 prints the unchanged `KEY  DELIVERY  UPDATED` table with no
    environment columns;
  - step 2 prints `✓ Secret DATABASE_URL set in walk-envs · prod` and the
    override note when the project already holds that key;
  - step 3 prints the matrix columns `KEY  PROJECT  prod  stg  DELIVERY` with
    `✓`/`own`/`·`/`-` matching each key, `--env=prod list` prints `SOURCE`
    naming `walk-envs` or `prod`, and JSON includes `project` and
    `environments` only when the project has environments;
  - step 4 shows `DATABASE_URL` returning to `SOURCE = walk-envs` (`·` in the
    matrix);
  - bound `STRIPE_KEY` in `prod` projects a distinct placeholder from the
    project's `STRIPE_KEY` and swaps only `prod`'s canary value on the bound
    host.
- **Gotchas:** compare SHA-256 digests of canary values, never print raw
  values.
- **Observed:**
  - Linux local VM (`cw v0.4.106`, `03b09ad944`, isolated file store), 2026-12-23: `walk-plain` (no environments) printed the unchanged `KEY  DELIVERY  UPDATED` table; on `walk-envs` (`prod`, `stg`), set project keys (`DATABASE_URL`, `SENTRY_DSN`, host-bound `STRIPE_KEY` with `--prefix sk_`) and `prod` keys (`DATABASE_URL` override, `FEATURE_X`, host-bound `STRIPE_KEY` with `--prefix sk_`); `list` printed the matrix (`+` / `.` / `own` / `-` + `DELIVERY`) and JSON `project` + `environments`; `--env=prod list` showed `SOURCE` (`prod` vs `walk-envs`); deleting `DATABASE_URL` from `prod` returned `SOURCE` to `walk-envs` (`.` in matrix); inside `walk-base` vs `walk-prod`, `STRIPE_KEY` projected distinct `sk_cwp1_` placeholders (len 51, SHA-256 `68cdfd05...` vs `1897aa7b...`). Cleaned up all scratch VMs and projects.
  - Dev (`65f460959c`, `codewire/deploy` `343031a2`), 2026-11-30: set project keys (`SHARED_KEY`, `APP_ENV`, host-bound `API_TOKEN --prefix pr_`), `dev` keys (`APP_ENV`, `DEV_ONLY`), and `prod` keys (`APP_ENV`, `PROD_ONLY`, host-bound `API_TOKEN --prefix pr_`); verified matrix `list`, `--env prod list`, and distinct host-bound canary swaps at the Dev walk echo host (HTTP 200 on both `dev` and `prod`). Cleaned up by exact ID/name.
  - macOS local VM, Production: not yet observed.

## `proj-env-selection`: selecting `PROJECT` vs `PROJECT/ENV` for a Sandbox

- **Entry points:** `cw create --secrets NAME[/ENV]`,
  `cw update ENV --secrets NAME[/ENV]`, `codewire.yaml` (`secrets.project` +
  `secrets.environment`), `cw info ENV`, and local VM on platform sources.
- **States to exercise:** `--secrets walk-envs` (project keys only);
  `--secrets walk-envs/prod` (project + `prod` overrides); `codewire.yaml` with
  `secrets.project` and `secrets.environment`; `codewire.yaml` with
  `secrets.environment` without `secrets.project` (refused); `cw update`
  switching from `walk-envs/prod` to `walk-envs/stg`; `cw create --local`
  selecting `platform:walk-envs/prod` (delegation); precedence with
  `--user-secrets` and `-e KEY=explicit`.
- **Driving it:**
  1. `cw create walk-base --secrets walk-envs` and check `printenv` hashes for
     `DATABASE_URL`, `SENTRY_DSN` and `FEATURE_X`.
  2. `cw create walk-prod --secrets walk-envs/prod -e LOG_LEVEL=debug` and
     check `cw info walk-prod`, `cw info walk-prod --output json`, and
     `printenv` hashes inside.
  3. Run `cw update walk-prod --secrets walk-envs/stg` and check `printenv`
     hashes after the restart.
  4. Create from a `codewire.yaml` declaring `secrets.project: walk-envs` and
     `secrets.environment: prod`, and test a file declaring only
     `secrets.environment: prod`.
  5. On a Linux local VM and a macOS local VM, repeat with `--local` selecting
     `local:walk-envs/prod` and `platform:walk-envs/prod`.
- **Proof:**
  - `walk-base` gets only the project's `DATABASE_URL` and `SENTRY_DSN`, and no
    `FEATURE_X`;
  - `walk-prod` gets `prod`'s `DATABASE_URL`, the project's `SENTRY_DSN`, and
    `prod`'s `FEATURE_X`; `cw create` and `cw info` show
    `Secrets  walk-envs · prod · N keys (M from prod)`, and `cw info --output
    json` carries `secrets.environment: {"id", "name"}` (or `null` for
    `walk-base`);
  - after `cw update` to `walk-envs/stg`, `DATABASE_URL` resolves to the
    project's value (or `stg`'s override) and `FEATURE_X` is absent;
  - `secrets.environment` without `secrets.project` in `codewire.yaml` is
    refused before any API call or VM boot;
  - a local VM selecting `platform:walk-envs/prod` receives the same layered
    projection and bound-secret swap through delegation.
- **Gotchas:** renaming `prod` keeps running Sandboxes working, while a
  `codewire.yaml` naming `prod` must be updated before the next `cw create`.
- **Observed:**
  - Linux local VM (`cw v0.4.106`, `03b09ad944`, Cloud Hypervisor on KVM, isolated file store), 2026-12-23: `walk-base` (`--secrets local:walk-envs`) received project `DATABASE_URL` (`c92514b5...`) and `SENTRY_DSN` (`14f4881a...`) with `FEATURE_X` absent; `walk-prod` (`--secrets local:walk-envs/prod -e LOG_LEVEL=debug`) received `prod` `DATABASE_URL` (`5a8551cb...`), project `SENTRY_DSN` (`14f4881a...`), `prod` `FEATURE_X` (`d740f567...`), and explicit `LOG_LEVEL` (`0b8e9e99...`); `cw update --local walk-prod --secrets local:walk-envs/stg --yes` switched `DATABASE_URL` back to project (`c92514b5...`) with `FEATURE_X` absent; `codewire.yaml` with `secrets.project: local:walk-envs` + `secrets.environment: prod` booted `walk-yaml` with `prod` digests, while `secrets.environment` without `secrets.project` was refused at parse time (`invalid secrets.environment: requires secrets.project`). Cleaned up all scratch VMs and projects. `platform:` delegation on Linux local VM is not yet observed.
  - Dev (`65f460959c`, `codewire/deploy` `343031a2`), 2026-11-30: booted `walk-6314-env` (`--secrets walk-6314/dev`), verified SHA-256 digests (`SHARED_KEY == project`, `APP_ENV == dev`, `DEV_ONLY == dev`, `PROD_ONLY` absent, host-bound `API_TOKEN` swapped project canary), ran `cw --cloud update walk-6314-env --secrets walk-6314/prod --yes` and verified `prod` digests and `prod` host-bound canary swap. Cleaned up by exact ID/name.
  - macOS local VM, Production: not yet observed.

## `proj-env-dashboard`: managing project environments in the dashboard

- **Entry points:** the organization's Secrets project page and Create/Edit
  Sandbox sources forms in the dashboard, at 1440 px desktop and 390 px mobile.
- **States to exercise:** a project with no environments; creating an
  environment from **+ New environment**; the `Project keys` tab with
  per-environment chips; an environment tab with own keys and inherited keys;
  **Override in `prod`** on an inherited key; **Rename**; **Delete
  environment** with the own-keys and running-Sandbox warning; API failure
  handling; mobile 390 px `Showing` select and stacked rows.
- **Driving it:**
  1. Open a project with no environments in the dashboard at 1440 px and 390 px.
  2. Click **+ New environment**, create `prod` and `stg`, and verify the tabs
     (desktop) and `Showing` select (390 px).
  3. On `Project keys`, inspect each key's `own` / `uses project` chips.
  4. Switch to `prod`, verify `prod`'s own keys (`overrides project`) and
     `From the project` inherited keys, and use **Override in prod** on an
     inherited key.
  5. Open **Rename** and **Delete environment** on an environment selected by a
     running Sandbox, verifying the warning text and confirmation flow.
  6. Open Create Sandbox and Edit Sandbox sources and select a project with and
     without an environment.
- **Proof:**
  - no-environments state shows **+ New environment** beside **Add Secret** and
    heads the list **Project keys** (not "Configured Keys");
  - with environments, `Project keys` shows chips reading `own` or `uses
    project`, and each environment tab separates own keys from inherited keys
    with **Override in `<env>`**;
  - deleting an environment warns with its own-key count and selecting
    Sandboxes, and succeeds only after confirmation;
  - at 390 px the tabs switch to the `Showing` select with no horizontal
    overflow, matching `packages/codewire-design` fixtures;
  - changes made in the dashboard are reflected in `cw secrets --cloud` and
    vice versa.
- **Gotchas:** walk both 1440 px and 390 px viewports and check keyboard focus
  and error states.
- **Observed:**
  - Dev (`65f460959c`, `codewire/deploy` `343031a2`), 2026-11-30: authenticated GET `/secrets/` (HTTP 200) and GET `/new/` (HTTP 200, secret environment selector rendered) passed; admin-browser interactive project-environment tab CRUD and 390 px mobile viewport check are not yet observed.
  - Production: not yet observed.
