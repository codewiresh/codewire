# Settings

This walk defines the canonical Settings sidebar inventory, the Settings modal
navigation contract, and the core save, edit, and delete flows across Personal
and Organization settings. The format is in [README.md](README.md).

## `settings-sidebar-inventory`: Required Settings sidebar inventory

Code: `crates/codewire-dashboard-web/templates/settings-navigation.html`,
`packages/codewire-design/dashboard.js`,
`packages/codewire-design/components.css`.

- **Entry points:** any standalone Settings page (`/settings/`,
  `/settings/credentials/`, `/settings/api-keys/`, `/settings/invitations/`,
  `/{org}/presets/`, `/{org}/secrets/`, `/{org}/network-policies/`,
  `/{org}/tailscale/`, `/{org}/api-keys/`, `/{org}/members/`,
  `/{org}/billing/`), any Admin page (`/admin/*`), and the Settings modal
  (`dialog[data-settings-modal]`) opened from the workspace shell.
- **Required inventory:**
  - **Personal** (`#settings-personal-title`, always present):
    1. `Account` (`/settings/`)
    2. `Credentials` (`/settings/credentials/`)
    3. `API keys` (`/settings/api-keys/`)
    4. `Invitations` (`/settings/invitations/`)
  - **Organization · {name}** (`#settings-organization-title`, present when an
    organization is selected):
    - Workspace-only links (present on standalone secondary sidebar, excluded
      from the Settings modal rail via `data-settings-modal-exclude`):
      1. `Sandboxes` (`/{org}/`)
      2. `Snapshots` (`/{org}/snapshots/`)
    - Organization settings links (present in both standalone sidebar and
      Settings modal rail):
      3. `Presets` (`/{org}/presets/`)
      4. `Secrets` (`/{org}/secrets/`)
      5. `Network policies` (`/{org}/network-policies/`)
      6. `Tailscale` (`/{org}/tailscale/`)
      7. `API keys` (`/{org}/api-keys/`)
      8. `Members` (`/{org}/members/`)
      9. `Billing` (`/{org}/billing/`)
  - **Admin** (`#settings-admin-title`, present on standalone secondary sidebar
    only for platform administrators; excluded from the Settings modal rail via
    `data-settings-modal-exclude`):
    1. `Overview` (`/admin/`)
    2. `Accounts` (`/admin/accounts/`)
    3. `Organizations` (`/admin/organizations/`)
    4. `Rate limits` (`/admin/rate-limits/`)
    5. `Billing catalog` (`/admin/billing/`)
    6. `Pricing` (`/admin/pricing/`)
    7. `Audit log` (`/admin/audit/`)
    8. `Feedback` (`/admin/feedback/`)
- **States to exercise:**
  - member with a selected organization (Personal + Organization groups visible,
    no Admin group);
  - platform administrator with a selected organization (standalone sidebar
    shows Personal, Organization, and Admin; Settings modal rail shows Personal
    and Organization settings only, excluding Sandboxes, Snapshots, and Admin);
  - account with no selected organization or degraded organization navigation
    (Personal group remains intact and usable, including `Account` at
    `/settings/`).
- **Driving it:** on Dev or Kind, sign in to an organization workspace:
  1. Open the Settings modal from the sidebar dock or keyboard shortcut.
  2. Verify the left rail inside `dialog[data-settings-modal]` contains all 4
     Personal links (`Account`, `Credentials`, `API keys`, `Invitations`) and
     all 7 Organization settings links (`Presets`, `Secrets`,
     `Network policies`, `Tailscale`, `API keys`, `Members`, `Billing`), each
     with its `svg.cw-icon`, and omits `Sandboxes`, `Snapshots`, and `Admin`.
  3. Navigate directly to `/settings/` as a standalone page and confirm the
     secondary sidebar renders the full inventory for the signed-in role.
- **Proof:** `Account` (`href="/settings/"`) and every required Personal and
  Organization settings item are visible, clickable, and mark
  `aria-current="page"` when selected; `Sandboxes`, `Snapshots`, and `Admin`
  links do not appear in the modal rail.
- **Gotchas:** design fixtures rewrite `/settings/` to `settings-account.html`,
  so fixture-only checks can miss path-matching bugs against real server routes.
  Automated contract tests must exercise real server paths (`/settings/`,
  `/{org}/...`, `/admin/...`).
- **Observed:** not yet observed.

## `settings-modal-navigation`: Settings modal navigation contract

Code: `packages/codewire-design/dashboard.js`,
`crates/codewire-dashboard-web/templates/sidebar.html`.

- **Entry points:** desktop sidebar Settings dock icon, mobile dock Settings
  button, footer account menu Settings item, Quick Search (`Cmd/Ctrl+K`)
  Settings/Account/Credentials entries (`a[data-settings-modal-trigger]`),
  `Cmd/Ctrl+Shift+,` (everywhere including inside xterm.js), and `Cmd/Ctrl+,`
  (outside editable inputs and xterm.js).
- **States to exercise:**
  - opening the modal from a Sandbox workspace and from the Sandboxes overview;
  - switching across every Personal and Organization settings route via the
    modal rail;
  - opening a secondary screen (`[data-dialog-open]`) inside the modal, using
    its uniform `Back` link (`[data-settings-secondary-back]`), and confirming
    only one modal `<dialog>` is open at any time (`dialog:modal` count is `1`);
  - closing via the header close button (`×`), `Escape`, backdrop click, and
    browser Back, confirming URL restoration and focus return to the opener;
  - desktop (`1440×900`) and phone (`390×844`) viewports with zero horizontal
    overflow.
- **Driving it:** from a workspace page (`/{org}/` or `/{org}/{sandbox}/`):
  1. Press `Ctrl+Shift+,` (or click the Settings dock button) and verify
     `dialog[data-settings-modal]` opens inside `[data-dashboard-app]` with
     header title `Settings` and URL updated to `/settings/`.
  2. Click `Credentials`, `API keys`, `Invitations`, `Presets`, `Secrets`,
     `Network policies`, `Tailscale`, `Members`, `Billing`, and back to
     `Account` in the modal rail. Verify each click updates the right pane in
     place without closing the modal or reloading the workspace behind it.
  3. Open an add/edit dialog trigger (for example, `Add credential` or
     `Add secret`), verify it renders as `[data-settings-secondary-screen]` with
     a borderless `Back` button and no nested `<dialog>`, then click `Back` to
     return to the root pane.
  4. Press `Escape` (or click `×`) and verify the modal closes, the browser URL
     returns to the workspace URL, and focus returns to the opener.
- **Proof:** every rail click fetches with `X-Codewire-Settings-Modal: 1`,
  updates the modal pane and `aria-current="page"`, preserves the underlying
  workspace DOM, and closes cleanly with history and focus restored.
- **Gotchas:** `add-card-dialog` on Billing intentionally navigates to the
  standalone Billing page (`?dialog=add-card`) so Stripe Payment Element runs
  under the Billing CSP.
- **Observed:** not yet observed.

## `settings-core-flows`: Core save, edit, and delete flows

Code: `packages/codewire-design/dashboard.js`,
`crates/codewire-dashboard-web/src/routes/settings.rs`,
`crates/codewire-dashboard-web/src/routes/credentials.rs`,
`crates/codewire-dashboard-web/src/routes/personal_api_keys.rs`,
`crates/codewire-dashboard-web/src/routes/my_invitations.rs`,
`crates/codewire-dashboard-web/src/routes/presets.rs`,
`crates/codewire-dashboard-web/src/routes/secrets_presets.rs`,
`crates/codewire-dashboard-web/src/routes/network_policies.rs`,
`crates/codewire-dashboard-web/src/routes/tailscale.rs`,
`crates/codewire-dashboard-web/src/routes/organization_governance.rs`,
`crates/codewire-dashboard-web/src/routes/billing.rs`.

- **Entry points:** Settings modal (`dialog[data-settings-modal]`) and
  standalone Settings routes.
- **States to exercise:**
  - **Save / create:** add a credential, create a personal or organization API
    key, save a preset, add an organization secret (`form.cw-dialog-body` with
    external `form="..."` submit button), create a network policy, add a
    Tailscale connection, invite a member.
  - **Edit:** update account details, update a preset, edit a secret value or
    bound hosts, change a member role (`Change role` secondary screen with
    hidden `_csrf` and `user_id` inputs).
  - **Delete / revoke:** disconnect a credential, revoke an API key, delete a
    preset, delete a secret, delete a network policy, remove a Tailscale
    connection, remove a member, or open `/settings/delete-account/`.
  - **Validation error and recovery:** submit an invalid secondary-screen form
    and verify the server's `dialog[data-dialog-auto-open]` response re-opens as
    a secondary screen with the validation error and preserved inputs.
  - **Full-navigation boundaries:** sign-out, account deletion, OAuth connect
    flows, invitation acceptance, and billing portal/plan-switch actions perform
    full browser navigation rather than in-modal `fetch`.
- **Driving it:** in a test organization inside the Settings modal:
  1. Exercise one create, one edit, and one delete flow on Personal and
     Organization settings (for example, create and delete a network policy, add
     and delete an organization secret, and change a synthetic member's role).
  2. Submit an invalid form (such as an empty required name) and verify the
     error renders inside the modal secondary screen without losing the modal
     or crashing the workspace.
  3. Clean up all synthetic objects created during the walk by exact name.
- **Proof:** each in-modal POST submits `_csrf` and all form fields (including
  controls linked via `form="..."`), persists the mutation on the server, and
  re-renders the updated pane inside the modal; full-navigation actions leave
  the modal cleanly.
- **Gotchas:** secondary-screen forms with an `id` attribute are re-scoped
  (`cw-settings-modal-<id>`) when the same `id` already exists behind the modal
  so external `form="..."` submit buttons always target the modal's form.
- **Observed:** not yet observed.
