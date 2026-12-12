# Sandbox settings in the dashboard

[Sandbox settings in the dashboard](../../SPEC.md#sandbox-settings-in-the-dashboard)
defines the Create and Edit modals. Use a test organization and remove only
the Sandboxes and presets created for this walk.

## `sandbox-settings-create`

From Sandboxes, open Create Sandbox at desktop and phone widths. Regenerate
the name, then type a custom name. Select a preset and clear it, and verify
the manual settings are restored. Add and remove a repository. Open
Workspace image, Network policy, and Runtime commands one at a time. Verify
that Back preserves the selection and that the create action appears on the
main screen. Upload a small Bash script and copy it. Create a Sandbox directly from manual
settings without saving a preset, then reopen Create Sandbox and Manage presets
and verify no auto-saved preset was added and only deliberately saved or system
default presets appear (#6815). Next, save the settings as a new preset by
entering its name and verify it is selected. Create the Sandbox and verify the
saved settings on the resulting workspace.

Repeat with a refused create and check that the error and entered values
are still available in the modal.

**Observed** · Dev 2026-12-06 (`https://codewire-dev.sh`, Dev source
`6435ddca96`, `codewire/deploy` `4ed8fe60`, dashboard `sha256:20871f7d9d67`,
#6350): read-only Presets page (`/<org>/presets/`) observed in headless
Chromium at `1440×900` and `390×844` across synthetic Dev identities
`personal-walk`, `e2e@codewire.sh`, and `billing-rehearsal` with zero
`.cw-card` boxes, zero horizontal overflow, and zero console/API/CSP errors;
for owners (`codewire-dev-e2e`, `codewire-dev-billing-rehearsal`), **Add
Preset** opened the **Create Preset** modal with its box (1 px border, 12 px
radius), fit both viewports, and closed cleanly without mutating data. Full
`sandbox-settings-create` preset create/save/delete flow not yet observed.

## `sandbox-settings-create-layout`

At desktop and phone widths, check that the main screen reads Name, Preset,
Repositories, then the Resources, Credentials &amp; secrets, Privacy, Network
policy, Ports, Tailscale, Workspace image, Runtime commands, Inbound channels
(when enabled), and Isolation (at the bottom, when isolation choices are
available, with or without a preset) drill-in rows,
matching Edit Sandbox's modal width, row cadence, and fixed header layout.
Opening Resources, Credentials &amp; secrets, or Isolation moves those fields onto a
secondary screen with a fixed dialog header, Back button, and top-right close
button. Changing Isolation tier and clicking Back updates the Isolation row
summary and keeps the selected tier on submit. With a password manager such as 1Password or Bitwarden installed, focus
Name and check that the manager shows no fill icon or menu on it. The Ports row
reads "No preview ports" with no ports. Open it: the screen has only Back and
Close in the fixed header, its title is Ports, and Add adds a preview port row.
Back shows the row reading "1 preview port". Edit a field and check that no
"Draft saved" message appears anywhere; leave for Settings and return to check
that the draft still comes back. The text in CPU, Memory, Disk and Delete after
sits in the vertical centre of each control.

**Observed** · Dev 2026-12-12 (`https://codewire-dev.sh`, Dev source
`93b4719b26` carrying `#7554` `61a345a721`, `codewire/deploy` `a4896abe`,
dashboard `sha256:a42b36ad09a8`, `#7550`): observed on
`/codewire-dev-personal-walk/new/` in headless Chromium at `1440×900` (`540 px`
modal width) and `390×844` (`374 px` modal width) with zero horizontal
overflow. With `gvisor_environments_enabled = false`, `[data-create-isolation]`
stayed hidden; with `gvisor_environments_enabled = true` (restored to `false`
on exit), the overview ordered `Name`, `Preset`, `Repositories`, then
`Resources` (`2 vCPU · 8 GiB · 120 GiB`), `Credentials & secrets`, `Privacy`
(`Private · Only you`), `Network policy` (`Hosted default`), `Mesh Network`
(`None`), `Ports` (`No preview ports`), `Workspace image` (`Codewire
workspace`), `Runtime commands` (`Not set`), and `Isolation` (`Standard`) at
the bottom (`73.125 px` row cadence). Opening `Ports` showed fixed header title
`Ports` with Back and Close, and adding a port updated the summary to `1
preview port` on Back. Opening `Isolation` showed fixed header title
`Isolation` with Back and Close; selecting `gVisor (50% off compute)` and
clicking Back updated the summary to `gVisor (50% off compute)`. `Name`
carried `autocomplete="off"`, `data-1p-ignore`, `data-lpignore="true"`,
`data-bwignore`, and `data-form-type="other"`; editing `Name` emitted no `"Draft
saved"` text and restored automatically after a `/settings/` detour. On base
commit `93b4719b26`, selecting `gvisor` set `[data-create-draft-status]` to
`"This draft could not be saved. Check the form fields and keep this tab open."`
(`role="alert"`) because `environments.js` omitted `"gvisor"` from
`validDraft`; absence of that error on Dev after the `environments.js` fix and
live password-manager extension check not yet observed. Production: not yet
observed.

## `sandbox-settings-edit`

From a test Sandbox workspace (via the header Edit button, the workspace `•••`
menu, or the sidebar Sandbox `•••` menu), open Edit Sandbox. Verify the dialog
uses the same modal width and fixed header with a top-right `×` close button
(and a Back button while viewing any sub-screen) and no duplicate inline
sub-header or bottom Done bar. Verify the overview lists Resources, Credentials
&amp; secrets, Privacy, Network policy, Ports, and Tailscale (when enabled) in
the same order and spacing as Create Sandbox. Open Resources to review and apply
a resize directly inside Edit Sandbox. Open Credentials &amp; secrets, verify the
restart confirmation checkbox sits alongside Save sources, change a credential
source on a running Sandbox, exercise the restart confirmation, then reopen
Edit to verify the saved selection. Open Ports, add a port, and reopen Edit to
verify the saved value. Change the Sandbox's network policy and verify the
current policy after returning to the main screen. A refused change keeps the
currently applied settings and gives the user a way to recover.

**Observed** · not yet observed.

## `sandbox-settings-github-access`

With GitHub connected to the account, open Create Sandbox at desktop and phone
widths and open **Add repository** (#6950). Verify the popover opens with a
single unified `Search GitHub or paste a Git URL` input, no visible `From
GitHub` header or duplicate URL box, one borderless scrollable repository list
with no double scrollbars (no `Public` badges, `+ Add` column, or `Load more`
pill), and a bottom footer showing `Connected as @<handle>`, **Configure GitHub
access** pointing to the configured GitHub App installation page
(`https://github.com/apps/<slug>/installations/new`, opening in a new tab), and
the **Refresh** button. Paste a Git URL into the same input and verify the list
and footer collapse while **Add URL** appears. Click **Configure GitHub
access**, grant Codewire access to another GitHub organization or repository,
return to the tab (or click **Refresh**), and verify the repository list
reloads and shows the newly accessible repositories without leaving Create
Sandbox or losing the draft.

**Observed** · not yet observed.

## `sandbox-visibility`

In a test organization with a creator, a regular member, and an organization
admin:

1. Open Create Sandbox, confirm `Privacy` appears as a secondary row showing
   the eye-closed icon and `Private · Only you` (with or without a preset).
   Open `Privacy`, verify vertically centered eye-closed `Private` and eye-open
   `Organization` radio options, check that selecting `Organization` with
   personal credentials or personal secrets shows a non-blocking warning, then
   create a `Private` Sandbox.
2. Confirm the sidebar rail shows the eye-closed icon (with tooltip) and the
   All Sandboxes table shows the bare eye-closed icon (no pill or text label).
3. As the regular member, confirm the `Private` Sandbox is hidden from the
   sidebar and Sandboxes list and direct API/URL open is refused (`403`).
4. As the organization admin, confirm the `Private` Sandbox appears in the
   organization list and billing/audit view, `Stop` and `Delete` are allowed,
   and terminal/exec/files/desktop/start/settings/visibility change are refused
   (`403`).
5. As the creator, open `Edit → Privacy` from the Sandbox workspace header or
   Edit modal, switch to `Organization`, and verify the eye-open icon appears
   in the header, sidebar, and table. Confirm the regular member now sees the
   Sandbox and can open a terminal and run `exec`, while `Stop`, `Delete`, and
   `Privacy` remain restricted.
6. While the regular member holds an active terminal/exec stream, switch the
   Sandbox back to `Private` as the creator: confirm the member's active stream
   is ended and new requests are refused.

**Observed** · Dev 2026-12-05 (`https://codewire-dev.sh`, delivered source
`8061dce63a` carrying `#6934` `aea41cb4d6`, `codewire/deploy` `ade535c3`,
`promote-dev` run `97132`, migration `0094` `environment visibility` applied):
all 6 steps passed in a disposable bounded-credit test organization with
synthetic creator, regular member, and organization owner accounts across live
Chromium dashboard UI and Connect APIs:
1. Create Sandbox rendered the `Privacy` secondary row (`Private · Only you`,
   `#icon-eye-off`); Privacy page measured `0.01px` icon-to-copy and `0px`
   icon-to-radio vertical centering for both `Private` (`#icon-eye-off`) and
   `Organization` (`#icon-eye`); selecting `Organization` with personal
   secrets (`include_user_secrets`) showed the non-blocking warning while
   keeping submit enabled; created a `Private` Sandbox (`running`).
2. Creator sidebar rail (`#icon-eye-off`, tooltip `"Private — only you can open or use"`)
   and All Sandboxes table (bare `#icon-eye-off` icon, no pill or visible text
   label) rendered as specified.
3. Regular member saw `0` links on the Sandboxes page, received HTTP `403` on
   direct workspace URL open, received `[]` from `ListEnvironments`, and
   received `403` (`permission_denied`) on `GetEnvironment`, `Exec`, `Stop`,
   `Delete`, and `SetEnvironmentVisibility`.
4. Organization admin saw the `Private` Sandbox in the Sandboxes table,
   workspace lifecycle-only view, and `ListAuditEvents` (`200`); received `403`
   (`permission_denied`) on `Exec`, `ListFiles`, `GetDesktop`, `ListSessions`,
   `StartEnvironment` (running and stopped), `SetEnvironmentVisibility`, and
   `GrantEnvironmentAccess`; `StopEnvironment` (`200`) and `DeleteEnvironment`
   (`200`) succeeded.
5. Creator switched visibility to `Organization` via workspace `Edit → Privacy`
   UI; `#icon-eye` appeared in the workspace header pill, sidebar rail, and
   table; regular member saw the Sandbox, opened the workspace (`200`), and
   ran `Exec` (`exit 0`, stdout `vis-walk-member-exec-ok`), while `Stop`,
   `Delete`, and `SetEnvironmentVisibility` stayed `403`.
6. With the regular member holding a live `StreamExec` stream (`STREAM_READY`),
   switching back to `Private` terminated the active stream in `42ms`
   (`permission_denied`: `access revoked`), and subsequent member `Exec` and
   `GetEnvironment` calls returned `403`.
Production: not yet observed.
