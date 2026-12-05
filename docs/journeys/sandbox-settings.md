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

**Observed** · not yet observed.

## `sandbox-settings-create-layout`

At desktop and phone widths, check that the main screen reads Name, Preset,
resources, Repositories, Credentials and Application secrets, then the
Workspace image, Runtime commands, Network policy and Ports rows, all four
below Credentials. With a password manager such as 1Password or Bitwarden
installed, focus Name and check that the manager shows no fill icon or
menu on it. The Ports row reads "None" with no ports. Open it: the screen
has only Back, its title is Ports, and Add adds a preview port row. Back
shows the row reading "1 port". Edit a field and check that no "Draft
saved" message appears anywhere; leave for Settings and return to check that
the draft still comes back. The text in CPU, Memory, Disk and Delete after
sits in the vertical centre of each control.

**Observed** · not yet observed.

## `sandbox-settings-edit`

From a test Sandbox workspace, open Edit. Verify that the existing
credential and secret sources come first, followed by the Privacy, Network
policy and Ports rows. Open Ports, add a port, and reopen Edit to verify the
saved value. Change the Sandbox's network policy and verify the current policy
after returning to the main screen. Change a credential source on a running
Sandbox, exercise the restart confirmation, then reopen Edit to verify the
saved selection. A refused change keeps the currently applied settings and
gives the user a way to recover.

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

**Observed** · not yet observed.
