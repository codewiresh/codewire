# Sandbox settings in the dashboard

[Sandbox settings in the dashboard](../../SPEC.md#sandbox-settings-in-the-dashboard)
defines the Create and Edit modals. Use a test organization and remove only
the Sandboxes and presets created for this walk.

## `sandbox-settings-create`

From Sandboxes, open Create Sandbox at desktop and phone widths. Regenerate
the name, then type a custom name. Select a preset and clear it, and verify
the manual settings are restored. Add and remove a repository and preview
port. Open Workspace image, Network policy, and Runtime commands one at a
time. Verify that Back preserves the selection and that the create action
appears on the main screen. Upload a small Bash script and copy it. Save the
settings as a new preset by entering its name and verify it is selected.
Create the Sandbox and verify the saved settings on the resulting workspace.

Repeat with a refused create and check that the error and entered values
are still available in the modal.

**Observed** · not yet observed.

## `sandbox-settings-edit`

From a test Sandbox workspace, open Edit. Verify that the existing
credential and secret sources, preview ports, and network policy are visible
from one modal. Change a port and reopen Edit to verify the saved value.
Change the Sandbox's network policy and verify the current policy after
returning to the main screen. Change a credential source on a running
Sandbox, exercise the restart confirmation, then reopen Edit to verify the
saved selection. A refused change keeps the currently applied settings and
gives the user a way to recover.

**Observed** · not yet observed.
