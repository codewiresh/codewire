# Automations in hosted Sandboxes

This journey walks the organization gate and the first scheduled automation
(#6750). The contract is [SPEC.md](../../SPEC.md#automations). The entry point
is the dashboard's Automations page for the active organization. Codewire global
administrators control the switch in Admin → Organizations.

## `automations-create-and-run`

Use a synthetic user who is a member of an enabled organization.

1. Open Automations. The empty state offers Create automation.
2. Open the creation modal. Enter a name and choose Command. Enter
   `echo automation-smoke` in the Bash editor. In Sandbox, select an
   available preset. Repeat with New preset, then save it by name and verify
   the new preset is selected in the automation.
3. Pick a daily or weekly recurrence, local time, and time zone. Verify the
   next scheduled time. Save and open the automation.
4. Choose Run now. Verify one run shows the manual trigger and succeeds with
   the synthetic output. Let a scheduled occurrence fire and verify it shows
   the scheduled trigger and its own run ID.
5. With a test credential profile, create an Agent prompt automation that
   asks the configured agent to return `automation-agent-smoke`. Run it and
   verify the result belongs to its run.

Proof is a run ID for each manual command, scheduled command, and manual
agent prompt, with its Sandbox and outcome under the same organization. Use
a schedule far enough in the future for the first run to finish before
checking the scheduled result.

**Observed**

Kind, Dev and Production are not yet observed.

## `automations-organization-gate`

Use two synthetic organizations and a user who belongs to both. Enable
Automations for only the first organization.

1. Switch between the two organizations. In the enabled organization the
   navigation shows Automations. In the disabled organization the navigation
   omits it and a directly opened Automations page refuses access.
2. With a request scoped to the disabled organization, try listing, opening,
   and manually running the enabled organization's automation. Repeat with
   the enabled organization's run ID in the other organization. Check that
   the service refuses each request before doing work.
3. Use a preset available only to the second organization while creating an
   automation in the first. Verify rejection and that no definition is saved.
4. Enable the second organization. Open its empty Automations list and verify
   the first organization's records are absent. Repeat the direct automation
   and run requests from step 2 with both organizations enabled. Switch back
   and verify the original automation is still present.
5. As a second member of the first organization, try to edit the original
   automation's action or run it with the owner's identity. Verify the
   service refuses both requests and the automation and run count stay the
   same.

Proof is the same member gaining or losing the capability with the organization
switch. Each directly refused request creates no run.

**Observed**

Kind, Dev and Production are not yet observed.

## `automations-disable-before-launch`

Use an enabled organization with a schedule whose next occurrence is in the
near future. Record the automation's run and Sandbox counts.

1. Disable the organization in Admin → Organizations. Submit Run now from the
   previously open automation page and verify the server refuses it.
2. Wait past the scheduled occurrence. Verify that the counts did not grow.
   Deliver a tick queued before the switch while the organization is disabled
   and verify the same result. There is no command for this yet (#6750).
3. Re-enable the organization and let the next regular occurrence run. Verify
   one run appears and that the disabled interval did not get replayed.
4. Remove the automation owner from the enabled organization before a
   scheduled occurrence. Verify that the worker creates no Sandbox for it.

Proof is the unchanged run and Sandbox counts for the blocked occurrences and
a single new scheduled run after re-enable.

**Observed**

Kind, Dev and Production are not yet observed.
