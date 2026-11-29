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

- **Dev (`044826180a`, 2026-11-29)** — Steps 1–4 observed working on Dev with a
  synthetic member of an enabled organization:
  - Empty Automations page rendered `200` offering `Create automation` and
    `No automations yet`.
  - Created and edited a daily Command automation
    (`5a762ab0-8445-4999-b110-0f68d9ebb05f`, `echo automation-smoke-v2`),
    switching from preset `0a2c472e-d56c-4cb2-ba89-e5b0aa9ebed6` to a newly
    created preset `81f69de0-5043-46ec-aec5-0b675d03793f`, verified `nextRunAt`
    and `200` on the automation detail page.
  - Manual `Run now` (`543c17bb-b426-44af-9048-c3223b9ccc0d`, trigger
    `AUTOMATION_RUN_TRIGGER_MANUAL`) booted hosted Sandbox
    `9bc9e2bc-b6bc-466d-9ad4-2c294051bc2d` under the same organization,
    succeeded with output `automation-smoke-v2`, rendered `200` on the
    dashboard run detail page, and cleaned up the Sandbox to `destroyed`.
  - Scheduled occurrence (`8a37f040-9e25-41d9-ad5e-3967fc73a20d`, trigger
    `AUTOMATION_RUN_TRIGGER_SCHEDULED`, occurrence
    `scheduled:2026-11-29T15:47:28Z`) booted hosted Sandbox
    `df17e7ec-413c-4a84-8d7b-5d240b00c8e1` under the same organization and
    succeeded with `automation-smoke-v2` (confirming the absence of the
    `creating`-state bug observed on Dev at `3aebecbfab` and fixed in #6783).
  - Step 5 (live provider-backed Agent prompt) is not yet observed on Dev
    because synthetic Dev accounts do not hold real provider keys; `codex`,
    `claude`, and `agy` argv generation and runner execution are covered by
    unit and Postgres integration tests.
- Kind and Production are not yet observed.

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

- **Dev (`044826180a`, 2026-11-29)** — All 5 steps observed working on Dev with
  two synthetic organizations and two synthetic users:
  - With both organizations disabled, `ListAutomations` returned `403`, the
    dashboard sidebar omitted `Automations`, direct `/automations/` requests
    were refused, and non-admin `AdminService/SetOrganizationAutomations`
    returned `403`.
  - With only the first organization enabled, its sidebar showed `Automations`
    and its empty page rendered `200`, while the second organization omitted
    the nav item and refused direct `/automations/`.
  - Requests scoped to the disabled second organization (`ListAutomations`,
    `GetAutomation`, `RunAutomation`, `GetAutomationRun`) referencing the first
    organization's automation (`5a762ab0-8445-4999-b110-0f68d9ebb05f`) or run
    (`543c17bb-b426-44af-9048-c3223b9ccc0d`) all returned `403`.
  - Selecting a preset owned by the second organization while creating an
    automation in the first returned `404` and saved `0` definitions.
  - Enabling the second organization showed an empty `ListAutomations` (`0`
    records) and returned `404` for cross-org `GetAutomation`, `RunAutomation`,
    `ListAutomationRuns`, and `GetAutomationRun`, while the first
    organization's automation remained intact.
  - As a second member of the first organization, `GetAutomation` returned
    `200`, while `UpdateAutomation` and `RunAutomation` both returned `403` and
    created `0` runs.
- Kind and Production are not yet observed.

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

- **Dev (`044826180a`, 2026-11-29)** — Steps 1–4 observed working on Dev:
  - Disabling the organization caused `RunAutomation` on the existing
    automation (`5a762ab0-8445-4999-b110-0f68d9ebb05f`) to return `403`.
  - Letting a scheduled occurrence pass while disabled created `0` new runs and
    `0` new Sandboxes and advanced `next_run_at` into the future.
  - Re-enabling the organization did not replay the disabled interval (`0`
    extra runs / `0` Sandboxes), and the next regular occurrence ran once and
    succeeded (`af9c4a4e-d2b5-4667-982b-af97b6cdac12`, occurrence
    `scheduled:2026-11-29T15:48:20Z`, Sandbox
    `c7c1cc52-2fe9-4b5b-94f1-79ac28a9d70f`).
  - Removing the owner of a scheduled automation
    (`fcc77af5-704e-4d6c-859c-26621207036d`) before its next due occurrence
    produced `0` runs and `0` Sandboxes.
- Kind and Production are not yet observed.
