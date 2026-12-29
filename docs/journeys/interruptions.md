# Interruptions

A running cloud Sandbox can be restarted, stopped, cut off from the network,
or disconnected from its user (#6084). This file is the index of those paths
as a user sees them. For each, it names the journey that proves what the user
is told, and the issue for any gap. A path with no journey of its own gets an
ID here. The row numbers (R, S, N, D) are the survey's, recorded on #6084, so
that each path can be traced to its cause and guard. Local VMs are left to
their own journeys. The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-17. Observations stay in the journeys each row points to.
Of the IDs this file owns, only `interrupt-release-keeps-pod` is partly
observed on Dev; none of the others is observed yet.

| Path | Survey rows | What the user sees today | Journey | Gap |
| --- | --- | --- | --- | --- |
| A Pod deleted, failed or replaced from outside | R1, R2, R4, R15, R16, R17 | the unplanned-restart notice and owner email outbox, for R1, R2, R15, and post-`#7711` R16 (observed on Dev 2026-12-07 to 2026-12-16; owner inbox layout not yet inspected) | `sandbox-unplanned-restart` ([cloud-sandbox.md](cloud-sandbox.md)) | #5997 (owner inbox check remaining), #5384 (R16) |
| A node lost, or rebooted without a drain | R3, R21 | `node_lost` restart notice stating the workspace's disk and running processes were lost (#6104, #6106; not yet walked on a real node loss) | `reboot-restart-notice` ([node-reboot.md](node-reboot.md)) | #4670 (paused: single-copy hosted disk; real node-loss walk pending) |
| A node drained or under pressure | R18, R19 | the notice, after the fact only | `reboot-restart-notice` ([node-reboot.md](node-reboot.md)) | #6097 (no notice beforehand) |
| A release or a credential change restarts the Sandbox | R5–R9 | a notice blaming "credentials or settings" | `interrupt-release-keeps-pod`, below | #6095, #6093, #6105 |
| The daemon restarts in place | R30, D12 | sessions end `Interrupted`; no restart is recorded | `interrupt-daemon-restart`, below | #6096 |
| Idle stop | S1, D13 | pre-stop warning in attached CLI sessions and the dashboard (`#6109`, not yet observed), then `stopped (idle)` | `idle-stop-stops`, `idle-stop-warning` ([idle-stop.md](idle-stop.md)) | #6109 (Dev walk pending) |
| A member stops or deletes it | S2, S3 | the person who did it | `sandbox-stop-start` ([cloud-sandbox.md](cloud-sandbox.md)) | none |
| TTL deletion | S4 | the deadline; no warning reaches the user | `interrupt-ttl-delete`, below | #4366 |
| The credit stop | S5, S6 | the owner's emails beforehand; nothing at the stop | `interrupt-credit-stop`, below | #6108 |
| An account suspension | S7 | `stopped (suspended)` in `cw ls`, `StopReason: suspended` + notice in `cw info`, dashboard stop meta, and affected-member email outbox (#6107; not yet observed on Dev) | `interrupt-suspended`, below | #6107 (Dev walk pending) |
| An organization or account deleted | S8, S9, D7 | the deleter is warned; streams end | `org-delete-streams` ([deletion.md](deletion.md)), `access-org-deleting` ([account-access.md](account-access.md)) | #3586 |
| A systemd image where it isn't allowed | S10 | the stop reason | `systemd-workspace-refusals` ([systemd-workspace.md](systemd-workspace.md)) | none |
| Egress cut or unavailable | N1–N5, N12, N14, N20 | nothing, except `cw info`'s "blocked: the platform's egress lockdown is not in place" while a switch back on is refused (N2) | `interrupt-egress-unavailable`, below | #6111, #6110 |
| A connection refused by policy, or the lockdown | N13, N22 | the refusal and its reason | `refusal-in-environment`, `locked-refuses-managed-github` ([network-and-egress.md](network-and-egress.md)) | none |
| The credential front door during a release | N6–N9 | a failed request; never a direct path | `agent-fail-closed` ([network-and-egress.md](network-and-egress.md)) | #6099 |
| A stream held for more than an hour | N15, D14 | an abrupt close (inferred) | `interrupt-long-stream`, below | infra#2986 |
| The Mesh, coordinator or relay restarts | N17–N19, N21, D11 | nothing visible, or a Mesh refusal | `reboot-mesh`, `reboot-stun-relay` ([node-reboot.md](node-reboot.md)) | none |
| A network cut on `cw shell`, `cw attach` or `--durable` | D1, D2 | `[cw] connection lost; reconnecting…`, then the reattach | `sandbox-attach-stays` ([cloud-sandbox.md](cloud-sandbox.md)) | none |
| An SSH or editor session over a cut | D3 | the SSH client's own timeout | `editor-reconnect` ([editor.md](editor.md)) | none |
| A credential revoked or expired | D4, D5 | "Access revoked", close 1008, and the dashboard terminal's revoked line (#5660) | `access-streams`, `access-websockets`, `access-tailnet` ([account-access.md](account-access.md)) | none |
| A member removed from the organization | D6 | streams end within 30 s (#6135, not yet observed) | `access-org-removal` ([account-access.md](account-access.md)) | none |
| An orchestration rollout | D8, D9, D10 | a retryable `unavailable`; terminals close with 1012 and reconnect | `sandbox-rollout` ([cloud-sandbox.md](cloud-sandbox.md)) | #4459; #6100 (D10, the SSH proxy WebSocket's drain, closed) |
| A preview's sign-in, policy or port changes | D15 | the sign-in page or a refusal | `preview-cloud-loopback` ([previews-and-ports.md](previews-and-ports.md)) | #6102 |
| The desktop viewer ends | D16 | the close reason and Reconnect | `desktop-dashboard-ends`, `desktop-lifetime` ([desktop.md](desktop.md)) | none |
| An agent session stopped | D17 | the session's end state | `sandbox-session-stop` ([cloud-sandbox.md](cloud-sandbox.md)) | none |
| A lifecycle or capture operation disconnects or fails mid-flight | R1, D1 | stable `operation_id` (`op_…`) in CLI text and `-o json`, `cw ops get/ls/resume/cancel` showing step progress, `disk_state`, typed failure reasons, and idempotent recovery without duplicate Sandboxes (#9012) | `interrupt-operation-recovery`, below | #9012 (Dev walk pending) |

A restart a member asks for (`cw env daemon repair`, a resize in restart
mode, or a source change that needs one; R10–R12) is planned, says so before
it happens, and is not indexed here. Nor is R20: the Sandbox the survey found
gone after a Dev node upgrade had been deleted by its own walk (#6394).

## `interrupt-release-keeps-pod`: a release leaves a running Sandbox alone

Issues: #6095, #6093, #6105.

- **Entry points:** `cw --cloud info`, `cw --cloud ls` and the dashboard,
  across a delivery to the surface.
- **States to exercise:**
  - a Sandbox with credentials bound, across a delivery that changes the
    orchestration image;
  - the creator's GitHub connection disconnected while the Sandbox runs
    (R9).
- **Driving it:** create a Sandbox with a credential profile, open
  `cw shell --durable NAME` running a counter, and note the time. After
  the next delivery, run `cw --cloud info NAME`. Dev acceptance checks the
  standing projected continuity Sandbox
  (`scripts/runtime/dev/ensure-continuity-sandbox.sh`, with `--org-secrets`,
  and `scripts/runtime/dev/check-pod-continuity.sh` for before/after reads
  and rehearsals) before and after every delivery (#6095).
- **Proof:** `cw --cloud info` shows no unplanned restart after the noted
  time, and the counter kept counting through the delivery.
- **Gotchas:** an orchestration rollout closes terminals with 1012 and
  reattaches them (`sandbox-rollout`); that is not a restart.
- **Observed:** partly, on Dev, 2026-12-06 (#6095):
  - `promote-dev` run `98100` (deploy commit `55e8aa7434b09a4b3f58fadb9d96d150f496e371`,
    exact source `3d628e000036d05729f25999321ce279757cf24e`, containing #7176
    `93e1f40093`):
    - job `738702` ("Read the continuity Sandbox before delivery") logged
      `[dev-acceptance] pod-continuity before=observed` at `2026-12-06T07:33:24Z`;
    - job `738703` ("Commit one complete dev release") checked out exact
      source `3d628e000036d05729f25999321ce279757cf24e` and promoted
      `55e8aa7434b09a4b3f58fadb9d96d150f496e371`;
    - job `738704` ("Run exact-source Dev acceptance smokes") logged
      `[dev-acceptance] pod-continuity held` at `2026-12-06T07:39:14Z` and
      checked out exact source `3d628e000036d05729f25999321ce279757cf24e`.
  - Repeatedly held across subsequent Dev deliveries through `promote-dev` run
    `99548` (deploy commit `acfb4936`, exact source `224d1a029f`, 2026-12-06,
    job `751228` logged `[dev-acceptance] pod-continuity held`).
  - Read-only inspection of Dev's standing `acceptance-continuity` Sandbox
    (`cw v0.4.51`, via `scripts/runtime/dev/with-dev-smoke-auth.sh`):
    - `cw --cloud info acceptance-continuity --output json` reported
      `state=running`, `idle_stop_seconds=0`, `ttl_seconds=null`,
      `operation_generation=1`, `created_at=2026-11-24T04:56:37Z` (predating
      #6965), and `source_selection.secrets={}` (organization secrets not yet
      selected);
    - `cw --cloud runtime info acceptance-continuity --output json` returned
      a live Pod incarnation (`environmentGeneration=1`,
      `bindingBoundAt=2026-12-03T12:27:54.322991Z`, non-empty `podUid`);
    - `scripts/runtime/dev/check-pod-continuity.sh read acceptance-continuity`
      failed closed with `{"unavailable":true}` because
      `source_selection.secrets.organization` is not yet `true`.
  - Automated contract and rehearsal checks on `93e1f40093`:
    `scripts/runtime/tests/test-check-pod-continuity.sh` (end-to-end `held`
    acceptance and `replaced` → `dev-pod-replaced` receipt refusal),
    `scripts/ci/tests/test-verify-release-tag-receipt.sh`, and
    `scripts/ci/tests/test-check-release-readiness.sh` (21 cases).
  - **Not yet observed:** recreating Dev's standing `acceptance-continuity`
    between deliveries with `scripts/runtime/dev/ensure-continuity-sandbox.sh`
    so `--org-secrets` (`source_selection.secrets.organization == true`) is
    live on Dev; a live Dev rehearsal with a deliberate bootstrap-input change
    showing `promote-dev` failing with `pod-continuity replaced` and the
    release receipt refusing with `dev-pod-replaced` (#6095); a
    credential-profile Sandbox with a durable counter across a delivery; and
    disconnecting the creator's GitHub connection while running (R9, #6093).

## `interrupt-daemon-restart`: an in-place daemon restart is recorded and shown

Issue: #6096.

- **Entry points:** `cw --cloud info`, `cw --cloud ls` and the dashboard.
- **States to exercise:** a custom-image Sandbox whose daemon exits and is
  restarted by its supervisor, while a durable session is open.
- **Driving it:** no command yet (#6096).
- **Proof:** `cw --cloud info` shows a restart, when and why, as for a
  replaced Pod; the session ends `Interrupted` with "the environment daemon
  restarted".
- **Gotchas:** the Pod stays Running, so nothing that watches Pods sees it.
- **Observed:** not yet observed.

## `interrupt-ttl-delete`: the user is warned before a TTL deletes the Sandbox

Issue: #4366.

- **Entry points:** `cw --cloud create --ttl`, `cw --cloud info` and the
  dashboard.
- **States to exercise:** a running Sandbox reaching its deadline; a
  stopped one.
- **Driving it:** `cw --cloud create --name ttl-walk --no-file --ttl 10m`,
  then `cw --cloud info ttl-walk` before the deadline, and `cw --cloud ls`
  after it.
- **Proof:** the deadline shows in `cw --cloud info`; a warning reaches the
  user before it (not built: #4366); afterwards `cw --cloud ls` no longer
  lists `ttl-walk`.
- **Gotchas:** TTL deletes the disk too. It is the only automatic path that
  destroys data.
- **Observed:** not yet observed.

## `interrupt-credit-stop`: the credit stop tells the organization when it stops

Issue: #6108.

- **Entry points:** email, `cw --cloud ls` and the dashboard.
- **States to exercise:** an organization at zero credit through the 24 h
  window, with a running Sandbox and multiple organization members.
- **Driving it:** no command yet to bring a test organization to the stop
  on Dev (#6108).
- **Proof:** at the stop, every enabled member in the organization receives
  the credit-stop email, and both `cw --cloud ls` and the dashboard show the
  Sandbox as `stopped (credit)`.
- **Gotchas:** the low-credit and "stop in 24 hours" emails still go to the
  owner only; the stop email goes to every enabled member once the stop runs.
- **Observed:**
  - Dev, `45813a75ef` (`codewire/deploy` `11d3773357`), 2026-12-16 (#6108,
    #8005): walked with a scratch charging organization (1 enabled owner, 1
    enabled member, 1 disabled member on synthetic SES simulator addresses)
    and running Sandbox `w6108-walk-202130`. Orchestration stopped the Sandbox
    (`stop_reason=credit`), billing recorded `credit_stopped_notice` with 0
    send failures, and both `cw --cloud ls` and the live Dev dashboard (rail,
    list, detail pill, and workspace readiness) showed `stopped (credit)`.
    Cleaned up all scratch objects by exact name/ID.
  - Production: not yet observed.

## `interrupt-suspended`: a suspension says it was a suspension

Issue: #6107.

- **Entry points:** Admin → Account Access (`SuspendAccount` /
  `UnsuspendAccount`), `cw --cloud ls`, `cw --cloud info`, the dashboard
  Sandbox page, and affected-member transactional email.
- **States to exercise:**
  - a running Sandbox in an organization sole-owned by a test account (with a
    second enabled member who has access to the Sandbox) when an administrator
    suspends that account;
  - a running Sandbox created by the test account in a shared organization
    (with an enabled co-owner) when the account is suspended;
  - an attempted start while suspended (refused with `organization_suspended`);
  - `UnsuspendAccount`: the Sandbox stays stopped with `stop_reason = suspended`
    until a member explicitly starts it, which clears `stop_reason`.
- **Driving it:**
  1. Using disposable synthetic accounts (`admin`, `target`, `member`,
     `coowner`), create a sole-owned org (`target` owner, `member` member) with
     a running Sandbox shared with `member`, and a shared org (`target` +
     `coowner` owners) with a running Sandbox created by `target`.
  2. As `admin`, suspend `target` on Admin → Account Access (or
     `AdminService/SuspendAccount`) with a synthetic reason.
  3. Wait one reconciler tick (≤ 30 s) for both Sandboxes to reach `stopped`.
  4. As `member` (and `coowner`), inspect `cw --cloud ls`, `cw --cloud info`,
     the dashboard Sandbox page, and the `sandbox_suspension_notices` outbox /
     delivered email.
  5. As `member`, try `cw --cloud start` in the sole-owned org: refused with
     `organization_suspended`.
  6. As `admin`, unsuspend `target`. Verify both Sandboxes remain `stopped`
     with `StopReason: suspended`.
  7. Start the Sandbox again and verify it reaches `running` with `StopReason`
     cleared, then clean up all synthetic Sandboxes, orgs, and accounts by exact
     name/id.
- **Proof:**
  - `cw --cloud ls` shows `stopped (suspended)`;
  - `cw --cloud info` shows `StopReason: suspended` and
    `Notice:        Stopped because the organization or creator account was suspended. Files are kept.`;
  - the dashboard Sandbox page shows `Stopped … due to account suspension · Files saved`;
  - `sandbox_suspension_notices` records each stopped Sandbox and `codewire-idp`
    delivers an email to enabled affected members (`member` and `coowner`)
    without exposing the administrator's internal suspension reason;
  - `UnsuspendAccount` restarts nothing; a subsequent explicit start succeeds
    and clears `stop_reason`.
- **Gotchas:** walk only with disposable test accounts; never suspend a real
  account.
- **Observed:** not yet observed.

## `interrupt-egress-unavailable`: a network cut is not silent

Issues: #6111, #6110.

- **Entry points:** `cw --cloud info` and the dashboard.
- **States to exercise:** egress unavailable while the platform's egress
  is switched or restarted; DNS unreachable.
- **Driving it:** no command yet (#6111).
- **Proof:** `cw --cloud info` and the dashboard show that egress is
  unavailable, and since when.
- **Gotchas:** a refusal by policy is a different path, with its own
  journey (`refusal-in-environment`).
- **Observed:** not yet observed.

## `interrupt-long-stream`: a stream held for more than an hour stays up

Issue: infra#2986.

- **Entry points:** `cw --cloud shell`, `cw attach` and the dashboard
  terminal.
- **States to exercise:** an idle stream, and one that prints every
  minute, each held for 65 minutes.
- **Driving it:** open `cw --cloud shell NAME`, run a loop that prints the
  time every minute, and leave it for 65 minutes.
- **Proof:** the loop's output runs past the 60-minute mark with no
  reconnect line, or the cap is found and recorded on infra#2986.
- **Gotchas:** idle stop ends a quiet Sandbox first; keep the loop
  printing, or turn idle stop off for the walk.
- **Observed:** not yet observed.

## `interrupt-operation-recovery`: inspect, resume, or cancel an interrupted operation without duplicate Sandboxes

Issue: #9012.

- **Entry points:** `cw --cloud create`, `cw --cloud start`,
  `cw --cloud snapshot create`, `cw --cloud fork`, `cw --cloud resize`, and
  `cw --cloud ops get|ls|resume|cancel` (`codewire.v1.OperationService`).
- **Contract:**
  - `create`, `start`, `snapshot create`, `fork`, and `resize` return a stable
    `operation_id` (`op_…`) backed by `public.orchestration_jobs` (#8840) and
    surface it in CLI text output and `-o json` completion receipts.
  - `cw ops get <op_id> [-o json]`, `cw ops ls [--env ENV]`,
    `cw ops resume <op_id>`, and `cw ops cancel <op_id>` report `state`,
    `last_completed_step`, `current_step`, `last_progress_at`, `disk_state`
    (`intact` | `unchanged` | `partially_written` | `unknown`),
    `safe_next_actions` (e.g. `retry`, `cancel`, `start`), and typed
    step-level `failure_code` / `last_error` (replacing catch-all
    `capture_failed` with step-specific failure codes such as
    `capture_raw_failed`, `quiesce_timeout`, `clearing_failed`,
    `snapshot_keep_failed`, `fork_capture_raw_failed`, `fork_keep_failed`,
    `fork_target_create_failed`, `capture_cancelled`, `fork_cancelled`).
  - `cw ops resume <op_id>` is idempotent: retrying an interrupted step or
    repairing a missing runtime object reuses the existing operation and
    environment identity and never creates a duplicate billable Sandbox.
- **States to exercise:**
  - a disk snapshot or live fork capture interrupted mid-flight;
  - a Sandbox start or create whose client disconnects during startup;
  - resuming a failed or cancelled operation from a second terminal, and
    calling `cw ops resume` twice on the same `operation_id`;
  - cancelling an in-flight operation and verifying surviving workspace disk
    state.
- **Driving it:**
  1. Start a cloud Sandbox create or start (`cw --cloud start ENV -o json`)
     and disconnect the first terminal mid-flight after capturing the
     `operation_id`.
  2. From a second terminal, run `cw --cloud ops ls --env ENV` and
     `cw --cloud ops get <op_id> -o json` to inspect `state`,
     `last_completed_step`, `current_step`, `last_progress_at`, `disk_state`,
     and `safe_next_actions`.
  3. Trigger a snapshot or fork capture, interrupt or cancel it with
     `cw --cloud ops cancel <op_id>`, verify `disk_state` reports `unchanged`
     and `failure_code` names the specific step rather than catch-all
     `capture_failed`.
  4. Resume the interrupted operation with `cw --cloud ops resume <op_id>`
     (and repeat the resume call), then confirm `cw --cloud ls` shows zero
     duplicate Sandboxes created.
- **Proof:**
  - `operation_id` (`op_…`) appears in both text and `-o json` output for
    `create`, `start`, `snapshot create`, `fork`, and `resize`;
  - `cw ops get` and `cw ops ls` accurately report step progress,
    `last_progress_at` (unaffected by lease heartbeats), `disk_state`, and
    `safe_next_actions`;
  - `cw ops resume` is idempotent and creates zero duplicate Sandboxes;
  - `cw ops cancel` leaves the source workspace disk intact/unchanged.
- **Gotchas:** only operations backed by `public.orchestration_jobs` carry an
  `op_…` handle; operations settled synchronously inline without enqueuing a
  background job omit `operation_id`.
- **Observed:** not yet observed.
