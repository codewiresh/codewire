# A Production node reboot

Production keeps serving through the loss of any one worker node: Mesh, NATS
and the coordinator stay up, the tailnet's STUN and peer relay stay up, and
sandboxes on other nodes keep their sessions (#3542, #4461). A sandbox that
was on the lost node comes back and tells its user why it restarted (#3772);
until replicated storage (#4670) ships, a hosted disk has one copy on its node
with no backup, so losing the node loses the workspace's disk and the
`node_lost` notice says so plainly (#6106).
This file is how that is proved and what has been seen. It is step 9 of the
[launch walk](launch.md). The format is in [README.md](README.md).

A **drain** (cordon, then evict every Pod under its disruption budget) is the
planned case and comes first. An undrained **reboot** loses the node's Pods
at once and is the harder case. Each is observed separately.

## Where it stands

Updated 2026-12-16.

| ID | What survives | Drain, Production | Reboot, Production |
| --- | --- | --- | --- |
| `reboot-nats` | JetStream quorum and the coordinator's KV buckets | observed 2026-11-13, two workers | not yet observed |
| `reboot-coordinator` | the tailnet coordinator | observed 2026-11-13, two workers | not yet observed |
| `reboot-sessions` | sandboxes and sessions on other nodes | observed 2026-11-13, two workers | not yet observed |
| `reboot-spread` | every multi-replica service still on two or more nodes afterwards | failure observed 2026-11-13; fixed by hand, rule pending | not yet observed |
| `reboot-stun-relay` | STUN and the UDP peer relay | not yet observed (#4461) | not yet observed |
| `reboot-mesh` | the Mesh API and its members' sessions | not yet observed (#3542 step 5) | not yet observed |
| `reboot-restart-notice` | the sandbox on the lost node comes back and says why (and on `node_lost`, that its workspace disk was lost) | not yet observed; Pod deletion (`runtime_replaced`), CLI `Notice:`/`Restarted:`, dashboard banner & list, and stop/start clearing observed on Dev 2026-12-16 (#6104) | not yet observed |
| `reboot-sandbox-policy` | Sandbox Pods carry `priorityClassName: codewire-sandbox`, `PodDisruptionBudget/cw-sandbox-workspaces` blocks raw voluntary eviction of claimed Sandboxes, and planned drains go through `PrepareNodeMaintenance` | not yet observed (#6097) | not yet observed |

## Before any of these

- A drain or reboot of a Production node needs the owner's yes for that
  action, or a recorded approval that names it. The owner approved the drain
  of each worker for acceptance on #3542 (2026-11-12).
- The operator steps (cordon, drain, uncordon, the post-drain spread check
  and rebalance) are in infra's Production worker drain runbook (infra#2525).
  Never relax a disruption budget, and never drain a second worker before the
  first is back and NATS reads three of three.
- Rehearsal on Dev proves nothing here: Dev runs one NATS server and one Mesh
  replica on purpose (#3542).
- The checks below run as the Production smoke identity:
  `scripts/runtime/prod/with-prod-smoke-auth.sh -- COMMAND`. It may create,
  inspect and remove only its own environments.

## `reboot-nats`: JetStream keeps quorum

- **Entry points:** none for a user. The coordinator is NATS's only client;
  `cw shell`, `cw run` and DERP admission depend on it.
- **States to exercise:** each worker drained in turn, so each NATS server is
  the one away once; the stream leader on the drained node; the node back and
  its server caught up.
- **Driving it:** read each server's JetStream state through the API
  server's pod proxy, before, while drained, and after:

  ```sh
  kubectl get --raw "/api/v1/namespaces/prod/pods/nats-0:8222/proxy/jsz?accounts=true&streams=true&config=true"
  ```

  (and `nats-1`, `nats-2`). A server reports only the streams it holds.
- **Proof:** in every sample both streams, `KV_coordinator-nodes` and
  `KV_coordinator-node-keys`, have a leader, `config.num_replicas` is 3, and
  the leader reports its followers `current`, except the one whose server is
  away. After the uncordon all three are current again.
- **Gotchas:**
  - Each NATS server sits on its own node (infra#2523). A drain leaves that
    node's server Pending until the node returns, so NATS runs two of three
    meanwhile. That is expected.
  - A stream at one replica goes offline with its server. Both streams were
    moved to three replicas in place first (#4374, deploy#243).
- **Observed:**
  - Production, 2026-11-13, v0.4.17: drains of a small worker and of a
    second worker. Every sample had a leader for both streams at R3;
    the leader handed over at the cordon, before the eviction; three of three
    again 30 s and 70 s after uncordon. Evidence: #3542, "Acceptance drains".
  - A reboot: not yet observed.

## `reboot-coordinator`: the coordinator keeps serving

- **Entry points:** every tailnet attach (`cw shell`, `cw run`, `cw attach`)
  and DERP admission.
- **States to exercise:** a drain of the node holding one of its two
  replicas.
- **Driving it:** `kubectl -n prod get pods -l
  app.kubernetes.io/component=coordinator -o wide` before, while drained and
  after; the smoke session below runs while drained.
- **Proof:** one replica keeps running throughout, restart count 0, and no
  NATS KV setup failure in its log.
- **Gotchas:** its two replicas never share a node (required anti-affinity,
  deploy#243), so while a node is drained the evicted replica can stay
  Pending. Its disruption budget allows that one.
- **Observed:** Production, 2026-11-13, v0.4.17: both drains, 0 restarts; one
  replica Pending during the second (#3542).

## `reboot-sessions`: sandboxes elsewhere keep working

- **Entry points:** `cw create`, `cw --cloud run`, `cw network nodes`.
- **States to exercise:** a new environment with a Mesh network created while
  a node is drained; a session opened in it.
- **Driving it:** before, while drained and after, as the smoke identity:

  ```sh
  cw network create --cloud --org ORG --no-use NET
  cw --cloud create --no-file --name ENV --image workspace --ttl 1h --network NET --yes
  cw --cloud run --in ENV -- sh -c 'echo ok'
  cw network nodes --cloud --org ORG --network NET
  cw --cloud rm ENV --yes
  cw network delete --cloud --org ORG --yes NET
  ```

- **Proof:** `cw --cloud run` prints `ok` and its path line ("via direct
  UDP", "via DERP"), and the environment's node is `reported online`.
- **Gotchas:** a workstation firewall that blocks `cw`'s direct UDP makes
  every session take DERP, before and after alike; compare against a
  baseline taken first.
- **Observed:** Production, 2026-11-13, v0.4.17: before, during and after
  both drains. Create in 3–8 s, session in 2–5 s, node online every time; via
  direct UDP during the second drain (#3542).

## `reboot-spread`: nothing ends up on one node

- **Entry points:** none for a user; it decides whether the *next* node's
  loss takes a service down.
- **States to exercise:** after each drain's uncordon.
- **Driving it:** the post-drain spread check in infra's drain runbook
  (infra#2525) lists every multi-replica Deployment whose replicas share one
  node.
- **Proof:** the list is empty.
- **Gotchas:** Pods evicted in a drain stay where they land. A Deployment
  without a required per-node rule can end with every replica on the one
  node that stayed schedulable, and an uncordon doesn't move it back.
- **Observed:**
  - Production, 2026-11-13: **failure.** After the two drains, 15
    Deployments (among them the dashboard, the IdP, DERP, Temporal and
    Kyverno's admission controllers) had every replica on one node. They
    were restarted one at a time and the list is now empty (#3542,
    "Rebalance after the drains").
  - The per-node rules that stop it recurring: deploy#246 (codewire services
    and Temporal) and infra#2525 (Kyverno, k8up, the storage operator). Not
    yet observed through a drain.

## `reboot-stun-relay`: STUN and the peer relay stay up

- **Entry points:** every tailnet connection: a client learns its public
  endpoint over STUN, and peers that can't reach each other directly use the
  UDP relay.
- **States to exercise:** the node that runs STUN and the relay drained; a
  pair of peers that needs the relay.
- **Driving it:** no command yet that forces a relayed path (#4461).
- **Proof:** STUN answers and a relayed pair moves to another relay within
  one discovery cycle (design for #3542, section 13, probes 7 and 8).
- **Gotchas:** STUN and the relay each run as one replica on one node today
  (#4461), so a drain of that node takes both down.
- **Observed:** not yet observed. During the second drain on 2026-11-13 both
  were down and a session still connected over direct UDP, which a sandbox's
  fixed direct address allows without either. A pair that needs the relay
  wasn't tested.

## `reboot-mesh`: Mesh keeps serving

- **Entry points:** `cw network` commands; every Mesh member's session.
- **States to exercise:** the node running Mesh drained; members on other
  nodes reaching each other meanwhile.
- **Driving it:** on Dev, Mesh runs two replicas that share their live registry
  through NATS (#3542), so drain the node of one of them. Production runs one
  replica until #3542's step 5c, so draining its node there takes Mesh down
  until the replacement pod is ready on another node.
- **Proof:** `cw network list` answers and two members on other nodes keep
  reaching each other throughout, and each replica's
  `codewire_mesh_registry_shared` reads 1 before and after. A
  `cw network connect` probe run once a second from inside one of them
  never fails with "has not joined its Mesh network" while its node moves to
  the other replica: the connect waits for the node instead (#5516).
- **Gotchas:** the node that holds Mesh has not been drained for this reason.
  Mesh's readiness never waits for NATS, so a replica that can't reach its
  shared registry still reads Ready. Its signal is
  `codewire_mesh_registry_shared 0` and the warning "Mesh can't reach its
  shared registry yet", logged at the default level (#5515).
- **Observed:** not yet observed.

## `reboot-restart-notice`: the sandbox on that node says why it restarted

- **Entry points:** `cw info` (its `Notice:` line), `cw info --output json`
  (`error_code` and `error_reason`), and the dashboard: the Sandbox's page
  and the Sandbox list (#3772).
- **States to exercise:**
  - while the sandbox comes back: `starting`, code `sandbox_replacing`;
  - back and running: `running`, code `sandbox_restarted`;
  - the next stop or start, which clears the notice (#3786, #4340);
  - an SSH session and a preview held open across the loss.
- **Driving it:** before the node goes away, start a long-running session in
  a sandbox on it. While the node is away and after it returns:

  ```sh
  cw ls
  cw info SANDBOX
  cw info SANDBOX --output json
  ```

  and open the Sandbox's page in the dashboard.
  - While the sandbox comes back, `cw info` shows `State: starting` and a
    `Notice:` that its runtime is being replaced, that its files are safe
    and that running processes were lost. The dashboard shows the same text
    in a banner across the top of the terminal column, with the startup line
    below it.
  - Once it is back after a drain or Pod replacement (`runtime_replaced`),
    `cw info` shows `State: running` and `Notice: Restarted at HH:MM UTC after
    its runtime was replaced. Running processes were lost.` The dashboard shows
    that text in a banner the user can dismiss above the terminal, and the
    Sandbox list shows it under the sandbox's name.
  - Once it is back after a node loss (`node_lost`, #6106), `cw info` shows
    `Notice: Restarted at HH:MM UTC after the machine it ran on stopped
    responding. Its workspace disk and running processes were lost.`,
    `Restarted:` says the workspace disk and running programs were lost
    (never "Files are safe"), `cw ls` says the same under the table, the
    dashboard shows the `Notice` text, and the owner email says the workspace
    disk and running programs were lost.
- **Proof:** the sandbox returns to `running`, and `cw info` and the
  dashboard both say that it restarted, at the time it came back, and what was
  lost (`runtime_replaced`: running processes were lost; `node_lost`: its
  workspace disk and running processes were lost). The codes are
  `sandbox_replacing`, then `sandbox_restarted`.
- **Gotchas:**
  - Deleting a running sandbox's Pod on Dev stands in for its node going
    away. It replaces one sandbox's runtime; the node and every other
    sandbox stay up, so it is not a drain or a reboot.
  - `scripts/runtime/dev/prove-dev-vm-death-recovery.sh` kills one
    sandbox's VM and proves recovery by a new guest boot ID and Pod UID. The
    node stays up there too.
  - A dismissed banner stays hidden in that browser until its text changes,
    so a later restart shows again. Read a fresh restart in a fresh tab.
- **Observed:**
  - Kind, 2026-10-31: a sandbox's container was stopped by hand and the
    CLI's wording for an unexpected stop was read through recovery (#3772,
    #3786). That is neither a node loss nor a real kill.
  - Dev, 2026-11-12, at `37fad5f88`: a sandbox whose Pod was deleted while
    it ran stayed `running` and showed no notice. #4376 fixed that.
  - Dev, 2026-11-13, at `1c99c3a6b` (#4340 and #4376): the Pod of a running
    standard sandbox was deleted. `cw info --output json` reported
    `starting` with code `sandbox_replacing` after 5.9 s, and `running`
    with code `sandbox_restarted` and the reason "Restarted at 09:02 UTC
    after its runtime was replaced. Running processes were lost." after
    14.1 s. The walk read the JSON fields; the printed `Notice:` lines are
    not yet observed with a released `cw`. The open session ended with "the
    session attachment ended unexpectedly" (#4342).
  - Dev, 2026-12-16, Dev source `b2e327aba5` (orchestration `sha256:d4bef12737ef`,
    dashboard `sha256:dbb145da244c`), `cw` v0.4.80, headless Chromium at
    `1440×900` as `personal-walk` on a disposable `standard` sandbox
    (`cw-6104-walk-20261216`, `79f244bd-5e2a-4787-8449-785d0ef7f862`, removed
    afterwards; #6104, #7711):
    - Deleting the running sandbox's direct warm-Pod
      (`d1763563-8e76-4297-b6cc-dabfdb482be1`) transitioned
      `cw info --output json` through `state=starting`,
      `error_code=sandbox_replacing` (`+2 s`..`+12 s`) to `state=running`,
      `error_code=sandbox_restarted` at `+14 s` on a replacement Pod UID
      (`faeb3806-009b-456b-bcbf-5d6e94266684`).
    - Printed `cw info` showed both `Restarted: ... on its own: its runtime
      was replaced. Files are safe; programs that were running stopped.` and
      `Notice: Restarted at 08:17 UTC after its runtime was replaced. Running
      processes were lost.`.
    - In the dashboard (`0` CSP errors), both the Sandbox list and the Sandbox
      detail page displayed `"Restarted at 08:17 UTC after its runtime was
      replaced. Running processes were lost."`, and clicking `Dismiss` hid the
      banner.
    - Running `cw stop` followed by `cw start` cleared `error_code` and
      `error_reason` to `null` and removed both `Restarted:` and `Notice:` from
      `cw info`.
    - Real worker-node loss (`NodeLost` → `node_lost`, including the #6106
      workspace-disk-lost notice wording across `error_reason`, `cw info`,
      `cw ls`, dashboard, and owner email) and R16 readiness-timeout recovery
      remain covered by unit and PostgreSQL database tests (not yet observed
      via a real cluster node reboot on Dev).
  - Production: not yet observed. The drains of 2026-11-13 did not record
    what a sandbox on the drained node showed.

## `reboot-sandbox-policy`: Sandbox Pods carry a disruption budget and priority class, and planned drains use node maintenance

- **Entry points:** `kubectl get priorityclass codewire-sandbox`,
  `kubectl -n <sandbox-ns> get pdb cw-sandbox-workspaces`,
  `kubectl -n <sandbox-ns> get pod <sandbox-pod> -o jsonpath='{.spec.priorityClassName}'`,
  and a planned node drain through `upgrade-node` / `AdminService.PrepareNodeMaintenance` (#6097).
- **States to exercise:** a running claimed Sandbox Pod on a runtime node, an
  unclaimed warm-pool Pod, a dry-run or raw eviction attempt against the
  claimed Sandbox Pod, and a planned node drain through `PrepareNodeMaintenance`
  with advance owner notice and clean evacuation/hibernation of disk-backed
  Sandboxes.
- **Driving it:**
  - Verify `PriorityClass/codewire-sandbox` (`value: 100000`,
    `preemptionPolicy: Never`, `globalDefault: false`) and
    `PodDisruptionBudget/cw-sandbox-workspaces` (`maxUnavailable: 0`, selecting
    `codewire.sh/type=workspace` with `codewire.sh/environment-id` `Exists`)
    exist in the cluster.
  - Verify a running Sandbox Pod renders `spec.priorityClassName: codewire-sandbox`
    and that `cw-sandbox-workspaces` matches it while excluding unclaimed
    warm-pool Pods.
  - Run a planned drain on Dev through the node-maintenance flow: affected
    owners receive advance notice before the drain starts, disk-backed
    Sandboxes are evacuated or cleanly hibernated instead of evicted, and the
    subsequent drain completes cleanly.
- **Proof:** claimed Sandbox Pods are protected by `cw-sandbox-workspaces` and
  `codewire-sandbox`, raw voluntary eviction is blocked by the PDB, and a
  planned drain via `PrepareNodeMaintenance` notifies affected users ahead of
  time and stops/evacuates disk-backed Sandboxes cleanly.
- **Observed:**
  - Dev: not yet observed (#6097).
  - Production: not yet observed (#6097).
