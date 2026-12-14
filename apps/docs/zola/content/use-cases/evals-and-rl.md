---
title: Evals & RL
description: Run high-concurrency coding evaluations and reinforcement-learning rollouts on hardware-isolated Codewire microVMs with snapshots, live forks, checkpoints, and locked egress.
updated: 2026-12-14
weight: 5
---

If you run Terminal-Bench, SWE-bench-style coding evaluations, or parallel RL rollouts, shared-kernel containers force a trade-off between safety and capability: either you block Docker and kernel features inside the task, or you expose the host kernel to untrusted model-generated code. Codewire runs every rollout in its own Cloud Hypervisor KVM microVM with `locked` egress by default, warm disk snapshots, live forks (`cw fork`), and in-place VM checkpoints (`cw checkpoint`).

{% aside(kind="note") %}
**Pieces used:** **Environment** (hosted `standard` microVM per trial) · **Warm snapshot** (pre-built dependencies and repo state) · **Live fork / checkpoint** (`cw fork` and `cw checkpoint`) · **Egress policy** (`locked` or allowlist) · **Harness provider** ([Harbor](@/integrations/harbor.md) or [UK AISI Inspect AI](@/integrations/inspect-ai.md)).
{% end %}

## Pick a harness integration

- **[Harbor (Terminal-Bench)](@/integrations/harbor.md):** pass `-e codewire_harbor:CodewireEnvironment` to `harbor run`. Maps `task.toml` CPU, RAM, disk, and `allow_internet = false` directly to Codewire microVMs and `network_policy = "locked"`, with `await env.snapshot(...)` built in for RL rollouts.
- **[UK AISI Inspect AI](@/integrations/inspect-ai.md):** install `inspect-codewire` and run `inspect eval my_eval.py --sandbox codewire`. Supports single-sandbox Python specs, multi-service `codewire-sandbox.yaml` files with per-sample metadata interpolation, and automatic cleanup in `sample_cleanup()`.
- **Custom eval or RL loops:** drive sandboxes directly from Python, Go, TypeScript, or Rust using the [Codewire SDKs](@/reference/sdks.md).

## Pattern 1: Snapshot once, fan out hundreds of trials

Installing dependencies or compiling a repository inside every trial wastes compute and adds network flakiness. Build the task environment once, capture a [warm snapshot](@/environments/presets.md#warm-builds-with-snapshots), and launch every trial with `--policy locked` so the evaluated model cannot reach the internet or cheat by fetching solutions:

```sh
# Build the base task image once with network access
cw create --cloud --name task-base --image workspace --no-profile --ttl 1h
cw exec --in task-base -- sh -c "git clone https://github.com/org/repo /workspace && cd /workspace && pip install -e '.[test]'"
cw stop task-base
cw --cloud snapshot create task-base --name task-base-v1
cw rm --cloud --yes task-base

# Launch each trial from the snapshot with zero outbound internet
cw create --cloud --name trial-001 --snapshot task-base-v1 --policy locked --no-profile --ttl 30m
```

## Pattern 2: Branch parallel RL rollouts with live forks

When an agent reaches a decision point (for example, after running a database migration or a slow `cargo build`), use [`cw fork`](@/reference/cli/environments.md#cw-fork-cloud) to clone the live VM memory, running processes, and disk into up to 16 independent child sandboxes per call:

```sh
cw --cloud fork rollout-root --count 8 --name-prefix rollout-branch --ttl 30m
```

Each fork gets its own ID, network identity, and writable disk, so 8 candidate trajectories can run in parallel from the exact same live process state without repeating setup.

## Pattern 3: Reset stateful tasks in place with checkpoints

For multi-episode RL or iterative grading against a heavy in-memory service (such as Postgres, Redis, or a language server), save a [VM checkpoint](@/reference/cli/environments.md#cw-checkpoint-cloud-local) once the service is warm and restore it in place between episodes:

```sh
cw --cloud checkpoint save eval-worker --name episode-start
# ... run episode and score ...
cw --cloud checkpoint restore episode-start --env eval-worker --yes
```

## Isolation and grading guarantees

- **Dedicated guest kernel:** untrusted model code can run `docker build`, `pytest`, `strace`, or `sudo` inside its VM without ever touching the host kernel or sibling trials. See [MicroVMs vs containers](@/comparisons/microvms-vs-containers.md).
- **Zero leaked credentials:** create eval sandboxes with `--no-profile` (or omit `profile` in the SDK) and pass `--policy locked` so the guest has neither provider keys nor outbound internet.
- **Deterministic cleanup:** set `--ttl` (`timeout_seconds` in the SDK) on every trial sandbox as a backstop in addition to deleting sandboxes in `finally`, so crashed workers never leave orphaned VMs billing.

## Related

- [Harbor (Terminal-Bench)](@/integrations/harbor.md) and [UK AISI Inspect AI](@/integrations/inspect-ai.md)
- [Benchmarks](@/benchmarks/_index.md) for reproducible Burst-100 TTI and fork harnesses
- [Security model](@/reference/security.md) and [Egress policies](@/secrets/egress.md)
