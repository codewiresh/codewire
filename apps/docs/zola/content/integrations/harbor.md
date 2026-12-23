---
title: Harbor (Terminal-Bench)
description: Run Terminal-Bench evaluations and RL rollouts on hardware-isolated Codewire microVMs using the codewire-harbor environment provider.
updated: 2026-12-23
weight: 5
---

`codewire-harbor` runs [Harbor](https://harborframework.com) benchmarks (such as Terminal-Bench) and parallel RL rollouts on Codewire cloud microVMs instead of local Docker containers. Each trial runs in its own hardware-isolated VM with warm pools, disk snapshots, and a `locked` [egress policy](@/secrets/egress.md).

## Install

Install from a checkout of [codewiresh/codewire](https://github.com/codewiresh/codewire/tree/main/integrations/harbor):

```sh
pip install ./libs/sdk-python ./integrations/harbor
```

## Authentication

```sh
export CODEWIRE_API_KEY="cw_..."
```

## Run Terminal-Bench on Codewire

Pass `codewire_harbor:CodewireEnvironment` via Harbor's custom environment import path (`module:ClassName`):

```sh
harbor run \
  -d terminal-bench@2.0 \
  -a claude-code \
  -e codewire_harbor:CodewireEnvironment
```

## Image, preset, and snapshot resolution

`CodewireEnvironment` selects the sandbox source in this order:

1. Explicit constructor overrides (`image`, `preset`, `preset_id`, `snapshot`)
2. Harbor's `task_env_config.docker_image` (from `task.toml`)
3. Environment variable defaults (`CODEWIRE_HARBOR_IMAGE`, `CODEWIRE_HARBOR_PRESET` / `CODEWIRE_HARBOR_PRESET_ID`, or `CODEWIRE_HARBOR_SNAPSHOT`)

## Resource and network mapping

| Harbor `task.toml` field | Codewire `Sandbox.create` parameter |
| --- | --- |
| `docker_image` | `image` |
| `cpus` | `resources["cpu"]` |
| `memory_mb` | `resources["memory_mib"]` |
| `storage_mb` | `resources["disk_gib"]` (rounded up to whole GiB, minimum 10 GiB) |
| `allow_internet = false` or `network_mode = "none"` | `network_policy = "locked"` (override via `CODEWIRE_HARBOR_NO_INTERNET_POLICY`) |

Additional environment variables: `CODEWIRE_HARBOR_WORKING_DIR` (default `/workspace`), `CODEWIRE_HARBOR_NETWORK_POLICY`, `CODEWIRE_HARBOR_ISOLATION_TIER`, `CODEWIRE_HARBOR_TIMEOUT`, `CODEWIRE_HARBOR_WAIT_TIMEOUT` (default `300`), and `CODEWIRE_HARBOR_API_URL`.

## Snapshot once, branch many RL rollouts

```python
from pathlib import Path
from codewire_harbor import CodewireEnvironment

env = CodewireEnvironment(
    environment_dir=Path("./task/environment"),
    environment_name="my-task",
    session_id="rollout-001",
    trial_paths=None,
    task_env_config=None,
    image="python:3.12-slim",
)
await env.start()
snap = await env.snapshot("after-setup")
result = await env.exec("pytest -q")
await env.stop(delete=True)
```

## Verify locally

Run the offline mocked unit test suite:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=integrations/harbor \
  python3 -B -m unittest discover -s integrations/harbor/tests -v
```

## Related

- [Evals & RL](@/use-cases/evals-and-rl.md) for end-to-end eval and RL rollout workflows
- [Benchmarks](@/benchmarks/_index.md) for reproducible Burst-100 TTI and fork harnesses
