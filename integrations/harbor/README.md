# Codewire for Harbor (Terminal-Bench)

A [Harbor](https://harborframework.com) remote sandbox environment provider
backed by [Codewire](https://codewire.sh) isolated cloud VMs via
`libs/sdk-python` (`codewire`).

Use it to run high-concurrency Terminal-Bench evaluations and RL rollouts on
Codewire's warm pools, Cloud Hypervisor live snapshots, and egress policies.

## Install

```sh
pip install ./libs/sdk-python ./integrations/harbor
```

## Authentication

Set your Codewire API key (or sign in through standard Codewire SDK settings):

```sh
export CODEWIRE_API_KEY="<your-codewire-api-key>"
# Optional: override the default https://codewire.sh control plane
# export CODEWIRE_API_URL="https://codewire.sh"
```

## Usage with Harbor

Pass the provider via Harbor's custom environment import path
(`module:ClassName`):

```sh
harbor run \
  -d terminal-bench@2.0 \
  -a claude-code \
  -e codewire_harbor:CodewireEnvironment
```

### Selecting an image, preset, or snapshot

`CodewireEnvironment` resolves the sandbox source in this order:

1. Explicit constructor overrides (`image`, `preset`, `preset_id`, `snapshot`)
2. Harbor's `task_env_config.docker_image` (from `task.toml`)
3. Environment variable defaults:
   - `CODEWIRE_HARBOR_IMAGE`
   - `CODEWIRE_HARBOR_PRESET` or `CODEWIRE_HARBOR_PRESET_ID`
   - `CODEWIRE_HARBOR_SNAPSHOT` (start directly from a Codewire live snapshot)

### Resource and network mapping

| Harbor `task.toml` field | Codewire `Sandbox.create` parameter |
| --- | --- |
| `docker_image` | `image` |
| `cpus` | `resources["cpu"]` |
| `memory_mb` | `resources["memory_mib"]` |
| `storage_mb` | `resources["disk_gib"]` (rounded up to whole GiB, minimum 10 GiB) |
| `allow_internet = false` or `network_mode = "none"` | `network_policy = "locked"` (override via `CODEWIRE_HARBOR_NO_INTERNET_POLICY`) |

Additional environment variables:

- `CODEWIRE_HARBOR_WORKING_DIR` — default working directory (default `/workspace`)
- `CODEWIRE_HARBOR_NETWORK_POLICY` — explicit Codewire egress policy name
- `CODEWIRE_HARBOR_ISOLATION_TIER` — isolation tier override
- `CODEWIRE_HARBOR_TIMEOUT` — sandbox TTL in seconds
- `CODEWIRE_HARBOR_WAIT_TIMEOUT` — readiness wait timeout in seconds (default `300`)
- `CODEWIRE_HARBOR_API_URL` — custom Codewire API URL (`https://` or local loopback `http://`)

### Snapshotting for RL rollouts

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

## Development

Run the mocked unit test suite offline with standard library `unittest`:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=integrations/harbor \
  python3 -B -m unittest discover -s integrations/harbor/tests -v
```
