# Codewire for UK AISI Inspect AI

A [UK AISI Inspect AI](https://inspect.aisi.org.uk) `SandboxEnvironment`
provider plugin (`inspect-codewire`) backed by [Codewire](https://codewire.sh)
isolated cloud VMs via `libs/sdk-python` (`codewire`).

The package registers the `codewire` sandbox provider via the standard
`inspect_ai` entry point so Inspect discovers it automatically.

## Install

```sh
pip install inspect-codewire
```

Or install from a local checkout of the Codewire repository:

```sh
pip install ./libs/sdk-python ./integrations/inspect
```

## Authentication

```sh
export CODEWIRE_API_KEY="<your-codewire-api-key>"
# Optional: override the default https://codewire.sh control plane
# export CODEWIRE_API_URL="https://codewire.sh"
```

## Quickstart

### CLI

```sh
export CODEWIRE_INSPECT_IMAGE="python:3.12-slim"
inspect eval my_eval.py --sandbox codewire
```

Or pass a YAML/JSON sandbox config file:

```sh
inspect eval my_eval.py --sandbox codewire:codewire-sandbox.yaml
```

### Python task definition

```python
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.solver import generate, use_tools
from inspect_ai.tool import bash
from inspect_ai.util import SandboxEnvironmentSpec

from inspect_codewire import CodewireSandboxConfig


@task
def coding_eval() -> Task:
    return Task(
        dataset=[Sample(input="Create hello.txt and print its contents.")],
        solver=[use_tools([bash()]), generate()],
        sandbox=SandboxEnvironmentSpec(
            type="codewire",
            config=CodewireSandboxConfig.single(
                image="python:3.12-slim",
                network_policy="locked",
                resources={"cpu": 2, "memory_mib": 4096, "disk_gib": 10},
            ),
        ),
    )
```

### Multi-sandbox YAML config

Place a `codewire-sandbox.yaml` file beside your task (auto-discovered by
`config_files()`), or reference it explicitly:

```yaml
services:
  default:
    image: "{image}"
    working_directory: /workspace
    network_policy: locked
    resources:
      cpu: 2
      memory_mib: 4096
  helper:
    snapshot: snap_eval_base
    working_directory: /srv
```

Placeholders like `{image}` are interpolated from each sample's `metadata` dict.

### Environment variable defaults

- `CODEWIRE_INSPECT_IMAGE` — default container image
- `CODEWIRE_INSPECT_PRESET` / `CODEWIRE_INSPECT_PRESET_ID` — default Codewire preset
- `CODEWIRE_INSPECT_SNAPSHOT` — start from a Codewire live snapshot
- `CODEWIRE_INSPECT_NETWORK_POLICY` — Codewire egress policy (for example `locked`, `web`, `open`, or a custom allowlist)
- `CODEWIRE_INSPECT_ISOLATION_TIER` — isolation tier override
- `CODEWIRE_INSPECT_TIMEOUT` — sandbox TTL in seconds
- `CODEWIRE_INSPECT_WAIT_TIMEOUT` — readiness wait timeout in seconds (default `300`)
- `CODEWIRE_INSPECT_CONCURRENCY` — default concurrent samples (default `16`)

### Cleanup

Samples automatically delete their Codewire sandboxes in `sample_cleanup()`. To
clean up orphaned sandboxes manually:

```sh
inspect sandbox cleanup codewire
inspect sandbox cleanup codewire <sandbox-id>
```

## Development

Run the mocked unit and conformance test suite offline with standard library `unittest`:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=integrations/inspect \
  python3 -B -m unittest discover -s integrations/inspect/tests -v
```

Run the live conformance suite against `https://codewire.sh`:

```sh
export CODEWIRE_INSPECT_LIVE_TEST=1
export CODEWIRE_API_KEY="<your-codewire-api-key>"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=libs/sdk-python:integrations/inspect \
  python3 -B -m unittest integrations/inspect/tests/test_live_inspect_provider.py -v
```
