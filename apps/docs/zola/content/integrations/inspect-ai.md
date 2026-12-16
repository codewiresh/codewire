---
title: UK AISI Inspect AI
description: Run UK AISI Inspect AI evaluations in hardware-isolated Codewire cloud microVMs with the inspect-codewire SandboxEnvironment plugin.
updated: 2026-12-16
weight: 6
---

`inspect-codewire` runs [UK AISI Inspect AI](https://inspect.aisi.org.uk) safety and capability evaluations inside Codewire cloud microVMs, giving each sample its own Linux kernel instead of a shared-kernel container. The package registers the `codewire` sandbox provider via the standard `inspect_ai` entry point so Inspect discovers it automatically.

## Install

Install from a checkout of [codewiresh/codewire](https://github.com/codewiresh/codewire/tree/main/integrations/inspect):

```sh
pip install ./libs/sdk-python ./integrations/inspect
```

## Authentication

```sh
export CODEWIRE_API_KEY="cw_..."
```

## Quickstart

{% tabs(labels=["CLI", "Python task", "Multi-sandbox YAML"]) %}

```sh
export CODEWIRE_INSPECT_IMAGE="python:3.12-slim"
inspect eval my_eval.py --sandbox codewire
```

Or pass a YAML or JSON sandbox config file:

```sh
inspect eval my_eval.py --sandbox codewire:codewire-sandbox.yaml
```

<!-- tab -->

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

<!-- tab -->

Place a `codewire-sandbox.yaml` file beside your task (auto-discovered by `config_files()`), or reference it explicitly. Placeholders such as `{image}` are interpolated from each sample's `metadata` dict:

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

{% end %}

## Environment variable defaults

| Variable | Meaning |
| --- | --- |
| `CODEWIRE_INSPECT_IMAGE` | Default container image |
| `CODEWIRE_INSPECT_PRESET` / `CODEWIRE_INSPECT_PRESET_ID` | Default Codewire preset |
| `CODEWIRE_INSPECT_SNAPSHOT` | Start from a Codewire disk snapshot |
| `CODEWIRE_INSPECT_NETWORK_POLICY` | Egress policy (`locked`, `web`, `open`, or a custom allowlist) |
| `CODEWIRE_INSPECT_ISOLATION_TIER` | Isolation tier override (`standard` or `confidential`) |
| `CODEWIRE_INSPECT_TIMEOUT` | Sandbox TTL in seconds |
| `CODEWIRE_INSPECT_WAIT_TIMEOUT` | Readiness wait timeout in seconds (default `300`) |
| `CODEWIRE_INSPECT_CONCURRENCY` | Default concurrent samples (default `16`) |

## Cleanup

Samples automatically delete their Codewire sandboxes in `sample_cleanup()`. To remove orphaned sandboxes manually:

```sh
inspect sandbox cleanup codewire
inspect sandbox cleanup codewire <sandbox-id>
```

## Verify locally

Run the offline mocked unit test suite:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=integrations/inspect \
  python3 -B -m unittest discover -s integrations/inspect/tests -v
```
