---
title: Cased sandboxes
description: Use codewire-cased to run Cased sandboxes.Manager and CLI workloads on hardware-isolated Codewire cloud microVMs.
updated: 2026-12-14
weight: 8
---

If you route sandbox workloads across providers with [Cased `sandboxes`](https://github.com/cased/sandboxes), `codewire-cased` implements the full async `SandboxProvider` lifecycle on top of Codewire's Python SDK (`codewire`), plus Codewire-native helpers for disk snapshots and preview URLs.

## Install

```sh
pip install codewire-cased cased-sandboxes
```

Or install from a checkout of [codewiresh/codewire](https://github.com/codewiresh/codewire/tree/main/integrations/cased):

```sh
pip install ./libs/sdk-python ./integrations/cased
```

## Authentication

```sh
export CODEWIRE_API_KEY="cw_..."
# Optional defaults:
export CODEWIRE_CASED_IMAGE="python:3.12-slim"
# or: export CODEWIRE_CASED_PRESET="python"
```

## Usage

{% tabs(labels=["Standalone provider", "With Cased Manager"]) %}

```python
import asyncio
from codewire_cased import CodewireProvider, SandboxConfig


async def main() -> None:
    provider = CodewireProvider(image="python:3.12-slim")
    sandbox = await provider.create_sandbox(
        SandboxConfig(
            labels={"env": "dev", "task": "demo"},
            env_vars={"PYTHONUNBUFFERED": "1"},
            timeout_seconds=600,
        )
    )
    try:
        result = await provider.execute_command(
            sandbox.id,
            ["python3", "-c", "print('hello from codewire')"],
        )
        print(result.stdout)
    finally:
        await provider.destroy_sandbox(sandbox.id)
        await provider.close()


asyncio.run(main())
```

<!-- tab -->

```python
from sandboxes import Manager
from codewire_cased import CodewireProvider

manager = Manager(providers=[CodewireProvider(preset="python")])
```

{% end %}

## Capabilities and hardening

- Full async `SandboxProvider` lifecycle (`create_sandbox`, `get_sandbox`, `list_sandboxes`, `find_sandbox`, `get_or_create_sandbox`, `execute_command`, `stream_execution`, `upload_file`, `download_file`, `upload_dir`, `download_dir`, `destroy_sandbox`).
- Codewire-native extras: `snapshot_sandbox()` for hosted disk snapshots and `get_preview_url()` for exposed port preview URLs.
- Automatic cleanup on partial initialization failure, non-interpolated command arguments, output and file byte caps (`max_output_bytes`, `max_file_bytes`), and symlink/path-traversal guards on upload and download.

## Verify locally

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=integrations/cased \
  python3 -B -m unittest discover -s integrations/cased/tests -v
```
