# codewire-cased

Codewire cloud sandbox provider adapter for [Cased `sandboxes`](https://github.com/cased/sandboxes) (Python + CLI), built on `codewire` (`libs/sdk-python`).

## Installation

```bash
pip install codewire-cased cased-sandboxes
```

Configure Codewire authentication via environment variables:

```bash
export CODEWIRE_API_KEY="cw_..."
# Optional defaults:
export CODEWIRE_CASED_IMAGE="python:3.12-slim"
# or: export CODEWIRE_CASED_PRESET="python"
```

## Usage

### Standalone or with Cased `Manager`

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

### Registering with Cased `sandboxes.Manager`

```python
from sandboxes import Manager
from codewire_cased import CodewireProvider

manager = Manager(providers=[CodewireProvider(preset="python")])
```

## Features & Hardening

- Full async `SandboxProvider` lifecycle (`create_sandbox`, `get_sandbox`, `list_sandboxes`, `find_sandbox`, `get_or_create_sandbox`, `execute_command`, `stream_execution`, `upload_file`, `download_file`, `upload_dir`, `download_dir`, `destroy_sandbox`).
- Codewire-native extras: `snapshot_sandbox()` for hosted disk snapshots and `get_preview_url()` for exposed port preview URLs.
- Partial-initialization cleanup: if post-creation setup fails, the newly created sandbox is deleted and its transport handle closed before re-raising.
- Safe shell/user handling: command arguments are never shell-interpolated; `--user` values are strictly validated and wrapped with `shlex.join`.
- Output & file size caps (`max_output_bytes`, `max_file_bytes`) and symlink/path-traversal guards on upload and download.

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=integrations/cased \
  python3 -B -m unittest discover -s integrations/cased/tests -v
```
