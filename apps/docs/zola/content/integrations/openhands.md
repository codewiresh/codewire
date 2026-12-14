---
title: OpenHands
description: Run OpenHands coding-agent sessions on Codewire hardware-isolated microVMs with live suspend/resume, snapshots, egress policies, and preview URLs.
updated: 2026-12-14
weight: 3
---

If you run [OpenHands](https://github.com/All-Hands-AI/OpenHands) coding-agent sessions and want hardware-isolated cloud microVMs instead of local Docker containers, `codewire-openhands` provides a `CodewireRuntime` backend with live suspend/resume, snapshots, [egress policies](@/secrets/egress.md), and [preview URLs](@/access/ports.md).

## Install

Install from a checkout of [codewiresh/codewire](https://github.com/codewiresh/codewire/tree/main/integrations/openhands):

```sh
pip install ./libs/sdk-python ./integrations/openhands
```

To install alongside OpenHands in the same environment:

```sh
pip install ./libs/sdk-python "./integrations/openhands[openhands]"
```

## Authentication

```sh
export CODEWIRE_API_KEY="cw_..."
```

## Choose a runtime mode

`CodewireRuntime` supports two modes:

{% tabs(labels=["Action server mode (default)", "Direct SDK bridge mode"]) %}

In `action_server` mode, `CodewireRuntime` boots an OpenHands runtime image inside a Codewire microVM, starts `openhands.runtime.action_execution_server` in a durable background session, passes a per-session `SESSION_API_KEY` via environment variables (never CLI arguments), exposes the server port via a Codewire preview URL, and verifies `/alive` before returning from `connect()`:

```python
import asyncio
from codewire_openhands import CodewireRuntime, register_with_openhands

register_with_openhands()

async def main() -> None:
    runtime = CodewireRuntime(
        sid="issue-42",
        mode="action_server",
        image="docker.all-hands.dev/all-hands-ai/runtime:0.39-nikolaik",
        plugins=["agent_skills", "jupyter"],
        enable_vscode=True,
        app_ports=[3000],
        network_policy="locked",
        timeout=3600,
    )
    async with runtime:
        print("Action server URL:", runtime.api_url)
        print("VS Code URL:", runtime.vscode_url)
        print("Web hosts:", runtime.web_hosts)

        # Live suspend and resume
        await runtime.apause()
        await runtime.aresume()

        # Snapshot for branching or checkpointing
        snap = await runtime.asnapshot("after-setup")
        print("Snapshot:", snap.id)

asyncio.run(main())
```

<!-- tab -->

In `bridge` mode, `CodewireRuntime` boots any standard Codewire image, preset, or snapshot (such as `python:3.12-slim`) and runs OpenHands shell and file actions (`run`, `read`, `write`, `edit`, `list_files`, `copy_to`, `copy_from`) directly over Codewire's ConnectRPC SDK without requiring an in-guest OpenHands action server:

```python
import asyncio
from codewire_openhands import CodewireRuntime
from codewire_openhands._compat import CmdRunAction, FileEditAction, FileWriteAction

async def main() -> None:
    async with CodewireRuntime(
        sid="quick-fix",
        mode="bridge",
        image="python:3.12-slim",
        restrict_paths_to_workspace=True,
    ) as runtime:
        runtime.write(FileWriteAction(path="app.py", content="def add(a, b):\n    return a - b\n"))
        runtime.edit(
            FileEditAction(
                path="app.py",
                command="str_replace",
                old_str="return a - b",
                new_str="return a + b",
            )
        )
        obs = runtime.run(CmdRunAction(command="python3 -c 'import app; assert app.add(2, 3) == 5'"))
        print("Exit code:", obs.exit_code)

asyncio.run(main())
```

{% end %}

## Branch from a snapshot

Boot new attempts directly from a saved snapshot:

```python
runtime = CodewireRuntime.from_snapshot(
    "snap_01j...",
    sid="branch-attempt-2",
    mode="bridge",
)
```

## Key configuration variables

`CodewireRuntimeConfig.resolve` resolves explicit keyword arguments first, then OpenHands `AppConfig.sandbox` fields, then `CODEWIRE_OPENHANDS_*` environment variables:

| Environment variable | Default | Description |
| --- | --- | --- |
| `CODEWIRE_OPENHANDS_MODE` | `action_server` | `action_server` or `bridge` |
| `CODEWIRE_OPENHANDS_IMAGE` | — | Container image to boot in the microVM |
| `CODEWIRE_OPENHANDS_PRESET` | — | Codewire preset slug |
| `CODEWIRE_OPENHANDS_SNAPSHOT` | — | Codewire snapshot ID to boot from |
| `CODEWIRE_OPENHANDS_PAUSE_MODE` | `suspend` | `suspend` (live VM suspend/resume) or `stop` |
| `CODEWIRE_OPENHANDS_PORT_ACCESS` | `org_members` | Preview URL access (`org_members`, `creator`, or `public`) |
| `CODEWIRE_OPENHANDS_NETWORK_POLICY` | — | Codewire egress policy (for example `locked`) |
| `CODEWIRE_OPENHANDS_RESTRICT_PATHS` | `false` | Restrict file paths to `working_directory` |

## Verify locally

Run the offline unit and contract test suite:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=integrations/openhands \
  python3 -B -m unittest discover -s integrations/openhands/tests -v
```

Run the gated live test against a real Codewire microVM:

```sh
export CODEWIRE_OPENHANDS_LIVE_TEST=1
export CODEWIRE_API_KEY="cw_..."
PYTHONPATH=libs/sdk-python:integrations/openhands \
  python3 -B -m unittest integrations/openhands/tests/test_live_openhands_runtime.py -v
```
