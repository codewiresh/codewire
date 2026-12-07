# Codewire Remote Sandbox Runtime for OpenHands

An [OpenHands](https://github.com/All-Hands-AI/OpenHands) remote sandbox runtime
backend powered by [Codewire](https://codewire.sh) hardware-isolated microVMs
via `libs/sdk-python` (`codewire`).

Run OpenHands coding-agent sessions on Codewire cloud VMs with live suspend /
resume, Cloud Hypervisor snapshots, egress network policies, and exposed preview
URLs instead of local Docker containers.

## Install

```sh
pip install ./libs/sdk-python ./integrations/openhands
```

If you are installing alongside OpenHands in the same environment:

```sh
pip install ./libs/sdk-python "./integrations/openhands[openhands]"
```

## Authentication

Configure your Codewire API key (or sign in via standard Codewire SDK settings):

```sh
export CODEWIRE_API_KEY="<your-codewire-api-key>"
# Optional: override the default https://codewire.sh control plane
# export CODEWIRE_API_URL="https://codewire.sh"
```

## Quickstart

### 1. OpenHands Action Execution Server Mode (default)

In `action_server` mode, `CodewireRuntime` boots a Codewire microVM with an
OpenHands runtime image, launches `openhands.runtime.action_execution_server` as
a durable Codewire background session, passes a per-session `SESSION_API_KEY`
via environment (never CLI arguments), exposes the server port via Codewire
preview URLs, and verifies `/alive` before returning from `connect()`.

```python
import asyncio
from codewire_openhands import CodewireRuntime, register_with_openhands

# Register "codewire" in openhands.runtime.RUNTIME_CLS_MAP when OpenHands is installed.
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

        # Pause (live suspend) and resume cleanly
        await runtime.apause()
        await runtime.aresume()

        # Capture a Codewire snapshot for branching or checkpointing
        snap = await runtime.asnapshot("after-setup")
        print("Snapshot:", snap.id)

asyncio.run(main())
```

### 2. Direct Codewire SDK Bridge Mode (`mode="bridge"`)

In `bridge` mode, `CodewireRuntime` boots any standard Codewire image, preset,
or snapshot (for example `python:3.12-slim`) and executes OpenHands shell and
file actions (`run`, `read`, `write`, `edit`, `list_files`, `copy_to`,
`copy_from`) directly over Codewire's ConnectRPC SDK without requiring an
in-guest OpenHands Python action server.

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

### Branching from a Snapshot

```python
runtime = CodewireRuntime.from_snapshot(
    "snap_01j...",
    sid="branch-attempt-2",
    mode="bridge",
)
```

## Configuration Reference

`CodewireRuntimeConfig.resolve` resolves values in order: explicit keyword
arguments, OpenHands `AppConfig.sandbox` fields, and `CODEWIRE_OPENHANDS_*`
environment variables.

| Environment Variable | Default | Description |
| --- | --- | --- |
| `CODEWIRE_OPENHANDS_MODE` | `action_server` | `action_server` or `bridge` |
| `CODEWIRE_OPENHANDS_IMAGE` | — | Container image to boot in the Codewire microVM |
| `CODEWIRE_OPENHANDS_PRESET` | — | Codewire preset slug (mutually exclusive with `PRESET_ID`) |
| `CODEWIRE_OPENHANDS_PRESET_ID` | — | Codewire preset ID |
| `CODEWIRE_OPENHANDS_SNAPSHOT` | — | Codewire snapshot ID to boot from |
| `CODEWIRE_OPENHANDS_SANDBOX_ID` | — | Existing sandbox ID to attach to |
| `CODEWIRE_OPENHANDS_WORKING_DIR` | `/workspace` | Guest working directory |
| `CODEWIRE_OPENHANDS_PAUSE_MODE` | `suspend` | `suspend` (live VM suspend/resume) or `stop` (stop/start) |
| `CODEWIRE_OPENHANDS_ACTION_SERVER_PORT` | `60000` | In-guest port for `action_execution_server` |
| `CODEWIRE_OPENHANDS_PORT_ACCESS` | `org_members` | Preview URL access (`org_members`, `creator`, or `public`) |
| `CODEWIRE_OPENHANDS_ENABLE_VSCODE` | `false` | Expose VS Code preview port (`vscode_url`) |
| `CODEWIRE_OPENHANDS_VSCODE_PORT` | `60001` | Guest port for VS Code server when enabled |
| `CODEWIRE_OPENHANDS_APP_PORTS` | — | Comma-separated guest ports to expose in `web_hosts` |
| `CODEWIRE_OPENHANDS_NETWORK_POLICY` | — | Codewire egress network policy name (e.g. `locked`) |
| `CODEWIRE_OPENHANDS_ISOLATION_TIER` | — | Codewire isolation tier override |
| `CODEWIRE_OPENHANDS_TIMEOUT` | — | Sandbox TTL in seconds |
| `CODEWIRE_OPENHANDS_WAIT_TIMEOUT` | `300` | Sandbox boot readiness timeout in seconds |
| `CODEWIRE_OPENHANDS_ALIVE_TIMEOUT` | `120` | Action server `/alive` wait timeout in seconds |
| `CODEWIRE_OPENHANDS_KEEP_ALIVE` | `false` | Keep created sandbox running on `close()` |
| `CODEWIRE_OPENHANDS_RESTRICT_PATHS` | `false` | Restrict relative and absolute file paths to `working_directory` |

## Security Defaults

- **Partial-init cleanup**: if port exposure, server launch, or `/alive`
  readiness fails after sandbox creation, the newly created sandbox is deleted
  and transport handles are closed automatically. Attached sandboxes
  (`attach_to_existing=True`) are never deleted on failure or `close()`.
- **No secret leakage**: `SESSION_API_KEY` is passed via process environment
  rather than CLI argv, and `CodewireRuntimeConfig.__repr__` redacts `api_key`.
- **Safe quoting & validation**: plugin names, usernames, env var keys, ports,
  and HTTP(S) URL schemes are validated; all `su` invocations use `shlex.join`.
- **Path & symlink guards**: `copy_to` refuses symlinks escaping `host_src`;
  `copy_from` and `download_dir` skip remote symlinks, refuse traversal entry
  names, and enforce per-file, total-byte, file-count, and depth caps.
- **Output & read caps**: configurable via `CodewireRuntimeLimits` (default
  10 MiB exec output, 10 MiB file read, 16 MiB file write, 100 MiB download).

## Testing

### Offline Unit & Contract Tests (CI)

Runs 100% offline with zero network egress using mocked Codewire SDK and HTTP
transports:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=integrations/openhands \
  python3 -B -m unittest discover -s integrations/openhands/tests -v
```

Or with `pytest`:

```sh
PYTHONPATH=integrations/openhands pytest -v integrations/openhands/tests
```

### Gated Live Sandbox Test Harness

Opt in manually with valid Codewire credentials to run a full coding task
(write -> failing test -> edit -> passing test -> pause/resume -> snapshot ->
archive download -> cleanup) against a live Codewire microVM:

```sh
export CODEWIRE_OPENHANDS_LIVE_TEST=1
export CODEWIRE_API_KEY="<your-codewire-api-key>"
PYTHONPATH=libs/sdk-python:integrations/openhands \
  python3 -B -m unittest integrations/openhands/tests/test_live_openhands_runtime.py -v
```
