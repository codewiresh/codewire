---
title: LangChain Deep Agents
description: Use langchain-codewire to run LangChain Deep Agents and LangGraph workflows inside hardware-isolated Codewire microVMs with snapshots and egress policies.
updated: 2026-12-21
weight: 1
---

`langchain-codewire` runs [LangChain Deep Agents](https://docs.langchain.com/oss/python/deepagents/overview) and LangGraph tools inside Codewire microVMs instead of a shared host shell or container. `CodewireSandbox` implements Deep Agents' `BaseSandbox` and `SandboxBackendProtocol`, giving your agent warm snapshots and egress policies with a one-line backend swap.

## Install

```sh
pip install langchain-codewire
```

Or install from a local checkout of [codewiresh/codewire](https://github.com/codewiresh/codewire/tree/main/integrations/langchain-codewire):

```sh
pip install ./libs/sdk-python ./integrations/langchain-codewire
```

## Authentication

Export your Codewire API key (or a personal user token with `CODEWIRE_ORGANIZATION_ID`; see [SDKs](@/reference/sdks.md#authentication-and-configuration)):

```sh
export CODEWIRE_API_KEY="cw_..."
export ANTHROPIC_API_KEY="..."   # or another model provider supported by LangChain
```

## Runnable quickstart

The checked-in quickstart example (`integrations/langchain-codewire/examples/deep_agent_quickstart.py`) provisions a Codewire microVM, attaches `CodewireSandbox` to `create_deep_agent`, runs a task in `/workspace`, and deletes the sandbox automatically when the `with` block exits:

{{ sdk_example(file="integrations/langchain-codewire/examples/deep_agent_quickstart.py", syntax="python") }}

Run it from the repository:

```sh
python integrations/langchain-codewire/examples/deep_agent_quickstart.py
```

## Wrap an existing `codewire.Sandbox` or attach by ID

Pass an existing `codewire.Sandbox` when you want full control over network policies, labels, or snapshots, or reconnect to a running sandbox with `from_id`:

```python
from codewire import Sandbox
from langchain_codewire import CodewireSandbox

sandbox = Sandbox.create(
    image="workspace",
    network_policy="allow-pypi",
    labels={"team": "agents"},
)
backend = CodewireSandbox(sandbox=sandbox, timeout=300)

res = backend.execute("python3 --version")
print(res.output, res.exit_code)

# Capture a reusable disk snapshot before terminating
snap = backend.snapshot(name="post-setup")
backend.terminate()
```

```python
from langchain_codewire import CodewireSandbox

with CodewireSandbox.from_id("env_123") as backend:
    print(backend.execute("pwd").output)
```

Exiting a `CodewireSandbox.create(...)` context deletes the provisioned sandbox by default (`delete_on_close=True`). Wrapping an existing `Sandbox` or attaching with `from_id(...)` defaults to `delete_on_close=False` so caller-owned sandboxes stay alive until you call `backend.terminate()`.

## Verify locally

Run the offline unit and Deep Agents conformance suites with no network access:

```sh
cd integrations/langchain-codewire
pip install -e ".[test]"
pytest tests/unit_tests
pytest tests/integration_tests/test_standard_sandbox.py -k TestCodewireSandboxConformance
```

To run the live Deep Agents `SandboxIntegrationTests` conformance suite against Codewire:

```sh
export CODEWIRE_LIVE_TEST=1
export CODEWIRE_API_KEY="cw_..."
pytest tests/integration_tests/test_standard_sandbox.py -k TestCodewireSandboxLive
```
