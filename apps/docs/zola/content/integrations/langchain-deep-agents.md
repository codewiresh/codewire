---
title: LangChain Deep Agents
description: Use langchain-codewire to run LangChain Deep Agents and LangGraph workflows inside hardware-isolated Codewire microVMs with snapshots and egress policies.
updated: 2026-12-14
weight: 1
---

If you are building agents with [LangChain Deep Agents](https://docs.langchain.com/oss/python/deepagents/overview) or LangGraph and need real Linux VM isolation instead of a shared host shell or container, use `langchain-codewire`. `CodewireSandbox` implements Deep Agents' `BaseSandbox` and `SandboxBackendProtocol`, so you can switch to Codewire microVMs, warm snapshots, and egress policies with a one-line backend change.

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

```python
import os
from deepagents import create_deep_agent
from langchain_core.messages import HumanMessage
from langchain_codewire import CodewireSandbox

model = os.environ.get("DEEPAGENTS_MODEL", "anthropic:claude-sonnet-4-5")
image = os.environ.get("CODEWIRE_SANDBOX_IMAGE", "python:3.12-slim")
network_policy = os.environ.get("CODEWIRE_NETWORK_POLICY")

with CodewireSandbox.create(
    image=image,
    network_policy=network_policy,
    labels={"integration": "langchain-codewire", "example": "quickstart"},
) as backend:
    print(f"Created Codewire sandbox: {backend.id}")
    agent = create_deep_agent(model=model, backend=backend)
    result = agent.invoke(
        {
            "messages": [
                HumanMessage(
                    content=(
                        "Create /workspace/hello.py that prints the Python version "
                        "and 'hello from codewire', run it, and report the output."
                    )
                )
            ]
        }
    )
    print(result["messages"][-1].content)
```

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
