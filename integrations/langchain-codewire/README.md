# langchain-codewire

[Codewire](https://codewire.sh) sandbox backend integration for [LangChain Deep Agents](https://docs.langchain.com/oss/python/deepagents/overview).

`CodewireSandbox` implements Deep Agents' `BaseSandbox` / `SandboxBackendProtocol`, so any LangGraph or Deep Agents workflow can swap in full Codewire VM isolation, snapshots, and egress/credential controls with a one-line backend change.

## Installation

```bash
pip install langchain-codewire
```

## Quickstart

Set `CODEWIRE_API_KEY` (or `CODEWIRE_JWT_TOKEN` with `CODEWIRE_ORGANIZATION_ID`), then pass `CodewireSandbox` as the `backend` to `create_deep_agent`:

```python
from deepagents import create_deep_agent
from langchain_codewire import CodewireSandbox

with CodewireSandbox.create(image="workspace") as backend:
    agent = create_deep_agent(
        model="anthropic:claude-sonnet-4-5",
        backend=backend,
    )
    result = agent.invoke(
        {"messages": [{"role": "user", "content": "Inspect /workspace and run pytest."}]}
    )
```

### Wrapping an existing `codewire.Sandbox`

Just like `DaytonaSandbox(sandbox=...)` and `ModalSandbox(sandbox=...)`, you can wrap an existing `codewire.Sandbox`:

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

# Access Codewire-native features directly
snap = backend.snapshot(name="post-setup")
backend.terminate()
```

### Attaching to an existing sandbox by ID

```python
from langchain_codewire import CodewireSandbox

with CodewireSandbox.from_id("env_123") as backend:
    print(backend.execute("pwd").output)
```

Exiting a `CodewireSandbox.create(...)` context deletes the provisioned sandbox by default (`delete_on_close=True`). Wrapping an existing `Sandbox` or attaching with `from_id(...)` defaults to `delete_on_close=False` so caller-owned sandboxes are not deleted on exit; call `backend.terminate()` to delete the remote sandbox explicitly. (`backend.delete(file_path)` is inherited from `BaseSandbox` and deletes a file path inside the sandbox.)

## Runnable example

```bash
export CODEWIRE_API_KEY=...
export ANTHROPIC_API_KEY=...
python examples/deep_agent_quickstart.py
```

## Testing

```bash
pip install -e ".[test]"
pytest tests/unit_tests
pytest tests/integration_tests/test_standard_sandbox.py -k TestCodewireSandboxConformance
```

To run the LangChain Deep Agents `SandboxIntegrationTests` conformance suite against live `codewire.sh`:

```bash
export CODEWIRE_LIVE_TEST=1
export CODEWIRE_API_KEY=...
pytest tests/integration_tests/test_standard_sandbox.py -k TestCodewireSandboxLive
```

MIT licensed. Source lives in [codewiresh/codewire](https://github.com/codewiresh/codewire/tree/main/integrations/langchain-codewire).
