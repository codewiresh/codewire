# codewire

The Python SDK for [Codewire](https://codewire.sh): create cloud environments for agents and their humans, run commands in them, move files, and manage presets, secrets, credentials and API keys.

```sh
pip install codewire
```

```python
from codewire import Codewire

# Reads its settings from the environment or a .env file when they are not passed.
client = Codewire()
```

## Stateful code execution

`Sandbox` supports persistent Python and JavaScript/TypeScript code interpreter contexts across calls:

```python
from codewire import Sandbox

with Sandbox.create() as sandbox:
    sandbox.run_code("x = 41")
    result = sandbox.run_code("print('computing')\nx + 1")
    print(result.stdout, result.text)  # "computing\n" "42"

    with sandbox.create_code_context(language="typescript") as ts_ctx:
        ts_exec = sandbox.run_code("const n: number = 21; n * 2", context=ts_ctx)
        print(ts_exec.text)  # "42"

    sandbox.close_code_contexts()
```

## Managed sessions (`sandbox.sessions`)

`Sandbox` exposes `sandbox.sessions` for durable background commands and PTYs with retained output, restart, and live streaming attachment:

```python
from codewire import Sandbox

with Sandbox.create() as sandbox:
    handle = sandbox.sessions.launch(
        ["python3", "-u", "worker.py"],
        cwd="/workspace",
        name="worker",
        end_after_detached_seconds=3600,
    )
    handle.send_input("ping\n")
    page = handle.read_output(offset=0, max_bytes=4096)
    print(page.text, page.output_end_offset)

    # Restart or stop and wait for completion
    handle.restart(expected_launch_generation=handle.session.launch_generation)
    final = handle.wait(timeout=60)
    print(final.state, final.exit_code)
```

## Artifacts (`client.artifacts`)

Publish, list, inspect, share, download (with SHA-256 verification), hand off to a Sandbox, and delete immutable versioned artifacts:

```python
uploaded = client.artifacts.upload(
    "report.md",
    "# Build Report\nAll checks passed.\n",
    title="Build Report",
)
print(uploaded["viewer_url"])

items = client.artifacts.list(limit=20)
detail = client.artifacts.get(uploaded["artifact"]["id"])
client.artifacts.update_visibility(uploaded["artifact"]["id"], "org_members")

downloaded = client.artifacts.download(uploaded["artifact"]["id"])
client.artifacts.send_to_sandbox(
    uploaded["artifact"]["id"],
    sandbox.id,
    destination_path="/workspace/report.md",
)
client.artifacts.delete(uploaded["artifact"]["id"])
```

## Settings

Each setting comes from the client's arguments, then the process environment, then `.env.local` and `.env` in the working directory, then its default:

| Argument | Variable | Default |
| --- | --- | --- |
| `api_key` | `CODEWIRE_API_KEY` | none |
| `jwt_token` | `CODEWIRE_JWT_TOKEN` | none |
| `organization_id` | `CODEWIRE_ORGANIZATION_ID`, or `CODEWIRE_ORG_ID` | none |
| `api_url` | `CODEWIRE_API_URL`, or `CODEWIRE_SERVER_URL`, or `CODEWIRE_BASE_URL` | `https://codewire.sh` |

- Sign in with an API key, or with a user token (`export CODEWIRE_JWT_TOKEN=$(cw auth token --expires 30)`) and an organization. The key or token comes as a unit from the highest source that sets either, and the key wins within it; one in a lower source is ignored, with a warning that names the variable, never its value. So a key in a cloned repository's `.env` can't replace the token your code passes.
- The organization comes from the highest source that sets one, among the key or token's own source and those above it. So one passed in code always wins, and the environment beats `.env`. Only when none of those sets one is it taken from a lower source, with a warning that names the variable, never its value.
- With neither, or with a user token and no organization, `Codewire()` raises `ValueError` before any request and names the variable to set.
- The server is never read from a `.env` file, so a file in a checkout can't send your key elsewhere. One found there is ignored, with a `UserWarning`.
- `org_id` and `base_url` still work as older names of `organization_id` and `api_url`. `CODEWIRE_BASE_URL` is kept for one release; use `CODEWIRE_API_URL`.

## Personal profiles

With a user token in `CODEWIRE_JWT_TOKEN`, pass `profile` and `confirm_personal_credentials=True` to attach a personal profile in one call. The SDK resolves the profile's current revision and pins it automatically; credentials stay behind the proxy as placeholders only. API keys and unconfirmed calls are refused before any request.

```python
env = client.environments.create(
    project_spec={
        "schema_version": 1,
        "image": "workspace",
        "working_directory": "/workspace",
    },
    profile="work",
    confirm_personal_credentials=True,
)
```

On `Sandbox.create` / `client.sandboxes.create`, pass `secrets="my-project"` (or `"my-project/prod"`, or `{"project": ..., "environment": ..., "organization": True}`) with either an API key or a user token to attach application or host-bound secrets.

It needs Python 3.10 or later. The [documentation](https://codewire.sh/docs) covers creating an API key, issuing user tokens, and every client.

MIT licensed. The source is in [codewiresh/codewire](https://github.com/codewiresh/codewire/tree/main/libs/sdk-python).
