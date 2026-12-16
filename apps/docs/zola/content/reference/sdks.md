---
title: SDKs
description: Install the Go, Python, TypeScript, and Rust SDKs, configure API keys or user tokens, attach personal profiles, and run tested examples.
updated: 2026-12-16
weight: 11
---

The Codewire SDKs call the same Connect-RPC API as `cw` in Go, Python,
TypeScript, and Rust. Every example below is embedded directly from the
runnable programs in this repository that CI builds and runs.

## Install

{% tabs(labels=["Go", "Python", "TypeScript", "Rust"]) %}

Module `codewire.sh/sdk-go` (requires Go 1.27.3 or later):

```sh
go get codewire.sh/sdk-go@v0.1.0
```

```text
go: downloading codewire.sh/sdk-go v0.1.0
go: downloading connectrpc.com/connect v1.18.1
go: downloading google.golang.org/protobuf v1.36.11
go: downloading github.com/codewiresh/codewire/libs/gen-go v0.1.0
go: added codewire.sh/sdk-go v0.1.0
go: added connectrpc.com/connect v1.18.1
go: added google.golang.org/protobuf v1.36.11
go: added github.com/codewiresh/codewire/libs/gen-go v0.1.0
```

<!-- tab -->

Package `codewire` on PyPI (requires Python 3.10 or later):

```sh
pip install codewire
```

```text
Collecting codewire
  Downloading codewire-0.3.0-py3-none-any.whl.metadata (4.4 kB)
Collecting connectrpc<0.12,>=0.11.1 (from codewire)
  Downloading connectrpc-0.11.1-py3-none-any.whl.metadata (7.1 kB)
Collecting protobuf<8,>=6.30.2 (from codewire)
  Downloading protobuf-7.37.0-cp310-abi3-manylinux2014_x86_64.whl.metadata (587 bytes)
Collecting protobuf-py==0.1.1 (from connectrpc<0.12,>=0.11.1->codewire)
  Downloading protobuf_py-0.1.1-py3-none-any.whl.metadata (11 kB)
Collecting pyqwest>=0.5.1 (from connectrpc<0.12,>=0.11.1->codewire)
  Downloading pyqwest-0.15.0-cp314-cp314-manylinux_2_28_x86_64.whl.metadata (3.1 kB)
Collecting protobuf-py-ext==0.1.1 (from protobuf-py==0.1.1->connectrpc<0.12,>=0.11.1->codewire)
  Downloading protobuf_py_ext-0.1.1-cp314-cp314-manylinux_2_17_x86_64.manylinux2014_x86_64.whl.metadata (482 bytes)
Collecting opentelemetry-api>=1.39.1 (from pyqwest>=0.5.1->connectrpc<0.12,>=0.11.1->codewire)
  Downloading opentelemetry_api-1.46.1-py3-none-any.whl.metadata (1.5 kB)
Collecting typing-extensions>=4.5.0 (from opentelemetry-api>=1.39.1->pyqwest>=0.5.1->connectrpc<0.12,>=0.11.1->codewire)
  Downloading typing_extensions-4.16.0-py3-none-any.whl.metadata (3.3 kB)
Downloading codewire-0.3.0-py3-none-any.whl (367 kB)
Downloading connectrpc-0.11.1-py3-none-any.whl (64 kB)
Downloading protobuf_py-0.1.1-py3-none-any.whl (181 kB)
Downloading protobuf_py_ext-0.1.1-cp314-cp314-manylinux_2_17_x86_64.manylinux2014_x86_64.whl (325 kB)
Downloading protobuf-7.37.0-cp310-abi3-manylinux2014_x86_64.whl (360 kB)
Downloading pyqwest-0.15.0-cp314-cp314-manylinux_2_28_x86_64.whl (5.7 MB)
Downloading opentelemetry_api-1.46.1-py3-none-any.whl (65 kB)
Downloading typing_extensions-4.16.0-py3-none-any.whl (45 kB)
Installing collected packages: typing-extensions, protobuf-py-ext, protobuf, protobuf-py, opentelemetry-api, pyqwest, connectrpc, codewire
Successfully installed codewire-0.3.0 connectrpc-0.11.1 opentelemetry-api-1.46.1 protobuf-7.37.0 protobuf-py-0.1.1 protobuf-py-ext-0.1.1 pyqwest-0.15.0 typing-extensions-4.16.0
```

<!-- tab -->

Package `@codewire/sdk` on npm (requires Node 22 or later):

```sh
npm install @codewire/sdk
```

```text
added 5 packages in 1s
```

<!-- tab -->

Crate `codewire` (`crates/codewire` in the repository workspace):

```sh
cargo run -p codewire --example quickstart
```

{% end %}

## Authentication and configuration

Every SDK authenticates in one of two ways:

- **An organization API key** (`CODEWIRE_API_KEY`): acts in its one
  organization for CI and automation. An API key cannot attach personal
  profiles. Create one with `cw api-keys create`; see
  [API keys](@/organizations/api-keys.md).
- **A user token** (`CODEWIRE_JWT_TOKEN`): acts as you in a named
  organization, so your program can attach your personal profiles. Issue one
  from your `cw login` sign-in with
  [`cw auth token`](@/reference/cli/organizations.md#cw-auth-token):

```sh
export CODEWIRE_JWT_TOKEN=$(cw auth token --expires 30)
export CODEWIRE_ORGANIZATION_ID=…   # from cw org list
```

Each setting is resolved in this order, highest first:

1. Code (client options).
2. The process environment.
3. `.env.local`, then `.env` in the working directory (**Python and TypeScript only**; Go and Rust read no `.env` file).
4. Defaults (`https://codewire.sh`).

| Setting | Environment variable | Go | Python | TypeScript | Rust (`CodewireOptions`) |
| --- | --- | --- | --- | --- | --- |
| API key | `CODEWIRE_API_KEY` | `New(key)` / `WithAPIKey` | `api_key` | `apiKey` | `.api_key(...)` |
| User token | `CODEWIRE_JWT_TOKEN` | `WithJWTToken` | `jwt_token` | `jwtToken` | `.jwt_token(...)` |
| Organization | `CODEWIRE_ORGANIZATION_ID` (alias `CODEWIRE_ORG_ID`) | `WithOrganizationID` | `organization_id` | `organizationId` | `.organization_id(...)` |
| Server | `CODEWIRE_API_URL`, or `CODEWIRE_SERVER_URL` | `WithAPIURL` | `api_url` | `apiUrl` | `.api_url(...)` |

- **Credential unit precedence:** the key or user token comes as a unit from
  the highest source that sets either; within that source, an API key wins over
  a user token. A key or token in a lower source is ignored and reported once
  by variable name, never by value, unless the lower source carries the exact
  same credential kind and value as the chosen source (for example,
  `new Codewire({ apiKey: process.env.CODEWIRE_API_KEY })`).
- **Organization precedence:** the organization comes from the highest source
  at or above the credential's source. Only when none of those sets one does it
  fall back to a lower source, reported once by variable name.
- **Server URL safety:** the server URL is **never** read from a `.env` file.
  One present there is ignored with a warning so a repository file cannot
  redirect your credential elsewhere. Python also accepts `CODEWIRE_BASE_URL`
  and Rust also accepts `CODEWIRE_URL` from the process environment.
- **Fail before sending:** with neither a key nor a user token, or with a user
  token and no organization, every SDK refuses before sending a request
  (TypeScript, Python, and Rust refuse at client construction; Go defers the
  check to each call and returns `codewire.ErrNoCredentials` or
  `codewire.ErrUserTokenWithoutOrganization`).
- **Older option names:** `WithOrgID` and `WithBaseURL` in Go, `org_id` and
  `base_url` in Python, and `orgId` and `baseUrl` in TypeScript still work.

## Attach a personal profile

With a user token in `CODEWIRE_JWT_TOKEN`, every SDK attaches a cloud
[profile](@/secrets/credentials.md) in a single create call. Name the profile
and pass explicit confirmation; the SDK reads the profile's current revision
and pins it automatically. Credentials attached with a user token stay behind
the [credential proxy](@/secrets/credential-proxy.md) as placeholders only,
with no direct delivery of Codex or Claude sign-ins. Calling create with a
profile using an API key, or without explicit confirmation, is refused before any
request is sent.

{% tabs(labels=["Go", "Python", "TypeScript", "Rust"]) %}

```go
client := codewire.New("")
env, err := client.Environments.Create(ctx, codewire.CreateEnvironmentBody{
	ProjectSpec: codewire.ProjectSpec{
		SchemaVersion:    1,
		Image:            "workspace",
		WorkingDirectory: "/workspace",
	},
	Profile:                    "work",
	ConfirmPersonalCredentials: true,
})
```

<!-- tab -->

```python
from codewire import Codewire

with Codewire() as client:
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

<!-- tab -->

```ts
import { Codewire } from "@codewire/sdk";

// client.sandboxes (camelCase) is the primary API; client.environments (snake_case)
// remains available as the low-level / legacy compatibility surface.
const codewire = new Codewire();
const sandbox = await codewire.sandboxes.create({
  image: "workspace",
  workingDirectory: "/workspace",
  profile: "work",
  confirmPersonalCredentials: true,
});
```

<!-- tab -->

```rust
use codewire::{Codewire, CreateEnvironmentRequest, ProjectSpec};

let codewire = Codewire::from_env()?;
let request = CreateEnvironmentRequest {
    project_spec: ProjectSpec {
        schema_version: 1,
        image: "workspace".into(),
        working_directory: "/workspace".into(),
        ..Default::default()
    }
    .into(),
    ..Default::default()
};
let env = codewire
    .create_environment_with_profile(request, "work", true)
    .await?;
```

{% end %}

## Quickstart

Creates an environment from `python:3.12-slim`, waits until it is ready, runs
`python3 --version`, writes and reads back `/workspace/hello.txt`, and deletes
the environment even if a step fails.

{{ sdk_example_tabs(
  labels=["Go", "Python", "TypeScript", "Rust"],
  files=[
    "libs/sdk-examples/quickstart/go/main.go",
    "libs/sdk-examples/quickstart/python/quickstart.py",
    "libs/sdk-examples/quickstart/typescript/quickstart.ts",
    "crates/codewire/examples/quickstart.rs"
  ],
  syntaxes=["go", "python", "typescript", "rust"]
) }}

Set your credentials and run the example from the repository:

```sh
export CODEWIRE_API_KEY=cw_...
export CODEWIRE_ORGANIZATION_ID=...   # from cw org list
```

{% tabs(labels=["Go", "Python", "TypeScript", "Rust"]) %}

```sh
cd libs/sdk-examples/quickstart/go && go run .
```

<!-- tab -->

```sh
python libs/sdk-examples/quickstart/python/quickstart.py
```

<!-- tab -->

```sh
cd libs/sdk-ts && npm ci --install-links && npm run build && cd -
cd libs/sdk-examples/quickstart/typescript && npm ci --install-links && npm start
```

<!-- tab -->

```sh
cargo run -p codewire --example quickstart
```

{% end %}

Observed output against Dev (2026-11-20; each language prints the same lines
with its own environment ID):

```text
created 53609b38-41fc-45e7-a5eb-fe298b4924a8
ready
Python 3.12.13
wrote and read back /workspace/hello.txt
deleted 53609b38-41fc-45e7-a5eb-fe298b4924a8
```

## Run a coding agent

Creates an environment from the Codewire `workspace` image, uploads a small
Python project whose test fails, commits a baseline, runs Claude Code without a
terminal (`claude -p "..." --permission-mode acceptEdits`), prints `git diff`,
checks that the test passes, and deletes the environment whether or not those
steps succeed.

To give Claude Code your provider credentials through the
[credential proxy](@/secrets/credential-proxy.md) without placing raw keys in
the sandbox, authenticate with a personal user token (`cw auth token`) and set
`CODEWIRE_PROFILE` to your profile name or ID. Set `RUN_AGENT_COMMAND` to
substitute another non-interactive command (CI uses a scripted file edit so the
end-to-end flow runs without a provider credential).

{{ sdk_example_tabs(
  labels=["Go", "Python", "TypeScript", "Rust"],
  files=[
    "libs/sdk-examples/run-agent/go/main.go",
    "libs/sdk-examples/run-agent/python/run_agent.py",
    "libs/sdk-examples/run-agent/typescript/run_agent.ts",
    "crates/codewire/examples/run_agent.rs"
  ],
  syntaxes=["go", "python", "typescript", "rust"]
) }}

Run it with your personal user token and credential profile:

```sh
export CODEWIRE_JWT_TOKEN="$(cw auth token --expires 1)"
export CODEWIRE_ORGANIZATION_ID=...   # from cw org list
export CODEWIRE_PROFILE=...           # profile holding your Claude credential
```

{% tabs(labels=["Go", "Python", "TypeScript", "Rust"]) %}

```sh
cd libs/sdk-examples/run-agent/go && go run .
```

<!-- tab -->

```sh
python libs/sdk-examples/run-agent/python/run_agent.py
```

<!-- tab -->

```sh
cd libs/sdk-ts && npm ci --install-links && npm run build && cd -
cd libs/sdk-examples/run-agent/typescript && npm ci --install-links && npm start
```

<!-- tab -->

```sh
cargo run -p codewire --example run_agent
```

{% end %}

With Claude Code, the program prints `created <id>`, `uploaded the project; its test fails`,
`the agent finished`, the `git diff` Claude made to `greeting.py`, `the test passes`,
and `deleted <id>`.

## Durable agent with pi-durable

The runnable [pi-durable](https://www.npmjs.com/package/@earendil-works/pi-durable) TypeScript example (killing and resuming a durable agent turn over `cw --cloud shell --stdio` against the same Codewire environment) now has its own integration guide: see [Pi (pi-durable)](@/integrations/pi-durable.md).
