---
title: SDKs
description: Install the Go, Python, TypeScript, and Rust SDKs and run tested examples for quickstart, coding agents, and durable pi-durable runs.
updated: 2026-12-06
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
go: added github.com/codewiresh/codewire/libs/gen-go v0.1.0
go: added google.golang.org/protobuf v1.36.11
```

<!-- tab -->

Package `codewire` on PyPI (requires Python 3.10 or later):

```sh
pip install codewire
```

<!-- tab -->

Package `@codewire/sdk` on npm (requires Node 22 or later):

```sh
npm install @codewire/sdk
```

<!-- tab -->

Crate `codewire` (`crates/codewire` in the repository workspace):

```sh
cargo run -p codewire --example quickstart
```

{% end %}

## Authentication and configuration

Every SDK reads the same environment variables:

| Variable | Purpose |
| --- | --- |
| `CODEWIRE_API_KEY` | Organization-scoped API key from `cw api-keys create` (see [API keys](@/organizations/api-keys.md)). |
| `CODEWIRE_JWT_TOKEN` | Personal user token from `cw auth token` after `cw login`. Required to bind a personal credential profile. |
| `CODEWIRE_ORGANIZATION_ID` | Target organization ID from `cw org list` (`CODEWIRE_ORG_ID` is accepted as an alias). |
| `CODEWIRE_API_URL` | Alternate server URL (`CODEWIRE_SERVER_URL` is accepted as a fallback); defaults to `https://codewire.sh`. |

- When both `CODEWIRE_API_KEY` and `CODEWIRE_JWT_TOKEN` are set in the same
  source, the API key wins.
- The Python and TypeScript SDKs also load `.env.local` and `.env` from the
  working directory (process environment wins; `CODEWIRE_API_URL` is never read
  from a `.env` file). The Go and Rust SDKs read only explicit options and the
  process environment.
- Without credentials or an organization ID, every SDK refuses the call before
  sending a request (in Go, `codewire.New("")` defers the check to each call and
  returns `codewire.ErrNoCredentials` or
  `codewire.ErrUserTokenWithoutOrganization`).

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

A [pi-durable](https://www.npmjs.com/package/@earendil-works/pi-durable)
agent (TypeScript) whose tools run inside a Codewire environment through
[pi-env](https://www.npmjs.com/package/@earendil-works/pi-env)'s
`RemoteExecutionEnv` over SSH (`cw --cloud shell --stdio` and
`cw --cloud ssh known-hosts` in an isolated SSH config, leaving
`~/.ssh/config` untouched). The demo kills the host process mid-turn, reopens
the SQLite storage in a fresh process, resumes the turn against the same
environment and `/workspace/notes.txt`, and deletes the environment and local
storage in `finally`.

Requires `cw` on `PATH` (or `CW_BIN` set to its absolute path), OpenSSH 9.6 or
later, and Node 22.19 or later. With `ANTHROPIC_API_KEY` set, the agent calls
Claude (`PI_DURABLE_MODEL`, default `claude-sonnet-5-5`); without it, a
scripted faux model plays the same turn so CI verifies the kill-and-resume path
with no model key.

{{ sdk_example(file="libs/sdk-examples/pi-durable/typescript/durable.ts", syntax="typescript") }}

Run the demo:

```sh
export CODEWIRE_API_KEY=cw_...
export CODEWIRE_ORGANIZATION_ID=...   # from cw org list
cd libs/sdk-ts && npm ci --install-links && npm run build && cd -
cd libs/sdk-examples/pi-durable/typescript && npm ci --install-links && npm start
```

Observed output from the scripted model against Dev (2026-11-20):

```text
created 4ea42578-654c-49aa-a35d-b25066231718 (pi-durable-451c2221)
killed the host process in the middle of the turn
answer: notes.txt says: written before the restart
resumed against the same environment: /workspace/notes.txt is still there
deleted 4ea42578-654c-49aa-a35d-b25066231718
```
