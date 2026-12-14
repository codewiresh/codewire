---
title: Pi (pi-durable)
description: Run a durable TypeScript agent with pi-durable and pi-env whose tools execute inside a Codewire microVM over SSH and survive host process restarts.
updated: 2026-12-14
weight: 4
---

If you want a TypeScript agent whose host process can crash or restart mid-turn without losing its workspace or conversation state, pair [pi-durable](https://www.npmjs.com/package/@earendil-works/pi-durable) with a Codewire environment. Tools run inside the Codewire microVM through [pi-env](https://www.npmjs.com/package/@earendil-works/pi-env)'s `RemoteExecutionEnv` over SSH (`cw --cloud shell --stdio` and `cw --cloud ssh known-hosts` in an isolated SSH config, leaving `~/.ssh/config` untouched).

## Prerequisites

- `cw` [installed](@/install.md) on `PATH` (or `CW_BIN` set to its absolute path)
- OpenSSH 9.6 or later
- Node.js 22.19 or later
- A Codewire API key (`CODEWIRE_API_KEY` and `CODEWIRE_ORGANIZATION_ID`)

## Checked-in runnable example

The canonical example below creates a Codewire environment, starts a `pi-durable` agent backed by SQLite, kills the host process mid-turn, reopens the SQLite store in a fresh process, resumes the turn against the same environment and `/workspace/notes.txt`, and deletes the environment and local storage in `finally`.

With `ANTHROPIC_API_KEY` set, the agent calls Claude (`PI_DURABLE_MODEL`, default `claude-sonnet-5-5`). Without it, a scripted faux model plays the same turn so CI verifies the kill-and-resume path with no model key:

{{ sdk_example(file="libs/sdk-examples/pi-durable/typescript/durable.ts", syntax="typescript") }}

## Run the demo

```sh
export CODEWIRE_API_KEY=cw_...
export CODEWIRE_ORGANIZATION_ID=...   # from cw org list
cd libs/sdk-ts && npm ci --install-links && npm run build && cd -
cd libs/sdk-examples/pi-durable/typescript && npm ci --install-links && npm start
```

Observed output from the scripted model (each run prints its own environment ID):

```text
created 4ea42578-654c-49aa-a35d-b25066231718 (pi-durable-451c2221)
killed the host process in the middle of the turn
answer: notes.txt says: written before the restart
resumed against the same environment: /workspace/notes.txt is still there
deleted 4ea42578-654c-49aa-a35d-b25066231718
```

## Related

- [SDKs](@/reference/sdks.md) for Go, Python, TypeScript, and Rust client setup
- [SSH, VS Code & files](@/access/ssh-and-vscode.md) for `cw --cloud shell --stdio` and SSH host-key verification
