---
title: Messages, inbox & orchestration
description: Launch a lead and workers, send tasks with cw msg, read replies with cw inbox, steer or interrupt turns, and resume after stops.
updated: 2026-12-16
weight: 2
aliases: ["/guides/run-agents", "/agents/messages"]
---

Managed conversations (`cw run --agent`) take work as messages, keep an inbox of replies and worker results, and survive disconnects and stops. Set `ENV` to your environment's name (with a [credential profile](@/secrets/credentials.md) attached via `--profile NAME`).

## 1. Launch a lead and workers

Attach workers to a lead with `--parent`. When a worker finishes, Codewire delivers its result to the lead's inbox automatically (waking an idle lead, queuing on a busy one, or adopting on restart, and never delivering twice):

```sh
cw run --in "$ENV" --name lead --agent codex --detach --output json \
  --prompt 'Coordinate the change and review worker results.'
cw run --in "$ENV" --name implement --parent lead --agent codex --detach --output json \
  --prompt 'Implement the change and report the result.'
cw run --in "$ENV" --name review --parent lead --agent claude --detach --output json \
  --prompt 'Review the change without editing files.'
cw ls "$ENV"
```

## 2. Send messages, read inbox, steer, or interrupt

```sh
cw msg "$ENV" --session implement 'Include the failed-start recovery case.' --output json
cw wait --message "$MESSAGE_ID" --timeout 10m
cw inbox "$ENV" --session lead
cw steer "$ENV" --session implement 'Focus on cleanup.'   # Codex only (optional --turn-id)
cw interrupt "$ENV" --session implement                   # stops current turn
```

- `cw wait --message` returns the final reply and exits non-zero on timeout, error, or unknown outcome.
- Raw terminal input (`cw send`, `cw attach`) is refused for managed conversations.
- **Lost replies:** if a platform control call drops its reply, inspect instead of resending: `cw agent observe "$ENV" --request-id "$REQ_ID" --output json` (or `cw stop "$ENV" --session NAME --cleanup-request-id "$REQ_ID"`).

## 3. Run commands alongside

```sh
cw run --in "$ENV" --name check --detach --no-tty -- make test
cw wait "$ENV" --session check --timeout 10m
cw logs "$ENV" --session check
```

## 4. Stop, restart, and resume {#after-a-hosted-sandbox-stops-and-starts}

- `cw stop "$ENV" --session lead --all` stops the lead and all child workers.
- `cw restart "$ENV" --session NAME` resumes from the saved thread/session.
- **After a cloud sandbox stops and starts:** managed conversations stay listed; send `cw msg` or `cw restart ENV --session NAME` to resume with earlier turns intact (in-flight work is not replayed).
- A conversation cannot resume if credentials/secrets changed, its working directory is gone, its last outcome is unknown, or it is a child worker (resume the parent instead). Start a new one with `cw run --agent`.

## Cross-machine orchestration (Mesh)

To run leads, workers, and messages across multiple VMs or your own Linux machines (`cw --member`), see [Mesh networks & your own machines](@/agents/mesh.md). For a worked multi-agent example, see [Coding agents](@/use-cases/coding-agents.md#several-agents-on-one-task).

## FAQ

**Which agents support managed conversations?** Claude Code, Codex, and Antigravity (`cw run --agent claude|codex|agy`), plus `noel` on trusted Linux hosts. Any CLI agent runs in a normal terminal session.
