---
title: Coding agents
description: Give each coding agent its own isolated VM, run leads and workers in parallel, and come back to their results later.
updated: 2026-12-05
weight: 1
aliases: ["/use-cases/parallel-agents"]
---

Let Claude Code or Codex run installs, tests, and Docker with full permissions inside a dedicated VM that holds only your project. Start one VM per task, detach, and come back when it's done.

{% aside(kind="note") %}
**Pieces used:** **Environment** (`fix-login` or `pr-42`, one VM per task) · **Image** (`workspace`, includes Claude Code & Codex) · **Workspace** (`--path .` live mount or `--repo` clone) · **Profile & Credentials** (`--profile work` holding Anthropic/Codex credentials outside the VM).
{% end %}

## Interactive: the agent's own terminal

```sh
cw create --local --name fix-login --path .   # no account needed
cw run claude --in fix-login                  # or: cw run codex --in fix-login
```

Press **Ctrl-B**, then **d** to leave the agent working; `cw attach fix-login --session claude` reconnects. Spin up a second VM for a second task so agents never collide on ports or `node_modules`.

## Unattended: a managed conversation

With a [credential profile](@/secrets/credentials.md) attached (`--profile work`), run a headless agent and wait for its answer:

```sh
cw run --in pr-42 --name review --agent claude --detach \
  --prompt 'Summarize the repo in one sentence. Do not edit files.'
cw wait --message MESSAGE_ID --timeout 10m
cw msg pr-42 --session review 'Now check for missing error handling.'
cw inbox pr-42 --session review
```

## Several agents on one task

Use `--parent` to attach worker agents to a lead. When a worker finishes, Codewire delivers its result to the lead's inbox automatically (waking an idle lead or queuing on a busy one):

```sh
# Start the lead
cw run --in pr-42 --name coordinator --agent claude --detach \
  --prompt 'Coordinate workers and summarize their results.'

# Start workers under it (mix Claude Code and Codex freely)
cw run --in pr-42 --name implement --parent coordinator --agent codex --detach \
  --prompt 'Implement the fix and run the test suite.'
cw run --in pr-42 --name review --parent coordinator --agent claude --detach \
  --prompt 'Review the diff without editing files.'

# Inspect the tree and read results
cw ls pr-42
cw inbox pr-42 --session coordinator --output json
```

Steer a running Codex turn with `cw steer` or cancel with `cw interrupt`. See [Run and orchestrate](@/agents/run.md).

## Cloud vs local VM

| | Cloud sandbox | Local VM |
| --- | --- | --- |
| Account | Organization | None |
| Agent credentials | Cloud credential profile | Local/cloud profile, or sign in inside VM |
| Keeps running | Even when your laptop sleeps | While your machine is on |
| Reach from | Any device (SSH, VS Code, browser) | This machine |

## Related

- [Run and orchestrate](@/agents/run.md)
- [Credentials](@/secrets/credentials.md)
