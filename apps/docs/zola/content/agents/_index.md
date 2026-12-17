---
title: Agents & skills
description: Run Claude Code, Codex, and other coding agents interactively or as managed conversations, and attach local-VM skills.
weight: 40
sort_by: weight
aliases: ["/concepts/sessions-and-agents", "/agents/supported", "/agents/skills", "/guides/skills"]
---

Codewire runs coding agents like Claude Code, Codex, and Antigravity inside isolated VMs so they can install packages, run tests, and use Docker without touching your host. Use an agent's own terminal UI when you want to pair interactively, or run **managed conversations** that outlive your laptop, record every turn to a durable inbox, and support lead-and-worker orchestration.

{% figure(source="agent-sessions", alt="You or a lead agent send prompts and steering commands to a Managed agent such as Claude Code, Codex, or Antigravity, which runs inside an Isolated VM with Docker, your repo, and the credential proxy and can delegate work to parallel Worker sessions via --parent. Skills and config from SKILL.md and codewire.yaml are mounted read-only, while every turn records to a Durable inbox for logs, replies, and resuming after stops.") %}
  You or a lead agent drive Claude Code, Codex, or Antigravity inside an isolated VM. Skills mount read-only, turns record to a durable inbox that survives disconnects and stops, and `--parent` delegates parallel work to worker sessions.
{% end %}

```sh
# Interactive: attach to the agent's own TUI (Ctrl-B, d detaches)
cw run claude --in my-app
cw run codex --in my-app

# Managed: send tasks and read replies without a terminal
cw run --in my-app --name lead --agent codex --detach --prompt 'Plan the change.'
cw msg my-app --session lead 'Also cover the migration.'
cw inbox my-app --session lead
cw wait --message MESSAGE_ID --timeout 10m
```

## Supported agents

| Agent | Managed (`--agent`) | Interactive | Credentials | Steer / Interrupt |
| --- | --- | --- | --- | --- |
| **Claude Code** | `cw run --agent claude` | `cw run claude` | `anthropic` slot (API key, token, or sign-in) | Interrupt only |
| **Codex** | `cw run --agent codex` | `cw run codex` | `codex` slot (ChatGPT) or `openai` API key | Both (`cw steer`, `cw interrupt`) |
| **Antigravity (`agy`)** | `cw run --agent agy` | `cw run agy` | `antigravity` slot (Google sign-in) or `gemini` API key | Interrupt |
| **Gemini, [Amp](@/agents/amp.md), Aider, Pi, others** | — | `cw run --in ENV --tty --detach -- amp` | [Application secrets](@/secrets/application-secrets.md) (or in-VM sign-in) | Terminal session |

Both `--model` and `--effort` (`low`, `medium`, `high`, `xhigh`, `max`) are optional. On trusted Linux hosts, `--agent noel --model PROVIDER/ID` is also supported.

- **Permissions:** inside VMs, Codex runs with approvals off, Claude Code uses `--permission-mode bypassPermissions`, and `agy` uses `--dangerously-skip-permissions` (honouring your settings). Trusted hosts use your own logins and default permission mode.
- **Credentials stay outside:** attach a [credential profile](@/secrets/credentials.md) with `--profile work`.

## Skills (local VMs)

If you use `SKILL.md` folders to teach Claude Code or Codex project conventions, list them in `codewire.yaml` and Codewire copies them into `~/.claude/skills/` and `~/.codex/skills/` inside the local VM (as a read-only copy so agents cannot edit your originals).

`source` tells Codewire **where to copy the skill folder from**:

| `source` | Where Codewire reads it from | Use for |
| --- | --- | --- |
| `repository` | Inside your project workspace (`/workspace/<path>`) | Project skills checked into Git |
| `user` | Your laptop's `~/.codewire/skills/<name>/` folder | Personal skills you reuse across projects |

```yaml
# codewire.yaml
version: 1
skills:
  - source: repository
    path: my-app/.agents/skills/release-notes   # copied from /workspace/my-app/.agents/skills/release-notes
  - source: user
    name: review-style                          # copied from ~/.codewire/skills/review-style on your laptop
```

Add `agents: [codex]` to give a skill to one agent only. If you edit a skill while the VM is running, run `cw refresh-skills ENV` to copy the changes in without recreating the VM.

## Next

- [Messages, inbox & orchestration](@/agents/run.md): leads, workers, `cw msg`, `cw inbox`, steering, and resuming after stop.
- [Mesh networks & your own machines](@/agents/mesh.md): connect agents across environments and remote Linux machines.
- [Amp](@/agents/amp.md): host Amp self-hosted orbs on Codewire cloud sandboxes, or run Amp CLI directly in a sandbox.
- [Claude Code's self-hosted runner](@/agents/claude-code-self-hosted-runner.md): run each self-hosted Claude Code session in a disposable Codewire cloud sandbox with restricted egress.
