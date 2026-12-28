---
title: Quickstart
description: Install cw, create a cloud sandbox or local VM, run a Vite app inside it, and open it in your browser.
updated: 2026-12-28
weight: 5
aliases: ["/getting-started", "/getting-started/install", "/getting-started/local-vm", "/getting-started/hosted-sandbox", "/reference/faq"]
---

Install `cw`, boot a Linux VM with a sample React + Vite app, and open it in your browser in five steps.

{% aside(kind="tip") %}
Want your coding agent to run this walkthrough for you? Jump to [Start with your agent](#start-with-your-agent).
{% end %}

## 1. Install and set up {#2-sign-in}

{% tabs(labels=["Cloud sandbox", "Local VM (no account)"]) %}
Requires a Codewire [account and organization](@/organizations/_index.md).

```sh
curl -fsSL https://get.codewire.sh | sh
cw setup
cw whoami
```

`cw setup` signs you in via your browser and saves your default organization.
<!-- tab -->
Requires x86_64 Linux with KVM or an Apple Silicon Mac (macOS 26+). No Codewire account needed.

```sh
curl -fsSL https://get.codewire.sh | sh
cw setup --local
```

`cw setup --local` checks host requirements and downloads the pinned VM runtime (the first run takes a few minutes).
{% end %}

If the installer asks you to add `~/.local/bin` to your `PATH`, do that before continuing. See [Install and sign in](@/install.md) for Windows, Homebrew, and Nix.

## 2. Create a sandbox with the example app

{% tabs(labels=["Cloud sandbox", "Local VM (no account)"]) %}
Run from an empty folder so no local `codewire.yaml` is inherited:

```sh
cw create --cloud --name hello --image workspace \
  --repo https://github.com/codewiresh/example.git --no-profile --no-file
```

The repository is cloned into `/workspace/example`. `--no-profile` skips credentials for this public repo.
<!-- tab -->
```sh
git clone https://github.com/codewiresh/example.git
cd example
cw create --local --name hello --path . --no-profile
```

Your folder mounts live at `/workspace/example`, while dependencies and builds stay on the VM's disk. `--no-profile` skips credentials for this public repo.
{% end %}

Using a private repository later? Add an SSH key and profile in [Credentials](@/secrets/credentials.md), then pass `--profile NAME` (with `--local` or `--cloud`).

## 3. Build and start the dev server

Node.js and npm are already inside the workspace image, so you do not need them installed on your host.

{% tabs(labels=["Cloud sandbox", "Local VM (no account)"]) %}
```sh
cw exec --cloud --in hello -w /workspace/example -- npm ci
cw exec --cloud --in hello -w /workspace/example -- npm run build
cw run --cloud --in hello -w /workspace/example --name web --detach -- npm run dev
cw logs --cloud hello --session web
```
<!-- tab -->
```sh
cw exec --local --in hello -- npm ci
cw exec --local --in hello -- npm run build
cw run --local --in hello --name web --detach -- npm run dev
cw logs --local hello --session web
```
{% end %}

`cw run --detach` starts a durable session that keeps running when you disconnect.

## 4. Open it in your browser

Wait for Vite to listen on port `3000`, then publish the port:

{% tabs(labels=["Cloud sandbox", "Local VM (no account)"]) %}
```sh
cw ports --cloud hello --publish 3000 --label web --access creator
```

Open the printed HTTPS URL in the browser you signed in with. `--access creator` keeps the preview private to your account; see [Ports and preview URLs](@/access/ports.md) to share it.
<!-- tab -->
```sh
cw ports --local hello --publish 3000
```

Open `http://127.0.0.1:3000`. If port `3000` is busy on your machine, add `--host-port 3001`. Edit `src/main.tsx` locally to see Vite hot-reload.
{% end %}

## 5. Run a coding agent in it (optional)

Claude Code and Codex are preinstalled inside the `workspace` image. Once you add a [credential profile](@/secrets/credentials.md) (`--profile work`), you can run an interactive or headless agent right inside the same sandbox:

```sh
# Interactive: attach to the agent's TUI (Ctrl-B, d detaches without stopping it)
cw run claude --in hello

# Headless: send one task and read the reply later
cw run --in hello --name review --agent codex --detach \
  --prompt 'Summarize this app and suggest one test to add.'
cw inbox hello --session review
```

See [Agents & skills](@/agents/_index.md) for lead/worker orchestration and steering.

### Private sandbox-to-sandbox communication

To connect multiple sandboxes privately without exposing public endpoints:

| Need | Primitive | Commands |
| --- | --- | --- |
| Private TCP, HTTP, WebSocket, or database traffic between sandboxes or local VMs | [Codewire Mesh](@/agents/mesh.md) | `cw network create`, `cw create --network cloud:NET`, `cw network connect NODE PORT` |
| Private agent-to-agent tasks, status reports, and durable waits | [Messages & inbox](@/agents/run.md) | `cw msg`, `cw report`, `cw inbox`, `cw wait` |

## 6. Stop or remove

{% tabs(labels=["Cloud sandbox", "Local VM (no account)"]) %}
```sh
cw stop --cloud hello    # keeps disk, stops per-second compute billing
cw start --cloud hello   # boots again with the same disk
cw rm --cloud hello      # deletes sandbox and disk
```
<!-- tab -->
```sh
cw stop --local hello    # keeps disk, ends running sessions
cw start --local hello   # boots again with the same disk and port mapping
cw rm --local hello      # deletes VM and disk (your project folder stays)
```
{% end %}

## Reliable CI & long-running jobs

`cw exec` runs an ephemeral command over a single stream. If the connection drops mid-command, it cannot reconnect, and automatic replay is unsafe if the command may have mutated state.

For CI jobs, test suites, and long-running builds that must survive disconnects, run a durable session instead:

```sh
cw run --in hello --name ci --no-tty --detach -- npm test
cw wait hello --session ci --timeout 15m
cw logs hello --session ci
```

See [Terminal sessions](@/access/sessions.md#reliable-ci) for retry and recovery guidance.

## Start with your agent

Copy one of these prompts into Claude Code, Codex, or another agent to let it run this walkthrough for you.

### In the cloud

{% agent_prompt() %}
Read https://codewire.sh/docs/quickstart.md. Help me run https://github.com/codewiresh/example in a cloud Codewire sandbox. Install cw if needed and pause for browser sign-in. Check existing names and configuration, then show me the create settings. The public repository needs no credentials: use --no-profile. Install and build inside the sandbox, start the dev server in a named session on port 3000, and publish a creator-only preview. Verify the app and return its preview URL. Never print credential or secret values. Ask before deleting the sandbox's disk.
{% end %}

### On your machine

{% agent_prompt() %}
Read https://codewire.sh/docs/quickstart.md. Help me run https://github.com/codewiresh/example in a local Codewire VM. Check host requirements, existing names and codewire.yaml first. Install cw and its local runtime if needed. Show me the mounted folder and create settings before proceeding. The public example needs no credentials: use --no-profile. Install and build inside the VM, start the dev server in a named session on port 3000, publish the port, and verify the counter, navigation and route refresh. Return the local URL. Ask before deleting the VM's disk.
{% end %}

## Next

- [Run and orchestrate](@/agents/run.md): run Claude Code, Codex, and other agents in sessions.
- [`codewire.yaml`](@/environments/codewire-yaml.md): check image, setup, and port settings into your repo.
- [SSH and VS Code](@/access/ssh-and-vscode.md): connect your terminal or editor.

## FAQ

**Do I need an account?** No for local VMs; yes (account + organization) for cloud sandboxes.

**Why did `cw create` pick up settings I didn't pass?** It reads the nearest `codewire.yaml` up to the Git root. Use `--file` to pick one or `--no-file` for flags only.

**Do I need Node.js on my machine?** No. The workspace image includes Node.js and npm.
