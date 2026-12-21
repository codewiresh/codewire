---
title: Codewire CLI Reference
description: Everyday cw commands for environments, sessions, agents, ports, files, secrets, credentials, and Mesh networks.
weight: 1
sort_by: weight
aliases: ["/cli"]
---

Every `cw` command works across cloud sandboxes (`--cloud`), local VMs (`--local`), and trusted hosts. Add `--output json` for machine-readable output, or `cw help COMMAND` for every flag.

Install `cw` via `curl -fsSL https://get.codewire.sh | sh`, Homebrew (`brew install codewiresh/codewire/codewire`), Nix (`github:codewiresh/codewire`), PowerShell (`https://codewire.sh/install.ps1`), or [GitHub Releases](https://github.com/codewiresh/codewire/releases) — see [Install and sign in](@/install.md).

## Setup & lifecycle

| Command | What it does |
| --- | --- |
| `cw setup` / `cw setup --local` | Sign in (cloud) or install the local VM runtime + SSH config |
| `cw server list` / `cw server use NAME` | List or switch saved Codewire servers (`-s NAME` targets one command) |
| `cw create --name app --image workspace` | Create a cloud sandbox (`--local --path .` for a local VM) |
| `cw ls` / `cw ls ENV` | List environments, or list sessions inside `ENV` |
| `cw info ENV` / `cw use ENV` | Inspect an environment, or set it as default |
| `cw stop ENV` / `cw start ENV` / `cw rm ENV` | Stop (keeps disk), start, or delete an environment |
| `cw resize ENV --cpu 4 --memory 8GB` | Resize CPU, memory, or grow `--disk` |
| `cw upgrade` / `cw doctor` | Update `cw` or diagnose host/platform health |

## Access, ports & files

| Command | What it does |
| --- | --- |
| `cw shell ENV` / `cw exec --in ENV -- CMD` | Interactive shell or one-shot command |
| `cw run --in ENV --name dev --detach -- CMD` | Durable background session (survives disconnects) |
| `cw attach ENV --session dev` / `cw logs ENV --session dev` | Attach (`Ctrl-B d` detaches) or read saved logs |
| `cw wait ENV --session tests --timeout 10m` | Block until a session exits (fails on non-zero exit) |
| `cw ports ENV --publish 3000` | Publish HTTPS preview URL (cloud) or `127.0.0.1` port (local) |
| `cw vscode ENV` / `cw desktop ENV` | Open in VS Code Remote-SSH or VNC desktop |
| `cw cp SRC DEST` | Copy files into or out of `ENV:/workspace/...` |

## Agents & Mesh

| Command | What it does |
| --- | --- |
| `cw run claude\|codex\|agy --in ENV` | Interactive Claude Code, Codex, or Antigravity TUI |
| `cw run --in ENV --name lead --agent codex --detach --prompt '...'` | Start a managed conversation (`codex`\|`claude`\|`agy`; `--parent lead` for workers) |
| `cw msg ENV --session lead '...'` / `cw inbox ENV --session lead` | Send a task or read replies and worker results |
| `cw steer` / `cw interrupt` / `cw wait --message ID` | Redirect, stop, or wait on a managed turn |
| `cw --cloud network create team --org ORG` | Create a Mesh network (`cw mesh up` for self-hosted) |
| `cw network connect NODE PORT` / `cw --member HOST run ...` | Connect to a Mesh peer's port or drive a remote Linux host |

## Secrets, credentials & orgs

| Command | What it does |
| --- | --- |
| `cw credentials --cloud connect codex\|claude\|github --name NAME` | Connect a provider credential (`--local` for local store) |
| `cw credentials --cloud --profile work set anthropic NAME` | Bundle credentials into a profile (`--profile work`) |
| `cw secrets --cloud --project app set KEY` | Store a write-only application secret (`--host` for proxy-bound) |
| `cw proxy run --profile work --secrets app claude` | Run a command, shell, or container behind the credential proxy without a VM |
| `cw --local policy create web-only --allow 'github.com'` | Create an egress allowlist (`--policy web-only`) |
| `cw cost` / `cw api-keys create ci` / `cw org invite EMAIL` | Check billing, create CI keys, or invite org members |

## Full reference pages

- [Environments](@/reference/cli/environments.md) · [Access & sessions](@/reference/cli/access.md) · [Agents](@/reference/cli/agents.md) · [Secrets & credentials](@/reference/cli/secrets-and-credentials.md) · [Networking & Mesh](@/reference/cli/networking.md) · [Organizations](@/reference/cli/organizations.md) · [Hosts](@/reference/cli/hosts.md) · [cw itself](@/reference/cli/cw.md) · [Config & env vars](@/reference/cli/configuration.md)
