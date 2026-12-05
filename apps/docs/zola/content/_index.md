---
title: What is Codewire?
description: A personal Linux computer for every coding agent and developer—locally or in the cloud, driven by one CLI.
template: section.html
sort_by: weight
in_search_index: true
aliases: ["/concepts", "/guides"]
---

Codewire gives you and your coding agents a personal, sandboxed Linux VM—with its own kernel, Docker, Claude Code, and Codex. Sessions keep running when you disconnect, and the same `cw` CLI runs them locally for free or in the cloud.

{% aside(kind="note") %}
For agents: fetch [/docs/llms-full.txt](/docs/llms-full.txt) for the full docs as one Markdown file, [/docs/llms.txt](/docs/llms.txt) for the index, or append `.md` to any page URL.
{% end %}

## Try it

{% tabs(labels=["Cloud sandbox", "Local VM (no account)"]) %}
```sh
curl -fsSL https://get.codewire.sh | sh
cw setup                                 # sign in in your browser
cw create --name hello --image workspace
cw run --in hello --name web --detach -- python3 -m http.server 3000
cw ports hello --publish 3000            # HTTPS preview URL
cw rm hello
```
<!-- tab -->
```sh
curl -fsSL https://get.codewire.sh | sh
cw setup --local
cw create --local --name hello --path .
cw run --in hello --name web --detach -- python3 -m http.server 3000
cw ports --local hello --publish 3000    # http://127.0.0.1:3000
cw rm --local hello
```
{% end %}

Follow the [Quickstart](@/quickstart.md) for a step-by-step walkthrough with a real web app.

## How the pieces fit together

Six concepts make up every Codewire setup:

| Concept | What it is | How you use it |
| --- | --- | --- |
| **[Environment](@/environments/_index.md)** | A single isolated Linux VM (local or hosted) or trusted host session. | `cw create --name app`, `cw shell`, `cw stop`, `cw rm` |
| **[Image](@/environments/presets.md)** | The base OS and preinstalled tools (Docker, Node, Python, Claude Code, Codex). | `--image workspace` (default) or any OCI image |
| **[Workspace](@/environments/codewire-yaml.md)** | Your project files at `/workspace`—mounted live, copied, or cloned from Git. Persists across stops. | `--path .` (local) or `--repo URL` (hosted/local clone) |
| **[Preset](@/environments/presets.md)** | An org-shared template for hosted environments (image, install/startup commands, CPU/RAM/disk, TTL). Like a server-side `codewire.yaml`. | `cw create --preset team-web` |
| **[Credential](@/secrets/credentials.md)** | One named provider key or sign-in (Anthropic, Codex/OpenAI, GitHub, SSH). Stored outside the VM; never exposed raw inside it. | `cw credentials add/connect/generate ...` |
| **[Profile](@/secrets/_index.md)** | A named bundle of credentials (e.g. `work` = your Anthropic + GitHub + SSH keys) attached to an environment. | `cw create --profile work`, `cw create --local --profile work`, or `cw create --cloud --profile work` |

## What people use it for

{{ card_grid(
  titles=["Coding agents", "Preview environments", "Sandboxes", "Agentic collaboration"],
  hrefs=["/docs/use-cases/coding-agents", "/docs/use-cases/preview-environments", "/docs/use-cases/sandboxes", "/docs/use-cases/agentic-collaboration"],
  descriptions=["One VM per agent, leads and workers, results you read later.", "A hosted environment per branch with its own HTTPS preview URL and auto-expiry.", "Isolated VMs for untrusted code or reproducible project setups, with or without credentials.", "Connect agents and services across VMs and machines on a private Mesh network."]
) }}

## Why a VM per environment

- **Hardware isolation.** Every environment has its own Linux kernel, so untrusted code or agents cannot reach your host.
- **Keys stay outside.** Credentials stay in a host or platform broker; the VM only gets placeholders or an agent socket. See the [security model](@/reference/security.md).
- **Clean host.** Toolchains, `node_modules`, databases, and Docker images live inside the VM and disappear when you remove it.
- **Run in parallel.** Spin up one VM per agent, branch, or PR without port or dependency conflicts.

## Where it runs

- **Cloud sandbox** — on the Codewire platform; stays up when your laptop sleeps, reachable anywhere, [billed per second](@/organizations/usage.md).
- **Local VM** — on your x86_64 Linux or Apple Silicon Mac; free, no account needed.
- **Trusted host** — runs directly as your local user with no VM isolation.

See [Environments](@/environments/_index.md#where-it-runs) for the full comparison.

## Status

Codewire is pre-1.0 (breaking changes can land between releases) and open source under AGPL-3.0-only.
