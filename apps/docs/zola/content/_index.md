---
title: Codewire Documentation & API
description: Personal Linux computers for AI agents and their humans. Isolated VMs with a credential proxy and network controls, locally or in the cloud.
template: section.html
sort_by: weight
in_search_index: true
aliases: ["/concepts", "/guides"]
---

Codewire gives you personal Linux VMs for AI agents and development, locally for free or in the cloud. Each environment is a dedicated VM with its own kernel, `systemd`, Docker, persistent storage, and coding agents like Claude Code, Codex, and Antigravity preinstalled. You drive local VMs and cloud sandboxes with the same CLI, dashboard, and SDKs.

Unlike running an agent directly on your laptop, where one bad command or prompt injection can read your `.env` files, SSH keys, and cloud credentials, each session stays inside its own hardware-isolated VM. And unlike shared containers, your real API keys never enter the environment: a credential proxy injects them outside the VM, and egress policies control which hosts the VM can reach.

{% figure(source="overview-architecture", alt="Callers using cw, the SDKs, or the web dashboard communicate bidirectionally with the Codewire control plane or local runtime, which runs and streams an Isolated VM with its own kernel and Docker. The VM reads and writes a persistent Workspace disk mounted from a local path or cloned repo. Inbound preview traffic flows both ways between Callers, Ports and previews over HTTPS or *.cw.localhost, and the Isolated VM. Outbound traffic and responses flow both ways across two boundaries outside the VM: Egress policy enforces host and port allowlists for direct outbound connections, while Credential proxy swaps placeholders for real keys on bound APIs and Git hosts and redacts real keys from responses before reaching Allowed hosts.") %}
  Every environment runs inside its own hardware-isolated VM, locally or in the cloud. Your workspace disk persists across stops, published ports become HTTPS previews, and outbound traffic passes through the proxy so real credentials stay outside and egress policies enforce which hosts and ports the VM can reach.
{% end %}

## How Codewire is organized

Five building blocks explain the whole platform:

| Building block | What it is | Start with |
| --- | --- | --- |
| **[Environments](@/environments/_index.md)** | Dedicated Linux VMs built from an OCI image (`workspace` by default) or an org-shared [preset](@/environments/presets.md), with live forks, checkpoints, and warm snapshots. | `cw create`, `cw fork`, `cw stop` |
| **[Workspaces](@/environments/codewire-yaml.md)** | Your project at `/workspace`, mounted live from your laptop or cloned from Git, with optional `codewire.yaml` setup and persistent disks across stops. | `--path .`, `--repo URL`, `cw snapshot` |
| **[Sessions & agents](@/agents/_index.md)** | Durable terminals, background servers, and interactive or headless [coding agents](@/agents/_index.md) that keep running after you close your laptop, plus lead/worker orchestration. | `cw run`, `cw attach`, `cw msg`, `cw inbox` |
| **[Credentials & egress](@/secrets/_index.md)** | Provider credentials (Anthropic, Codex, GitHub, SSH) and host-bound secrets kept outside the VM behind the [credential proxy](@/secrets/credential-proxy.md), paired with [egress policies](@/secrets/egress.md). | `cw credentials`, `cw network-policy` |
| **[Ports & Mesh](@/access/ports.md)** | Inbound [HTTPS preview URLs](@/access/ports.md) (`creator`, `org_members`, `public`) and private encrypted [Mesh networks](@/agents/mesh.md) across cloud VMs, local VMs, and your own Linux machines. | `cw ports`, `--network` |

## Try it in 30 seconds

Boot an isolated Linux VM, launch an agent inside it with full permissions, and publish a preview URL using the same CLI in the cloud or locally with no account:

{% tabs(labels=["Cloud sandbox", "Local VM (no account)"]) %}
```sh
curl -fsSL https://get.codewire.sh | sh
cw setup                                       # sign in in your browser
cw create --name hello --repo https://github.com/codewiresh/example.git
cw run claude --in hello                       # or: cw run codex --in hello
cw ports hello --publish 5173 --label web      # private HTTPS preview URL
```
<!-- tab -->
```sh
curl -fsSL https://get.codewire.sh | sh
cw setup --local                               # downloads the pinned VM runtime
cw create --local --name hello --path .        # mounts this folder live in the VM
cw run claude --in hello                       # full permissions, isolated from your host
cw ports --local hello --publish 5173          # http://127.0.0.1:5173
```
{% end %}

For the full step-by-step walkthrough with the sample app, a headless agent, and cleanup, follow the [Quickstart](@/quickstart.md).

## Where it runs

| Placement | Best for | Account & cost |
| --- | --- | --- |
| **[Local VM](@/environments/_index.md#local-vm)** | Private, offline-capable VMs on Linux (x86_64 KVM) or Apple Silicon Mac with live-mounted project folders | No account; free |
| **[Cloud sandbox](@/environments/_index.md#hosted-sandbox)** | Always-on work, parallel scale, live forks, team HTTPS previews, and browser access | Self-serve signup with $3 free credit (no card up front; $20 bonus when adding a card), then [billed per second](@/organizations/usage.md) |
| **[Trusted host](@/environments/_index.md#trusted-host-session) & [Hosts](@/environments/hosts.md)** | Durable sessions on your own machine or enrolling your own Linux/Mac hardware into your org | Local: free · Hosts: org preview |

See [Environments](@/environments/_index.md#where-it-runs) for the full feature comparison.

## What people build with it

{{ card_grid(
  titles=["Coding agents", "Preview environments", "Sandboxes", "Evals & RL"],
  hrefs=["/docs/use-cases/coding-agents", "/docs/use-cases/preview-environments", "/docs/use-cases/sandboxes", "/docs/use-cases/evals-and-rl"],
  descriptions=["One isolated VM per task with leads, workers, live forks, and durable inboxes.", "An environment per branch or PR with a private or shareable HTTPS preview URL and auto-expiry.", "Clean, reproducible Linux VMs for untrusted repos, Docker builds, or CI testbeds.", "High-concurrency benchmarks and RL rollouts with warm snapshots, live forks, and locked egress."]
) }}

## Where to go next

{{ card_grid(
  titles=["Quickstart", "Security model", "Integrations", "MicroVMs vs containers"],
  hrefs=["/docs/quickstart", "/docs/reference/security", "/docs/integrations", "/docs/comparisons/microvms-vs-containers"],
  descriptions=["Install cw, boot a VM, run an app and a coding agent, and open a preview URL in 5 minutes.", "See exactly what an agent inside the VM can and cannot reach, and how credentials stay outside.", "Use Codewire with LangChain, Vercel AI SDK, OpenHands, Harbor, Inspect AI, Rex, and Orca.", "Compare Codewire microVMs against Docker containers, host processes, and hosted sandboxes."]
) }}

{% aside(kind="note") %}
**Reading with an agent?** Fetch [/docs/llms-full.txt](/docs/llms-full.txt) for the full guide in one Markdown file, [/docs/llms.txt](/docs/llms.txt) for the index, or append `.md` to any page URL.
{% end %}

*Codewire is open source (AGPL-3.0-only core, MIT-licensed SDKs) and currently pre-1.0, so flags and APIs can still change between releases.*
