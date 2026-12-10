---
title: What is Codewire?
description: Personal Linux computers for AI agents and their humans. Isolated VMs with a credential proxy and network controls, locally or in the cloud.
template: section.html
sort_by: weight
in_search_index: true
aliases: ["/concepts", "/guides"]
---

If you are running a coding agent on your laptop today, it can read your `.env` files, SSH keys, and cloud credentials, and one bad command or prompt injection hits your whole machine. Shared containers still share your host kernel and leave raw API keys sitting inside the container.

Codewire gives you a dedicated Linux VM for every session or task, locally for free or in the cloud. Each VM comes with its own kernel, `systemd`, Docker, persistent storage, and your favorite agents preinstalled. Bring your own Claude, Codex, Antigravity, Gemini, or API keys: you can let agents work at full speed while your laptop, real keys, and network boundaries stay under your control.

{% figure(source="overview-architecture", alt="Callers using cw, the SDKs, or the Dashboard talk to the Codewire control plane or local runtime, which boots and runs an Isolated VM with its own kernel, Docker, and agents. The VM reads and writes a persistent Workspace disk mounted from a local path or cloned repo, publishes ports through Ports and previews over HTTPS or *.cw.localhost, and sends outbound traffic through Proxy and egress, which keeps real credentials outside the VM and enforces network egress host rules before forwarding allowed requests to Internet and APIs like Anthropic and GitHub.") %}
  Every environment runs inside its own hardware-isolated VM, locally or in the cloud. Your workspace disk persists across stops, published ports become HTTPS previews, and outbound traffic passes through the proxy so real credentials stay outside and egress policies enforce which hosts and ports the VM can reach.
{% end %}

{% aside(kind="note") %}
**Using an agent to read these docs?** Fetch [/docs/llms-full.txt](/docs/llms-full.txt) for the full guide in one Markdown file, [/docs/llms.txt](/docs/llms.txt) for the index, or append `.md` to any page URL.
{% end %}

## See it in 30 seconds

Spin up an isolated Linux VM, launch an agent inside it with full permissions, and publish a private HTTPS preview using the same commands in the cloud or locally with no account:

{% tabs(labels=["Cloud sandbox", "Local VM (no account)"]) %}
```sh
curl -fsSL https://get.codewire.sh | sh
cw setup                                       # sign in in your browser
cw create --name api --repo https://github.com/codewiresh/example.git
cw run claude --in api                         # or: cw run codex --in api
cw ports api --publish 3000 --label web        # private HTTPS preview URL
```
<!-- tab -->
```sh
curl -fsSL https://get.codewire.sh | sh
cw setup --local                               # downloads the pinned VM runtime
cw create --local --name api --path .          # mounts this folder live in the VM
cw run claude --in api                         # full permissions, isolated from your host
cw ports --local api --publish 3000            # http://127.0.0.1:3000
```
{% end %}

Want a complete step-by-step walkthrough with a real web app, a headless agent, and cleanup? Follow the [Quickstart](@/quickstart.md).

## What Codewire gives you

- **A dedicated Linux VM for every session or task.** Every environment runs its own guest kernel (Cloud Hypervisor KVM microVMs on Linux and in the cloud, Virtualization.framework on Apple Silicon) with `systemd`, an isolated Docker daemon, and persistent `/workspace` disks. Hosted sandboxes boot from warm pools in under a second, scale up to 32 vCPU and 128 GB RAM, suspend or hibernate with processes intact, and support **live forks** (`cw fork`) and **checkpoints** (`cw checkpoint`) so you can branch a running build across parallel attempts.
- **Your real keys stay outside the VM, and egress stays locked down.** Connect Anthropic, Codex/OpenAI, Antigravity, GitHub, SSH, or custom host-bound secrets through a [credential profile](@/secrets/credentials.md). Inside the VM, stock CLIs get only per-environment `cwp1_` placeholders or a sign-only `SSH_AUTH_SOCK`. The [credential proxy](@/secrets/credential-proxy.md) swaps in the real key on bound HTTPS hosts and redacts it from responses. Pair it with [egress policies](@/secrets/egress.md) to allowlist the exact hostnames and ports a VM may reach.
- **Sessions that outlive your laptop, plus multi-agent orchestration.** Start an interactive agent TUI (`cw run claude`) or a headless managed conversation (`cw run --agent codex --detach --prompt …`), close your lid, and reattach later from your terminal, SSH, VS Code, or the browser dashboard. Wire lead and worker agents with `--parent`, `cw msg`, and `cw inbox`, or connect sandboxes and your own Linux machines on a private encrypted [Mesh network](@/agents/mesh.md).
- **One workflow across CLI, dashboard, and code.** Run local VMs for free with no account, spin up cloud sandboxes billed per second (no seats), or self-host the open-source control plane. Drive everything from `cw`, the web dashboard (agent chat, terminal, graphical desktop, ports), or the MIT-licensed [SDKs](@/reference/sdks.md) for Python, TypeScript, Go, and Rust.

## What people build with it

{{ card_grid(
  titles=["Coding agents", "Preview environments", "Sandboxes", "Agentic collaboration"],
  hrefs=["/docs/use-cases/coding-agents", "/docs/use-cases/preview-environments", "/docs/use-cases/sandboxes", "/docs/use-cases/agentic-collaboration"],
  descriptions=["One isolated VM per task with leads, workers, live forks, and durable inboxes.", "An environment per branch or PR with a private or shareable HTTPS preview URL and auto-expiry.", "Clean, reproducible Linux VMs for untrusted repos, Docker builds, or CI testbeds.", "Connect agents and services across cloud VMs, local VMs, and your own Linux boxes over Mesh."]
) }}

## The core concepts

Five ideas explain the whole platform:

| Concept | What it is | How you use it |
| --- | --- | --- |
| **[Environment](@/environments/_index.md)** | One isolated Linux VM (cloud or local) built from an OCI image (`workspace` by default) or an org-shared [preset](@/environments/presets.md). | `cw create`, `cw fork`, `cw stop`, `cw rm` |
| **[Workspace & snapshots](@/environments/codewire-yaml.md)** | Your project at `/workspace` (mounted live locally or cloned from Git), plus `codewire.yaml`, warm [snapshots](@/environments/presets.md#warm-builds-with-snapshots), and [checkpoints](@/reference/cli/environments.md#cw-checkpoint-cloud-local). | `--path .`, `--repo URL`, `cw snapshot`, `cw checkpoint` |
| **[Session](@/access/sessions.md)** | A durable shell, background server, or managed [coding agent](@/agents/_index.md) that keeps running after you disconnect. | `cw run`, `cw attach`, `cw msg`, `cw inbox` |
| **[Credential profile](@/secrets/_index.md)** | A named bundle of external keys or sign-ins (Anthropic, Codex, GitHub, SSH) kept behind the [credential proxy](@/secrets/credential-proxy.md), separate from plain [app secrets](@/secrets/application-secrets.md). | `cw credentials …`, `cw create --profile work` |
| **[Ports, egress & Mesh](@/access/ports.md)** | Inbound [HTTPS preview URLs](@/access/ports.md) (`creator`, `org_members`, `public`), outbound [egress allowlists](@/secrets/egress.md), and private encrypted [Mesh](@/agents/mesh.md) networking. | `cw ports`, `cw network-policy`, `--network` |

## Where it runs

| Placement | Best for | Account & cost |
| --- | --- | --- |
| **[Local VM](@/environments/_index.md#local-vm)** | Free, private, offline-capable VMs on Linux (x86_64 KVM) or Apple Silicon Mac with live-mounted project folders | No account; free |
| **[Cloud sandbox](@/environments/_index.md#hosted-sandbox)** | Always-on work, parallel scale (up to 32 vCPU / 128 GB RAM), live forks, team HTTPS previews, and browser access | Codewire org; [billed per second](@/organizations/usage.md) |
| **[Trusted host](@/environments/_index.md#trusted-host-session) & [Hosts](@/environments/hosts.md)** | Running durable sessions on your own machine or enrolling your own Linux/Mac hardware into your org | Local: free · Hosts: org preview |

See [Environments](@/environments/_index.md#where-it-runs) for the full feature comparison.

## Where to go next

{{ card_grid(
  titles=["Quickstart", "Security model", "Agents & orchestration", "SDKs & CLI reference"],
  hrefs=["/docs/quickstart", "/docs/reference/security", "/docs/agents", "/docs/reference/sdks"],
  descriptions=["Install cw, boot a VM, run an app and a coding agent, and open a preview URL in 5 minutes.", "See exactly what an agent inside the VM can and cannot reach, and how credentials stay outside.", "Run Claude Code, Codex, and Antigravity interactively, headless, or as lead/worker trees.", "Automate sandboxes from Python, TypeScript, Go, Rust, or CI pipelines."]
) }}

*Codewire is open source (AGPL-3.0-only core, MIT-licensed SDKs) and currently pre-1.0, so flags and APIs can still change between releases.*
