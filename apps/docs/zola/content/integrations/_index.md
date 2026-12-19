---
title: Integrations
description: "Connect Codewire microVMs to agent frameworks, eval and RL harnesses, sandbox routers, and developer tools."
weight: 35
sort_by: weight
---

Run your agent framework, evaluation harness, sandbox router, or terminal workflow on hardware-isolated Codewire microVMs. Every integration below uses the same Codewire [SDKs](@/reference/sdks.md), [CLI](@/reference/cli/_index.md), [egress policies](@/secrets/egress.md), and [credential proxy](@/secrets/credential-proxy.md).

## 1. Agent frameworks

Swap a local shell or container backend for a dedicated Linux microVM per agent session, with warm snapshots, live forks, and host-bound secrets.

{{ card_grid(
  titles=["LangChain Deep Agents", "Pi (pi-durable)"],
  hrefs=["/docs/integrations/langchain-deep-agents", "/docs/integrations/pi-durable"],
  descriptions=["langchain-codewire sandbox backend implementing BaseSandbox and SandboxBackendProtocol for Deep Agents and LangGraph.", "Durable TypeScript agent with pi-durable and pi-env over cw --cloud shell --stdio that survives host restarts."]
) }}

You can also drive Codewire sandboxes directly from any agent framework's tool handlers using the [Python and TypeScript SDKs](@/reference/sdks.md). For terminal agents (Claude Code, Codex, Gemini CLI, Amp, Aider), run them directly inside a [persistent Codewire session](@/agents/_index.md).

## 2. Eval & RL harnesses

Run high-concurrency agent benchmarks and reinforcement-learning rollouts with hardware kernel isolation, `locked` egress policies, and warm disk snapshots.

{{ card_grid(
  titles=["Harbor (Terminal-Bench)", "UK AISI Inspect AI"],
  hrefs=["/docs/integrations/harbor", "/docs/integrations/inspect-ai"],
  descriptions=["codewire-harbor environment provider for Terminal-Bench evaluations and snapshotted RL rollouts.", "inspect-codewire SandboxEnvironment plugin auto-discovered via the inspect_ai entry point."]
) }}

See the [Evals & RL](@/use-cases/evals-and-rl.md) recipe for end-to-end patterns with warm snapshots, live forks, and in-place checkpoints, and [Benchmarks](@/benchmarks/_index.md) for reproducible startup and fork harnesses.

## 3. Sandbox routers

Plug Codewire into multi-provider sandbox routers and actor runtimes so you can switch backends without rewriting agent orchestration.

{{ card_grid(
  titles=["Rivet sandbox-agent"],
  hrefs=["/docs/integrations/rivet"],
  descriptions=["@codewire/rivet-sandbox stateless provider adapter for Rivet Actors and sandbox-agent."]
) }}

Compare cross-provider cold and burst timings on the [ComputeSDK benchmarks leaderboard](https://github.com/computesdk/benchmarks). Dedicated **ComputeSDK** and **E2B-compatible gateway** adapters are tracked on [GitHub](https://github.com/codewiresh/codewire); in the meantime, all Codewire control-plane and sandbox APIs are available via the [Go, Python, TypeScript, and Rust SDKs](@/reference/sdks.md).

## 4. Developer tools

Bring cloud sandboxes and local VMs into your terminal multiplexer, workspace manager, editor, or remote cloud browser.

{{ card_grid(
  titles=["T3 Code", "Rex", "Orca", "herdr", "Anchor Browser", "SSH & VS Code"],
  hrefs=["/docs/integrations/t3-code", "/docs/integrations/rex", "/docs/integrations/orca", "/docs/integrations/herdr", "/docs/integrations/anchor-browser", "/docs/access/ssh-and-vscode"],
  descriptions=["Connect T3 Code Desktop or Mobile to any cloud sandbox or local VM over SSH, T3 Connect, or Preview URLs.", "Run a persistent Rex server inside any environment over SSH, or drive cw from Rex's command palette.", "Give each Orca worktree its own Codewire local VM or cloud sandbox with the Orca plugin.", "Open durable shells and Claude Code tabs in Codewire environments from herdr.", "Pair a locked Codewire sandbox with an Anchor Browser cloud session over HTTPS, CDP, or MCP.", "Connect OpenSSH, VS Code Remote, Cursor, SFTP, and SCP directly to any environment."]
) }}
