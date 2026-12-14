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
  titles=["LangChain Deep Agents", "Vercel AI SDK", "OpenHands", "Pi (pi-durable)"],
  hrefs=["/docs/integrations/langchain-deep-agents", "/docs/integrations/vercel-ai-sdk", "/docs/integrations/openhands", "/docs/integrations/pi-durable"],
  descriptions=["langchain-codewire sandbox backend implementing BaseSandbox and SandboxBackendProtocol for Deep Agents and LangGraph.", "@codewire/ai-sdk-sandbox adapter implementing HarnessAgent and Experimental_SandboxSession with tool-safe .restricted() views.", "codewire-openhands remote sandbox runtime in action_server or direct ConnectRPC bridge mode.", "Durable TypeScript agent with pi-durable and pi-env over cw --cloud shell --stdio that survives host restarts."]
) }}

Using **OpenAI Agents SDK** or **Mastra**? You can drive Codewire sandboxes directly from tool handlers today using the [Python and TypeScript SDKs](@/reference/sdks.md) while dedicated provider packages are developed on [GitHub](https://github.com/codewiresh/codewire). For terminal agents (Claude Code, Codex, Gemini CLI, Amp, Aider), run them directly inside a [persistent Codewire session](@/agents/_index.md).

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
  titles=["Rivet sandbox-agent", "Cased sandboxes", "VibeKit"],
  hrefs=["/docs/integrations/rivet", "/docs/integrations/cased", "/docs/integrations/vibekit"],
  descriptions=["@codewire/rivet-sandbox stateless provider adapter for Rivet Actors and sandbox-agent.", "codewire-cased async SandboxProvider adapter for Cased sandboxes.Manager and CLI.", "@codewire/vibekit .withSandbox() provider for Claude Code, Codex, Gemini CLI, and OpenCode."]
) }}

Compare cross-provider cold and burst timings on the [ComputeSDK benchmarks leaderboard](https://github.com/computesdk/benchmarks). Dedicated **ComputeSDK** and **E2B-compatible gateway** adapters are tracked on [GitHub](https://github.com/codewiresh/codewire); in the meantime, all Codewire control-plane and sandbox APIs are available via the [Go, Python, TypeScript, and Rust SDKs](@/reference/sdks.md).

## 4. Developer tools

Bring cloud sandboxes and local VMs into your terminal multiplexer, workspace manager, editor, or remote cloud browser.

{{ card_grid(
  titles=["Rex", "Orca", "herdr", "Anchor Browser", "SSH & VS Code"],
  hrefs=["/docs/integrations/rex", "/docs/integrations/orca", "/docs/integrations/herdr", "/docs/integrations/anchor-browser", "/docs/access/ssh-and-vscode"],
  descriptions=["Run a persistent Rex server inside any environment over SSH, or drive cw from Rex's command palette.", "Give each Orca worktree its own Codewire local VM or cloud sandbox with the Orca plugin.", "Open durable shells and Claude Code tabs in Codewire environments from herdr.", "Pair a locked Codewire sandbox with an Anchor Browser cloud session over HTTPS, CDP, or MCP.", "Connect OpenSSH, VS Code Remote, Cursor, SFTP, and SCP directly to any environment."]
) }}
