---
title: VibeKit
description: Use @codewire/vibekit to run VibeKit coding agents (Claude Code, Codex, Gemini CLI, and OpenCode) inside Codewire cloud microVMs.
updated: 2026-12-14
weight: 9
---

If you run coding agents through [VibeKit](https://github.com/superagent-ai/vibekit) (`.withSandbox()`), `@codewire/vibekit` plugs Codewire cloud microVMs directly into VibeKit for Claude Code, Codex, Gemini CLI, and OpenCode.

## Install

```sh
npm install @codewire/vibekit @codewire/sdk @vibe-kit/sdk
```

Source lives in [integrations/vibekit](https://github.com/codewiresh/codewire/tree/main/integrations/vibekit).

## Authentication

```sh
export CODEWIRE_API_KEY="cw_..."
# Optional defaults:
export CODEWIRE_VIBEKIT_IMAGE="registry.example.com/team/workspace:1.0"
# or: export CODEWIRE_VIBEKIT_PRESET="default"
```

## Usage with VibeKit

```ts
import { VibeKit } from "@vibe-kit/sdk";
import { createCodewireProvider } from "@codewire/vibekit";

const codewireProvider = createCodewireProvider({
  apiKey: process.env.CODEWIRE_API_KEY,
  preset: "default",
  workingDirectory: "/workspace",
});

const vibeKit = new VibeKit()
  .withAgent({
    type: "claude",
    provider: "anthropic",
    apiKey: process.env.ANTHROPIC_API_KEY!,
    model: "claude-sonnet-4-20250514",
  })
  .withSandbox(codewireProvider);

const response = await vibeKit.generateCode({
  prompt: "Add unit tests for the parser module",
  mode: "code",
});
```

## Direct sandbox lifecycle and preview URLs

```ts
const instance = await codewireProvider.create(
  { NODE_ENV: "development" },
  "codex",
  "/workspace",
);
try {
  await instance.commands.run("npm run dev -- --port 3000", { background: true });
  const previewUrl = await instance.getHost(3000);
  console.log("Preview:", previewUrl);
} finally {
  await instance.kill();
}
```

## Security and hardening

- Partial-initialization cleanup deletes newly created sandboxes and closes SDK transports if setup fails.
- Output caps (`maxOutputBytes`, default 10 MiB) and file caps (`maxFileBytes`, default 64 MiB) bound host memory use.
- Path validation rejects NUL bytes, remote symlinks on `readFile`, directory overwrites on `writeFile`, and working-directory escapes when `restrictToWorkingDirectory` is enabled.
- Idempotent `kill()` stops tracked background sessions best-effort, ignores already-deleted (`404`) sandboxes, and closes owned SDK HTTP/2 transports.

## Verify locally

```sh
node --test integrations/vibekit/tests/*.test.mjs
```
