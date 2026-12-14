---
title: Vercel AI SDK
description: Use @codewire/ai-sdk-sandbox as a drop-in HarnessAgent and Experimental_SandboxSession adapter on Codewire Linux microVMs.
updated: 2026-12-14
weight: 2
---

If you run coding harnesses (Claude Code, Codex, Pi, Deep Agents) or AI SDK sandbox tools (`@ai-sdk/tool-bash`, `generateText`, `streamText`) with the Vercel AI SDK, `@codewire/ai-sdk-sandbox` implements `HarnessV1NetworkSandboxSession` and `Experimental_SandboxSession` on top of `@codewire/sdk` as a drop-in swap for `@ai-sdk/sandbox-vercel`.

## Install

```sh
npm install @codewire/ai-sdk-sandbox @codewire/sdk
```

Source lives in [integrations/vercel-ai](https://github.com/codewiresh/codewire/tree/main/integrations/vercel-ai).

## Authentication

```sh
export CODEWIRE_API_KEY="cw_..."
```

## Quickstart with `HarnessAgent`

Swap the sandbox session factory to `createCodewireNetworkSandboxSession` and pass it into `agent.createSession`:

```ts
import { HarnessAgent } from "@ai-sdk/harness/agent";
import { claudeCode } from "@ai-sdk/harness-claude-code";
import { createCodewireNetworkSandboxSession } from "@codewire/ai-sdk-sandbox";

const agent = new HarnessAgent({
  harness: claudeCode,
  model: "claude-sonnet-4-6",
  instructions: "You are a careful coding assistant.",
});

const sandboxSession = await createCodewireNetworkSandboxSession({
  runtime: "node24",
  ports: [4000],
  networkPolicy: "web",
  resources: { cpu: 2, memoryMb: 4096, diskGb: 20 },
  template: await agent.getSandboxTemplate(),
});

const session = await agent.createSession({ sandboxSession });

try {
  const result = await agent.stream({
    session,
    prompt: "Inspect this repository, run the tests, and fix any failures.",
  });

  for await (const part of result.stream) {
    if (part.type === "text-delta") {
      process.stdout.write(part.text);
    }
  }
} finally {
  await session.destroy();
  await sandboxSession.destroy();
}
```

## Tool-safe `.restricted()` sessions

Call `sandboxSession.restricted()` to pass a frozen `Experimental_SandboxSession` view to untrusted model tool loops (see `integrations/vercel-ai/examples/quickstart.ts`). Infrastructure, port configuration, snapshot, and lifecycle methods are stripped from the restricted view:

```ts
import { createCodewireNetworkSandboxSession } from "@codewire/ai-sdk-sandbox";
import { createBashTool } from "@ai-sdk/tool-bash";
import { generateText } from "ai";

const networkSession = await createCodewireNetworkSandboxSession({
  runtime: "node24",
  ports: [3000],
});

try {
  const sandbox = networkSession.restricted();
  await sandbox.writeTextFile({
    path: "hello.txt",
    content: "hello from Codewire\n",
  });

  const result = await generateText({
    model: "anthropic/claude-sonnet-4-6",
    tools: { bash: createBashTool() },
    experimental_sandbox: sandbox,
    prompt: "Read hello.txt and write an uppercase version to HELLO.txt.",
  });
  console.log(result.text);
} finally {
  await networkSession.destroy();
}
```

## Wrap or reconnect an existing sandbox

```ts
import { Sandbox } from "@codewire/sdk";
import {
  connectCodewireNetworkSandboxSession,
  createCodewireNetworkSandboxSessionFromSandbox,
} from "@codewire/ai-sdk-sandbox";

const nativeSandbox = await Sandbox.create({ image: "node:24-slim" });
const wrapped = createCodewireNetworkSandboxSessionFromSandbox(nativeSandbox);

// Or reconnect by sandbox ID:
const reconnected = await connectCodewireNetworkSandboxSession(nativeSandbox.id);
```

## Built-in hardening

- **Path confinement:** relative and absolute paths are normalized and confined to `allowedRoots` (default `[workingDirectory]`, `/workspace`), rejecting `..` traversal, NUL/control characters, and backslash smuggling with `PathTraversalError`.
- **Symlink guards:** reads, writes, deletes, and directory listings refuse final and intermediate symlinks beneath confinement roots (`rejectSymlinks: true` by default).
- **Output and file caps:** command output (`maxOutputBytes`, default 10 MiB) and file reads/writes (`maxFileBytes`, default 16 MiB) are enforced in exact UTF-8 bytes.
- **Partial-init rollback:** if port exposure, template provisioning, or `onBootstrap` fails after sandbox creation, the adapter destroys the VM and closes the SDK transport automatically.

## Verify locally

Run the offline unit and contract suite (zero network egress on Node 22.18+):

```sh
cd integrations/vercel-ai
npm test
npm run lint
npm run typecheck
npm run build
```

Run the live integration suite against Codewire:

```sh
export CODEWIRE_API_KEY="cw_..."
npm run test:live
```
