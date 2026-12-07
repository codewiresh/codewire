# Codewire for Vercel AI SDK (`@codewire/ai-sdk-sandbox`)

A TypeScript network sandbox session adapter on top of `@codewire/sdk` implementing
the Vercel AI SDK `HarnessAgent` (`HarnessV1NetworkSandboxSession`) and
`Experimental_SandboxSession` contracts — a drop-in swap for
`@ai-sdk/sandbox-vercel`.

Run coding harnesses (Claude Code, Codex, Pi, Deep Agents) and AI SDK sandbox tools
(`@ai-sdk/tool-bash`, `generateText`, `streamText`) inside isolated
[Codewire](https://codewire.sh) Linux microVMs.

## Install

```sh
npm install @codewire/ai-sdk-sandbox @codewire/sdk
```

## Authentication

Set your Codewire API key (or sign in via standard `@codewire/sdk` settings):

```sh
export CODEWIRE_API_KEY="<your-codewire-api-key>"
# Optional: override the default https://codewire.sh control plane
# export CODEWIRE_API_URL="https://codewire.sh"
```

## Quickstart: `HarnessAgent` one-line swap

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

## Usage with `generateText` / `streamText` tools (`.restricted()`)

Use `sandboxSession.restricted()` to pass a frozen, tool-safe
`Experimental_SandboxSession` view to untrusted model tool loops. Infrastructure,
port configuration, snapshot, and lifecycle methods are stripped from the restricted
view:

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

## Wrapping or reconnecting existing sandboxes

```ts
import { Sandbox } from "@codewire/sdk";
import {
  connectCodewireNetworkSandboxSession,
  createCodewireNetworkSandboxSessionFromSandbox,
} from "@codewire/ai-sdk-sandbox";

// Wrap an already-created @codewire/sdk Sandbox:
const nativeSandbox = await Sandbox.create({ image: "node:24-slim" });
const wrapped = createCodewireNetworkSandboxSessionFromSandbox(nativeSandbox);

// Or reconnect by sandbox ID:
const reconnected = await connectCodewireNetworkSandboxSession(nativeSandbox.id);
```

## Security hardening

- **Path confinement:** Relative and absolute paths are normalized and confined to
  `allowedRoots` (defaults to `[workingDirectory]`, `/workspace`). Traversal via
  `..`, NUL/control characters, and backslash smuggling raise `PathTraversalError`.
- **Symlink guards:** Reads, writes, deletes, and directory listings refuse final
  and intermediate symlinks beneath confinement roots (`rejectSymlinks: true` by
  default) and validate all remote directory entry names.
- **Output & file byte caps:** Command output (`maxOutputBytes`, default 10 MiB)
  and file reads/writes (`maxFileBytes`, default 16 MiB) are enforced in exact UTF-8
  bytes on both unary commands and streaming processes/files.
- **Safe argument handling:** Array commands and `{ command, args }` bypass `/bin/sh`
  entirely; `shellQuote` and `shellJoin` provide POSIX single-quote escaping when
  shell composition is needed.
- **Clean rollback on partial init:** If port exposure, template provisioning, or
  `onBootstrap` fails after sandbox creation, the adapter automatically destroys the
  VM and closes the SDK transport before rethrowing.

## Development & testing

Run the 100% offline unit & contract suite (zero network egress, zero `node_modules`
required on Node >= 22.18):

```sh
npm test
npm run lint
npm run typecheck
npm run build
```

Run the gated live integration test suite against `codewire.sh`:

```sh
export CODEWIRE_API_KEY="<your-codewire-api-key>"
npm run test:live
```
