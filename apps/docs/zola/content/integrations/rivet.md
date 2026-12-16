---
title: Rivet sandbox-agent
description: Connect Rivet Actors and sandbox-agent to Codewire cloud microVMs using the stateless @codewire/rivet-sandbox provider adapter.
updated: 2026-12-16
weight: 7
---

`@codewire/rivet-sandbox` is a stateless Codewire provider for [Rivet `sandbox-agent`](https://github.com/rivet-dev/sandbox-agent) and `@rivet-dev/sandbox-adapter`, built on `@codewire/sdk`. Because it caches no per-Actor handles in memory, Actors can sleep, wake, and reconnect to the in-VM `sandbox-agent` daemon cleanly.

## Install

```sh
npm install @codewire/rivet-sandbox @codewire/sdk
```

Source lives in [integrations/rivet](https://github.com/codewiresh/codewire/tree/main/integrations/rivet).

## Authentication

```sh
export CODEWIRE_API_KEY="cw_..."
# Optional defaults:
export CODEWIRE_RIVET_IMAGE="registry.example.com/team/workspace:1.0"
# or: export CODEWIRE_RIVET_PRESET="default"
```

## Usage with Rivet `sandbox-agent`

```ts
import { codewire } from "@codewire/rivet-sandbox";

const provider = codewire({
  preset: "default",
  agentPort: 2468,
  portAccess: "private",
});

// Stateless provider lifecycle (compatible with Rivet Actors and sandbox-agent):
const sandboxId = await provider.create({ actorId: "actor-42" });
const url = await provider.getUrl(sandboxId);

// Auto-recover the sandbox-agent daemon after sleep or crash:
await provider.ensureServer(sandboxId);

// Connect to run commands or inspect files:
const sandbox = await provider.connect({ actorId: "actor-42" }, sandboxId);
if (sandbox) {
  const result = await sandbox.exec(["ls", "-la"]);
  console.log(result.stdout);
  sandbox.close();
}

await provider.destroy(sandboxId);
```

## Security and hardening

- **Stateless lifecycle:** temporary SDK HTTP/2 transports are always closed in `finally` blocks.
- **Partial-init cleanup:** if port exposure, daemon launch, or health verification fails during `create()`, the newly created sandbox is deleted and closed before rethrowing.
- **Explicit argv launch:** the `sandbox-agent` daemon is always launched as an explicit `argv` array (never shell-interpolated); optional `user` overrides are validated and shell-quoted.
- **Byte and path guards:** output caps (`maxOutputBytes`, default 10 MiB), file caps (`maxFileBytes`, default 64 MiB), NUL-byte checks, remote symlink refusal on `readFile`, directory overwrite protection on `writeFile`, and optional `restrictToWorkingDirectory` path confinement.

## Verify locally

```sh
node --test integrations/rivet/tests/*.test.mjs
```
