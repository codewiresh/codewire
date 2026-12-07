# @codewire/rivet-sandbox

Codewire cloud sandbox provider adapter for [Rivet `sandbox-agent`](https://github.com/rivet-dev/sandbox-agent) and `@rivet-dev/sandbox-adapter`, built on `@codewire/sdk`.

## Installation

```bash
npm install @codewire/rivet-sandbox @codewire/sdk
```

Set your Codewire API key:

```bash
export CODEWIRE_API_KEY="cw_..."
# Optional defaults:
export CODEWIRE_RIVET_IMAGE="registry.example.com/team/workspace:1.0"
# or: export CODEWIRE_RIVET_PRESET="default"
```

## Usage

### With Rivet `sandbox-agent`

```ts
import { codewire } from "@codewire/rivet-sandbox";

const provider = codewire({
  preset: "default",
  agentPort: 2468,
  portAccess: "private",
});

// Stateless provider lifecycle (compatible with Rivet Actors & sandbox-agent):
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

## Security & Hardening

- Stateless provider: no per-Actor handles are cached in the provider; temporary SDK HTTP/2 transports are always closed in `finally` blocks.
- Partial-initialization cleanup: if port exposure, daemon launch, or health verification fails during `create()`, the newly created sandbox is deleted and closed before re-throwing.
- Safe argument arrays: the `sandbox-agent` daemon is always launched as an explicit `argv` array (never shell-interpolated); optional `user` overrides are strictly validated and shell-quoted.
- Output & file size caps (`maxOutputBytes`, default 10 MiB; `maxFileBytes`, default 64 MiB), NUL-byte checks, remote symlink refusal on `readFile`, directory overwrite protection on `writeFile`, and optional `restrictToWorkingDirectory` path confinement.

## Offline Tests

```bash
node --test integrations/rivet/tests/*.test.mjs
```
