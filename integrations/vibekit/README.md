# @codewire/vibekit

Codewire cloud sandbox provider adapter for [VibeKit](https://github.com/superagent-ai/vibekit) (`.withSandbox()` for Claude Code, Codex, Gemini CLI, and OpenCode), built on `@codewire/sdk`.

## Installation

```bash
npm install @codewire/vibekit @codewire/sdk @vibe-kit/sdk
```

Set your Codewire API key:

```bash
export CODEWIRE_API_KEY="cw_..."
# Optional defaults:
export CODEWIRE_VIBEKIT_IMAGE="registry.example.com/team/workspace:1.0"
# or: export CODEWIRE_VIBEKIT_PRESET="default"
```

## Usage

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

### Direct Sandbox Lifecycle & Preview URLs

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

## Security & Hardening

- Partial-initialization cleanup: if working-directory or initial file setup fails during `create()`, the newly created sandbox is deleted and its transport closed before re-throwing.
- Output size caps (`maxOutputBytes`, default 10 MiB) and file size caps (`maxFileBytes`, default 64 MiB) prevent runaway sandbox output or files from exhausting host memory.
- Path validation rejects NUL bytes, remote symlinks on `readFile`, directory overwrites on `writeFile`, and working-directory escapes when `restrictToWorkingDirectory` is enabled.
- Safe user/command handling validates usernames strictly and quotes shell arguments without interpolation.
- Idempotent `kill()` stops tracked background sessions best-effort, ignores already-deleted (404) sandboxes, and always closes owned SDK HTTP/2 transports.

## Offline Tests

```bash
node --test integrations/vibekit/tests/*.test.mjs
```
