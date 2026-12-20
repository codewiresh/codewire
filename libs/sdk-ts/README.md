# @codewire/sdk

The TypeScript SDK for [Codewire](https://codewire.sh): create cloud sandboxes for agents and developers, run streaming and background commands, read and write files, expose ports, capture snapshots, and manage presets, secrets, credentials, and API keys.

```sh
npm install @codewire/sdk
```

Ships compiled dual ESM and CommonJS exports (`import` and `require`) with TypeScript declarations for Node.js 22+ and `tsx`.

## Quickstart (`client.sandboxes`)

`client.sandboxes` (camelCase) is the primary ergonomic API for creating and operating cloud sandboxes. You can also use the static `Sandbox.create` / `Sandbox.get` / `Sandbox.list` helpers directly.

```ts
import { Codewire } from "@codewire/sdk";

// Reads settings from CODEWIRE_API_KEY (or CODEWIRE_JWT_TOKEN + CODEWIRE_ORGANIZATION_ID),
// .env.local, or .env when options are not passed.
const client = new Codewire();

const sandbox = await client.sandboxes.create({
  image: "python:3.12-slim",
  resources: { cpu: 2, memoryMb: 2048 },
});

try {
  // Run commands with live stdout/stderr streaming
  const result = await sandbox.commands.run("python3 --version", {
    onStdout: (chunk) => process.stdout.write(chunk),
  });
  console.log("exit:", result.exitCode);

  // Run stateful Python or JavaScript/TypeScript code with persistent memory across calls
  await sandbox.runCode("x = 41");
  const exec = await sandbox.runCode("print('computing')\nx + 1");
  console.log(exec.stdout, exec.text); // "computing\n" "42"
  const jsCtx = await sandbox.createCodeContext({ language: "typescript" });
  const jsExec = await sandbox.runCode("const n: number = 21; n * 2", { context: jsCtx });
  console.log(jsExec.text); // "42"
  await sandbox.closeCodeContexts();

  // Run a durable managed session with cursor-based output, restart, and live attach
  const session = await sandbox.sessions.launch({
    command: ["python3", "-m", "http.server", "8000"],
    name: "web-server",
    endAfterDetachedSeconds: 3600,
  });
  const output = await session.readOutput({ offset: 0n, maxBytes: 4096 });
  console.log("logs:", output.chunks.map((c) => c.text).join(""));
  await session.restart();
  const url = await sandbox.ports.url(8000);
  console.log("preview:", url);
  await session.stop();

  // Read, write, stat, and batch-write files
  await sandbox.files.writeMany([
    { path: "/workspace/hello.txt", data: "hello from Codewire\n" },
  ]);
  if (await sandbox.files.exists("/workspace/hello.txt")) {
    const info = await sandbox.files.stat("/workspace/hello.txt");
    const content = await sandbox.files.read("/workspace/hello.txt");
    console.log(info.size, content);
  }

  // Stop/start lifecycle and hosted disk snapshots
  const snap = await sandbox.snapshot("checkpoint-1");
  console.log("snapshot:", snap.id);
} finally {
  await sandbox.delete();
  client.close();
}
```

## Artifacts (`client.artifacts`)

Publish, list, inspect, share, download (with SHA-256 verification), hand off to a Sandbox, and delete immutable versioned artifacts:

```ts
const uploaded = await client.artifacts.upload("report.md", "# Build Report\nAll checks passed.\n", {
  title: "Build Report",
});
console.log(uploaded.viewerUrl);

const listed = await client.artifacts.list({ limit: 20 });
const detail = await client.artifacts.get(uploaded.artifact.id);
await client.artifacts.updateVisibility(uploaded.artifact.id, "org_members");

const { version, data } = await client.artifacts.download(uploaded.artifact.id);
await client.artifacts.sendToSandbox(uploaded.artifact.id, sandbox.id, {
  destinationPath: "/workspace/report.md",
});
await client.artifacts.delete(uploaded.artifact.id);
```

## Personal profiles

With a user token in `CODEWIRE_JWT_TOKEN`, pass `profile` and `confirmPersonalCredentials: true` to attach a personal credential profile in one call. The SDK resolves the profile's current revision and pins it automatically; credentials stay behind the proxy as placeholders only. API keys and unconfirmed calls are refused before any request.

```ts
const sandbox = await client.sandboxes.create({
  image: "workspace",
  workingDirectory: "/workspace",
  profile: "work",
  confirmPersonalCredentials: true,
  secrets: "my-project",
});
```

Pass `secrets` (`"my-project"`, `"my-project/prod"`, or `{ project, environment, organization }`) with either an API key or a user token to attach application or host-bound secrets.

## Settings

Each setting comes from the client's options, then the process environment, then `.env.local` and `.env` in the working directory, then its default:

| Option | Variable | Default |
| --- | --- | --- |
| `apiKey` | `CODEWIRE_API_KEY` | none |
| `jwtToken` | `CODEWIRE_JWT_TOKEN` | none |
| `organizationId` | `CODEWIRE_ORGANIZATION_ID`, or `CODEWIRE_ORG_ID` | none |
| `apiUrl` | `CODEWIRE_API_URL`, or `CODEWIRE_SERVER_URL` | `https://codewire.sh` |

- Sign in with an API key, or with a user token (`export CODEWIRE_JWT_TOKEN=$(cw auth token --expires 30)`) and an organization. The key or token comes as a unit from the highest source that sets either, and the key wins within it. A key or token in a lower source is ignored with a `CODEWIRE_SETTINGS` warning (naming the variable, never its value) when it differs from the chosen credential; passing the same value already set in the environment (for example `new Codewire({ apiKey: process.env.CODEWIRE_API_KEY })`) emits no warning.
- The organization comes from the highest source that sets one, among the key or token's own source and those above it. So one passed in code always wins, and the environment beats `.env`. Only when none of those sets one is it taken from a lower source, with a warning that names the variable, never its value.
- With neither, or with a user token and no organization, `new Codewire()` throws before any request and names the variable to set.
- The server is never read from a `.env` file, so a file in a checkout can't send your key elsewhere. One found there is ignored, with a warning.
- `orgId` and `baseUrl` still work as older names of `organizationId` and `apiUrl`.

## Low-level / legacy API (`client.environments`)

`client.environments` (snake_case request/response fields) remains available as the low-level compatibility surface for direct control-plane operations (such as resizing, startup scripts, source updates, desktop, and runtime management) and for existing callers. New application code should prefer `client.sandboxes`.

It needs Node.js 22 or later. The [documentation](https://codewire.sh/docs) covers creating an API key, issuing user tokens, and every client.

MIT licensed. The source is in [codewiresh/codewire](https://github.com/codewiresh/codewire/tree/main/libs/sdk-ts).
