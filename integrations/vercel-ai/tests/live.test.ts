/**
 * Gated live integration test suite against a real Codewire control plane
 * (default: https://codewire.sh).
 *
 * Skipped automatically unless BOTH `CODEWIRE_LIVE_TESTS=1` and
 * `CODEWIRE_API_KEY` (or `CODEWIRE_JWT_TOKEN`) are present in the environment.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createCodewireNetworkSandboxSession } from "../src/index.ts";

const liveEnabled =
  process.env.CODEWIRE_LIVE_TESTS === "1" &&
  Boolean(process.env.CODEWIRE_API_KEY || process.env.CODEWIRE_JWT_TOKEN);

const liveSkipReason = liveEnabled
  ? false
  : "Set CODEWIRE_LIVE_TESTS=1 and CODEWIRE_API_KEY (or CODEWIRE_JWT_TOKEN) to run live Codewire tests";

describe("live: CodewireNetworkSandboxSession end-to-end", { skip: liveSkipReason }, () => {
  it("creates a live sandbox, exercises files, streaming spawn, port endpoint, and destroys cleanly", async () => {
    const session = await createCodewireNetworkSandboxSession({
      image: process.env.CODEWIRE_LIVE_IMAGE ?? "node:24-slim",
      preset: process.env.CODEWIRE_LIVE_PRESET,
      ports: [4000],
      timeout: 300,
      labels: { "codewire.test": "vercel-ai-live" },
    });

    try {
      const restricted = session.restricted();
      await restricted.writeTextFile({
        path: "hello.mjs",
        content: 'console.log("hello-from-codewire");\n',
      });

      const readBack = await restricted.readTextFile({ path: "hello.mjs" });
      assert.equal(readBack, 'console.log("hello-from-codewire");\n');

      const runResult = await restricted.run({ command: ["node", "hello.mjs"] });
      assert.equal(runResult.exitCode, 0);
      assert.equal(runResult.stdout.trim(), "hello-from-codewire");

      const proc = await restricted.spawn({
        command: ["node", "-e", 'console.log("stream-ok")'],
      });
      const waited = await proc.wait({ timeoutMs: 30_000 });
      assert.equal(waited.exitCode, 0);
      assert.equal(waited.stdout.trim(), "stream-ok");

      const endpoint = await session.getPortEndpoint({ port: 4000, protocol: "https" });
      assert.match(endpoint.url, /^https:\/\//);
    } finally {
      await session.destroy();
    }
  });
});
