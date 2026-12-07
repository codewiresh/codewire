import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CodewireSandboxError,
  SandboxInitRollbackError,
  connectCodewireNetworkSandboxSession,
  createCodewireNetworkSandboxSession,
  createCodewireNetworkSandboxSessionFromSandbox,
  resolveRuntimeImage,
  type HarnessV1NetworkSandboxSession,
  type HarnessV1SandboxTemplate,
} from "../src/index.ts";
import { FakeCodewireSandbox, FakeSandboxFactory } from "./fake-sandbox.ts";

describe("factory: provisioning, runtime mapping, templates, and clean rollback", () => {
  it("resolves shorthand runtime aliases and preserves explicit image references", () => {
    assert.equal(resolveRuntimeImage("node24"), "node:24-slim");
    assert.equal(resolveRuntimeImage("python3.12"), "python:3.12-slim");
    assert.equal(resolveRuntimeImage("ghcr.io/org/custom:v1"), "ghcr.io/org/custom:v1");
    assert.throws(() => resolveRuntimeImage("   "), CodewireSandboxError);
  });

  it("creates a sandbox, applies template files/commands/hooks, and exposes ports", async () => {
    const order: string[] = [];
    const factory = new FakeSandboxFactory(() => ({
      onRun: (cmd) => {
        order.push(`cmd:${Array.isArray(cmd) ? cmd.join(" ") : cmd}`);
        return { exitCode: 0, stdout: "ok\n", stderr: "" };
      },
    }));

    const template: HarnessV1SandboxTemplate = {
      id: "claude-code-v1",
      ports: [4000],
      env: { HARNESS_MODE: "bridge" },
      files: [
        { path: ".harness/config.json", content: '{"bridgePort":4000}\n' },
      ],
      setupCommands: [["npm", "--version"]],
      commands: ["echo ready"],
      async prepare(session) {
        order.push(`prepare:${session.id}`);
        await session.writeTextFile({ path: ".harness/prepared", content: "yes" });
      },
      async onBootstrap(session) {
        order.push(`template-bootstrap:${session.id}`);
      },
    };

    const session = await createCodewireNetworkSandboxSession({
      runtime: "node24",
      ports: [3000],
      env: { EXTRA: "1" },
      resources: { cpu: 2, memoryMb: 4096, diskGb: 20 },
      networkPolicy: "web",
      timeout: 1800,
      template,
      sandboxFactory: factory,
      async onBootstrap(s) {
        order.push(`options-bootstrap:${s.id}`);
      },
    });

    assert.equal(factory.createdCalls.length, 1);
    assert.equal(factory.createdCalls[0]!.image, "node:24-slim");
    assert.deepEqual(factory.createdCalls[0]!.env, { HARNESS_MODE: "bridge", EXTRA: "1" });
    assert.equal(factory.createdCalls[0]!.networkPolicy, "web");
    assert.equal(factory.createdCalls[0]!.labels?.["codewire.integration"], "vercel-ai-sdk");
    assert.equal(factory.createdCalls[0]!.labels?.["ai-sdk.template"], "claude-code-v1");
    assert.deepEqual([...session.ports], [4000, 3000]);
    assert.equal(await session.readTextFile({ path: ".harness/config.json" }), '{"bridgePort":4000}\n');
    assert.equal(await session.readTextFile({ path: ".harness/prepared" }), "yes");
    assert.deepEqual(order, [
      "cmd:npm --version",
      "cmd:echo ready",
      `prepare:${session.id}`,
      `template-bootstrap:${session.id}`,
      `options-bootstrap:${session.id}`,
    ]);

    await session.destroy();
  });

  it("rolls back cleanly (deletes sandbox & closes transport) on failed port exposure", async () => {
    const factory = new FakeSandboxFactory(() => ({ failExposePort: 4000 }));
    await assert.rejects(
      () =>
        createCodewireNetworkSandboxSession({
          runtime: "node24",
          ports: [3000, 4000],
          sandboxFactory: factory,
        }),
      /failed to expose port 4000/,
    );
    assert.equal(factory.createdSandboxes.length, 1);
    assert.equal(factory.createdSandboxes[0]!.deleted, true);
    assert.equal(factory.createdSandboxes[0]!.closed, true);
  });

  it("rolls back cleanly on template bootstrap command failure or hook throw", async () => {
    const factoryCmd = new FakeSandboxFactory(() => ({
      onRun: () => ({ exitCode: 2, stdout: "", stderr: "install failed" }),
    }));
    await assert.rejects(
      () =>
        createCodewireNetworkSandboxSession({
          runtime: "node24",
          template: { commands: ["bad-install"] },
          sandboxFactory: factoryCmd,
        }),
      /exit code 2: install failed/,
    );
    assert.equal(factoryCmd.createdSandboxes[0]!.deleted, true);
    assert.equal(factoryCmd.createdSandboxes[0]!.closed, true);

    const factoryHook = new FakeSandboxFactory();
    await assert.rejects(
      () =>
        createCodewireNetworkSandboxSession({
          runtime: "node24",
          template: {
            prepare() {
              throw new Error("prepare exploded");
            },
          },
          sandboxFactory: factoryHook,
        }),
      /prepare exploded/,
    );
    assert.equal(factoryHook.createdSandboxes[0]!.deleted, true);
    assert.equal(factoryHook.createdSandboxes[0]!.closed, true);
  });

  it("surfaces SandboxInitRollbackError when both init and rollback delete fail", async () => {
    const factory = new FakeSandboxFactory(() => ({
      failExposePort: 4000,
      failDelete: new Error("delete RPC unavailable"),
    }));
    await assert.rejects(
      () =>
        createCodewireNetworkSandboxSession({
          runtime: "node24",
          ports: [4000],
          sandboxFactory: factory,
        }),
      (err: unknown) => {
        assert.ok(err instanceof SandboxInitRollbackError);
        assert.match((err.cause as Error).message, /failed to expose port 4000/);
        assert.match((err.rollbackError as Error).message, /delete RPC unavailable/);
        return true;
      },
    );
    assert.equal(factory.createdSandboxes[0]!.closed, true);
  });

  it("connects to an existing sandbox, reconciles ports, and wraps native sandboxes", async () => {
    const factory = new FakeSandboxFactory();
    const existing = new FakeCodewireSandbox("sbx_existing_42");
    await existing.ports.expose(3000, { access: "private" });
    factory.registerExisting(existing);

    const connected = await connectCodewireNetworkSandboxSession("sbx_existing_42", {
      sandboxFactory: factory,
      ports: [4000],
    });
    assert.equal(connected.id, "sbx_existing_42");
    assert.deepEqual([...connected.ports], [4000]);
    assert.deepEqual(
      (await existing.ports.list()).map((p) => p.port),
      [4000],
    );

    const wrapped = createCodewireNetworkSandboxSessionFromSandbox(existing, {
      ownsSandbox: false,
    });
    assert.equal(wrapped.id, "sbx_existing_42");
    await wrapped.destroy();
    assert.equal(existing.deleted, false);
  });
});

describe("contract: simulated Vercel AI SDK HarnessAgent end-to-end flow", () => {
  it("completes template -> create -> bridge spawn -> restricted tool loop -> stream -> destroy", async () => {
    const factory = new FakeSandboxFactory(() => ({
      onRun: (cmd, opts, sbx) => {
        const text = typeof cmd === "string" ? cmd : cmd.join(" ");
        if (text === "node app.js") {
          return { exitCode: 0, stdout: "sum=42\n", stderr: "" };
        }
        if (text.startsWith("test -f ")) {
          return { exitCode: 0, stdout: `checked in ${opts.cwd} (${sbx.id})\n`, stderr: "" };
        }
        return { exitCode: 0, stdout: `ran:${text}\n`, stderr: "" };
      },
      onSpawn: (_cmd, _opts, handle) => {
        setTimeout(() => {
          handle.pushOutput("stdout", "bridge listening on :4000\n");
        }, 5);
      },
    }));

    // Simulated HarnessAgent.getSandboxTemplate() + createSession({ sandboxSession }).
    const template: HarnessV1SandboxTemplate = {
      id: "harness-codex-v1",
      ports: [4000],
      files: {
        ".harness/bootstrap.sh": "#!/bin/sh\necho bootstrapped\n",
      },
      commands: ["sh .harness/bootstrap.sh"],
    };

    const sandboxSession: HarnessV1NetworkSandboxSession =
      await createCodewireNetworkSandboxSession({
        runtime: "node24",
        ports: [4000],
        template,
        pollIntervalMs: 5,
        sandboxFactory: factory,
      });

    try {
      // 1. Harness starts its internal bridge server and resolves the ws endpoint.
      const bridge = await sandboxSession.spawn({
        command: ["node", "-e", "startBridge(4000)"],
      });
      const reader = bridge.stdout.getReader();
      const firstChunk = await reader.read();
      reader.releaseLock();
      assert.equal(firstChunk.done, false);
      assert.equal(new TextDecoder().decode(firstChunk.value), "bridge listening on :4000\n");

      const endpoint = await sandboxSession.getPortEndpoint({ port: 4000, protocol: "wss" });
      assert.match(endpoint.url, /^wss:\/\/4000-sbx_fake_1\.preview\.codewire\.example\/$/);

      // 2. Harness passes the restricted() tool-safe view to model tool execution.
      const toolSandbox = sandboxSession.restricted();
      await toolSandbox.writeTextFile({ path: "app.js", content: "console.log('sum=42');\n" });
      const runRes = await toolSandbox.run({ command: "node app.js" });
      assert.equal(runRes.exitCode, 0);
      assert.equal(runRes.stdout, "sum=42\n");
    } finally {
      await sandboxSession.destroy();
    }

    assert.equal(factory.createdSandboxes[0]!.deleted, true);
    assert.equal(factory.createdSandboxes[0]!.closed, true);
    assert.equal(factory.createdSandboxes[0]!.spawnedHandles[0]!.killed, true);
  });
});
