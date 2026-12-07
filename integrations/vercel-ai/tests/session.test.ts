import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CodewireNetworkSandboxSession,
  CodewireSandboxError,
  OutputLimitExceededError,
  PathTraversalError,
  SandboxDestroyedError,
} from "../src/index.ts";
import { FakeCodewireSandbox } from "./fake-sandbox.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

async function drainText(stream: ReadableStream<Uint8Array>): Promise<string> {
  const reader = stream.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    total += value.byteLength;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    merged.set(part, offset);
    offset += part.byteLength;
  }
  return textDecoder.decode(merged);
}

describe("CodewireNetworkSandboxSession: command execution & streaming", () => {
  it("runs string, argv, and command+args with cwd confinement and env", async () => {
    const fake = new FakeCodewireSandbox("sbx_exec_1", {
      onRun: (cmd, opts) => ({
        exitCode: 0,
        stdout: JSON.stringify({ cmd, cwd: opts.cwd, env: opts.env, timeout: opts.timeout }),
        stderr: "",
      }),
    });
    const session = new CodewireNetworkSandboxSession(fake);

    const r1 = await session.run({
      command: "echo hi",
      workingDirectory: "sub",
      env: { NODE_ENV: "test" },
      timeoutMs: 2500,
    });
    assert.equal(r1.exitCode, 0);
    assert.deepEqual(JSON.parse(r1.stdout), {
      cmd: "echo hi",
      cwd: "/workspace/sub",
      env: { NODE_ENV: "test" },
      timeout: 2.5,
    });

    const r2 = await session.run({ command: "git", args: ["status", "--short"] });
    assert.deepEqual(JSON.parse(r2.stdout).cmd, ["git", "status", "--short"]);

    await assert.rejects(
      () => session.run({ command: "ls", workingDirectory: "../../etc" }),
      PathTraversalError,
    );
  });

  it("enforces maxOutputBytes on run() for both throw and truncate policies", async () => {
    const fake = new FakeCodewireSandbox("sbx_cap", {
      onRun: () => ({ exitCode: 0, stdout: "abcdefghij", stderr: "klmno" }),
    });

    const throwing = new CodewireNetworkSandboxSession(fake, { maxOutputBytes: 12 });
    await assert.rejects(
      () => throwing.run({ command: "big" }),
      (err: unknown) => {
        assert.ok(err instanceof OutputLimitExceededError);
        assert.equal(err.actualBytes, 15);
        assert.equal(err.truncatedStdout, "abcdefghij");
        assert.equal(err.truncatedStderr, "kl");
        return true;
      },
    );

    const truncating = new CodewireNetworkSandboxSession(fake, {
      maxOutputBytes: 12,
      outputOverflow: "truncate",
    });
    const res = await truncating.run({ command: "big" });
    assert.deepEqual(res, { exitCode: 0, stdout: "abcdefghij", stderr: "kl" });
  });

  it("honors abortSignal before and during run()", async () => {
    const fake = new FakeCodewireSandbox("sbx_abort", {
      onRun: () => new Promise(() => {}),
    });
    const session = new CodewireNetworkSandboxSession(fake);

    const preAborted = new AbortController();
    preAborted.abort(new Error("cancelled early"));
    await assert.rejects(
      () => session.run({ command: "sleep 10", abortSignal: preAborted.signal }),
      /cancelled early/,
    );
    assert.equal(fake.commandCalls.length, 0);

    const midFlight = new AbortController();
    const pending = session.run({ command: "sleep 10", abortSignal: midFlight.signal });
    setTimeout(() => midFlight.abort(), 15);
    await assert.rejects(() => pending, (err: unknown) => (err as Error).name === "AbortError");
  });

  it("spawns streaming background processes with stdout, stderr, stdin, wait, and kill", async () => {
    const fake = new FakeCodewireSandbox("sbx_spawn", {
      onSpawn: (_cmd, _opts, handle) => {
        setTimeout(() => {
          handle.pushOutput("stdout", "chunk-1\n");
          handle.pushOutput("stderr", "warn-1\n");
        }, 10);
        setTimeout(() => {
          handle.pushOutput("stdout", "chunk-2\n");
          handle.finish(0);
        }, 25);
      },
    });
    const session = new CodewireNetworkSandboxSession(fake, { pollIntervalMs: 5 });

    const proc = await session.spawn({
      command: ["node", "server.js"],
      stdin: true,
    });
    assert.ok(proc.stdin !== null);

    const writer = proc.stdin.getWriter();
    await writer.write(textEncoder.encode("hello-stdin\n"));
    await writer.close();

    const [stdoutText, stderrText, exitCode, waited] = await Promise.all([
      drainText(proc.stdout),
      drainText(proc.stderr),
      proc.exited,
      proc.wait(),
    ]);

    assert.equal(exitCode, 0);
    assert.equal(stdoutText, "chunk-1\nchunk-2\n");
    assert.equal(stderrText, "warn-1\n");
    assert.deepEqual(waited, { exitCode: 0, stdout: "chunk-1\nchunk-2\n", stderr: "warn-1\n" });
    assert.equal(
      textDecoder.decode(fake.spawnedHandles[0]!.stdinReceived[0]!),
      "hello-stdin\n",
    );
  });

  it("kills spawned process when abortSignal fires or output cap overflows", async () => {
    const fake = new FakeCodewireSandbox("sbx_spawn_kill", {
      onSpawn: (_cmd, _opts, handle) => {
        handle.pushOutput("stdout", "0123456789abcdef");
      },
    });
    const session = new CodewireNetworkSandboxSession(fake, {
      pollIntervalMs: 5,
      maxOutputBytes: 8,
    });

    const proc = await session.spawn({ command: "yes" });
    await assert.rejects(() => proc.exited, OutputLimitExceededError);
    assert.equal(fake.spawnedHandles[0]!.killed, true);

    const fake2 = new FakeCodewireSandbox("sbx_spawn_abort", {
      onSpawn: () => {
        // Stay running until killed.
      },
    });
    const session2 = new CodewireNetworkSandboxSession(fake2, { pollIntervalMs: 5 });
    const ac = new AbortController();
    const proc2 = await session2.spawn({ command: "tail -f /dev/null", abortSignal: ac.signal });
    setTimeout(() => ac.abort(), 15);
    const code = await proc2.exited;
    assert.equal(code, 137);
    assert.equal(fake2.spawnedHandles[0]!.killed, true);
  });
});

describe("CodewireNetworkSandboxSession: filesystem, symlinks, and caps", () => {
  it("supports full text, binary, and stream read/write, stat, listDirectory, delete, remove", async () => {
    const fake = new FakeCodewireSandbox("sbx_fs");
    const session = new CodewireNetworkSandboxSession(fake);

    assert.equal(await session.readTextFile({ path: "missing.txt" }), null);
    assert.equal(await session.readBinaryFile({ path: "missing.txt" }), null);
    assert.equal(await session.readFile({ path: "missing.txt" }), null);
    assert.equal(await session.stat({ path: "missing.txt" }), null);
    assert.equal(await session.listDirectory({ path: "missing-dir" }), null);
    assert.equal(await session.exists({ path: "missing.txt" }), false);
    assert.equal(await session.deleteFile({ path: "missing.txt" }), false);

    await session.makeDirectory({ path: "src/utils" });
    await session.writeTextFile({ path: "src/utils/notes.txt", content: "alpha\nbeta\ngamma\ndelta" });
    assert.equal(await session.exists({ path: "src/utils/notes.txt" }), true);
    assert.equal(
      await session.readTextFile({ path: "src/utils/notes.txt", startLine: 2, endLine: 3 }),
      "beta\ngamma",
    );

    const payloadStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(textEncoder.encode("stream-"));
        controller.enqueue(textEncoder.encode("bytes"));
        controller.close();
      },
    });
    await session.writeFile({ path: "src/streamed.bin", content: payloadStream });
    const readBackStream = await session.readFile({ path: "src/streamed.bin" });
    assert.ok(readBackStream !== null);
    assert.equal(await drainText(readBackStream), "stream-bytes");

    const fileStat = await session.stat({ path: "src/streamed.bin" });
    assert.deepEqual(fileStat, { type: "file", size: 12 });
    const dirStat = await session.stat({ path: "src/utils" });
    assert.deepEqual(dirStat, { type: "directory", size: 0 });

    const listing = await session.listDirectory({ path: "src" });
    assert.deepEqual(listing, [
      { name: "streamed.bin", type: "file", size: 12 },
      { name: "utils", type: "directory", size: 0 },
    ]);

    assert.equal(await session.deleteFile({ path: "src/streamed.bin" }), true);
    assert.equal(await session.exists({ path: "src/streamed.bin" }), false);

    await assert.rejects(() => session.deleteFile({ path: "src/utils" }), CodewireSandboxError);
    await session.remove({ path: "src", recursive: true });
    assert.equal(await session.exists({ path: "src" }), false);
  });

  it("blocks symlink escapes, poisoned directory entries, root deletion, and oversized files", async () => {
    const fake = new FakeCodewireSandbox("sbx_sec");
    fake.addSymlink("/workspace/escape-link", "/etc");
    fake.addFile("/workspace/escape-link/passwd", "root:x:0:0");
    fake.addFile("/workspace/huge.bin", "0123456789abcdef", 100);
    fake.addDir("/workspace/poisoned");
    fake.injectListing("/workspace/poisoned", [
      { name: "../outside", is_dir: false, size: 10 },
    ]);

    const session = new CodewireNetworkSandboxSession(fake, { maxFileBytes: 12 });

    // Final symlink stat reports type "other", while read/write/delete refuse symlinks.
    assert.deepEqual(await session.stat({ path: "escape-link" }), { type: "other", size: 0 });
    await assert.rejects(() => session.readTextFile({ path: "escape-link" }), PathTraversalError);
    await assert.rejects(
      () => session.writeTextFile({ path: "escape-link", content: "nope" }),
      PathTraversalError,
    );
    await assert.rejects(
      () => session.readTextFile({ path: "escape-link/passwd" }),
      PathTraversalError,
    );
    await assert.rejects(
      () => session.writeTextFile({ path: "escape-link/new.txt", content: "nope" }),
      PathTraversalError,
    );
    await assert.rejects(
      () => session.listDirectory({ path: "poisoned" }),
      PathTraversalError,
    );
    await assert.rejects(() => session.remove({ path: "." }), PathTraversalError);
    await assert.rejects(() => session.remove({ path: "/workspace", recursive: true }), PathTraversalError);
    await assert.rejects(() => session.readBinaryFile({ path: "huge.bin" }), OutputLimitExceededError);
    await assert.rejects(
      () => session.writeTextFile({ path: "too-big.txt", content: "0123456789abcdef" }),
      OutputLimitExceededError,
    );
  });
});

describe("CodewireNetworkSandboxSession: restricted(), ports, and lifecycle", () => {
  it("restricted() strips all network, port, and lifecycle controls and stays frozen", async () => {
    const fake = new FakeCodewireSandbox("sbx_restricted");
    const network = new CodewireNetworkSandboxSession(fake);
    const restricted = network.restricted();

    assert.equal(Object.isFrozen(restricted), true);
    assert.equal(restricted, network.restricted());
    assert.equal("id" in restricted, false);
    assert.equal("ports" in restricted, false);
    assert.equal("setPorts" in restricted, false);
    assert.equal("getPortEndpoint" in restricted, false);
    assert.equal("getPortUrl" in restricted, false);
    assert.equal("stop" in restricted, false);
    assert.equal("destroy" in restricted, false);
    assert.equal("snapshot" in restricted, false);
    assert.equal("sandbox" in restricted, false);

    await restricted.writeTextFile({ path: "hello.txt", content: "hi" });
    assert.equal(await restricted.readTextFile({ path: "hello.txt" }), "hi");
    await assert.rejects(() => restricted.readTextFile({ path: "/etc/hosts" }), PathTraversalError);

    await network.destroy();
    await assert.rejects(() => restricted.readTextFile({ path: "hello.txt" }), SandboxDestroyedError);
  });

  it("manages ports, protocol rewriting, headers, stop, snapshot, extendTimeout, and idempotent destroy", async () => {
    const fake = new FakeCodewireSandbox("sbx_net", {
      onSpawn: () => {
        // Long-running background server.
      },
    });
    const session = new CodewireNetworkSandboxSession(fake, {
      pollIntervalMs: 5,
      portAccess: "private",
      portHeaders: { "X-Bridge-Auth": "token-123" },
    });

    await session.setPorts([3000, 4000]);
    assert.deepEqual([...session.ports], [3000, 4000]);

    const wsEndpoint = await session.getPortEndpoint({ port: 4000, protocol: "wss" });
    assert.equal(wsEndpoint.url, "wss://4000-sbx_net.preview.codewire.example/");
    assert.deepEqual(wsEndpoint.headers, { "X-Bridge-Auth": "token-123" });

    const httpUrl = await session.getPortUrl(3000);
    assert.equal(httpUrl, "https://3000-sbx_net.preview.codewire.example");

    // Drop port 3000 and add 5000.
    await session.setPorts([4000, 5000]);
    assert.deepEqual([...session.ports], [4000, 5000]);
    const remainingPorts = (await fake.ports.list()).map((p) => p.port).sort((a, b) => a - b);
    assert.deepEqual(remainingPorts, [4000, 5000]);

    const snap = await session.snapshot("before-agent");
    assert.equal(snap.name, "before-agent");
    await session.extendTimeout(600);
    assert.deepEqual(fake.extendedTimeouts, [600]);

    const bg = await session.spawn({ command: "node bridge.js" });
    await session.stop();
    assert.equal(fake.stopped, true);
    assert.equal(fake.spawnedHandles[0]!.killed, true);
    assert.equal(await bg.exited, 137);

    await session.destroy();
    await session.destroy(); // Idempotent.
    assert.equal(fake.deleted, true);
    assert.equal(fake.closed, true);
    await assert.rejects(() => session.run({ command: "echo nope" }), SandboxDestroyedError);
  });

  it("ignores 404 on destroy and skips delete when ownsSandbox is false", async () => {
    const gone = new FakeCodewireSandbox("sbx_gone", { deleteNotFound: true });
    const session1 = new CodewireNetworkSandboxSession(gone);
    await session1.destroy();
    assert.equal(gone.closed, true);

    const borrowed = new FakeCodewireSandbox("sbx_borrowed");
    const session2 = new CodewireNetworkSandboxSession(borrowed, { ownsSandbox: false });
    await session2.destroy();
    assert.equal(borrowed.deleted, false);
    assert.equal(borrowed.closed, true);
  });
});
