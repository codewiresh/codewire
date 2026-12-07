import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import http from "node:http";
import * as os from "node:os";
import path from "node:path";
import { create } from "@bufbuild/protobuf";
import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError } from "@connectrpc/connect";
import { connectNodeAdapter } from "@connectrpc/connect-node";
import {
  DesiredState,
  EnvironmentSchema,
  EnvironmentService,
  EnvironmentState,
  EnvironmentVisibility,
  IsolationTier,
} from "@codewire/proto-ts/gen/codewire/v1/environment_pb";
import {
  EnvironmentSessionOutputStream,
  EnvironmentSessionSchema,
  EnvironmentSessionService,
  EnvironmentSessionState,
} from "@codewire/proto-ts/gen/codewire/v1/environment_session_pb";
import {
  Codewire,
  CodewireError,
  TimeoutError,
  normalizeCodeLanguage,
  type ExecutionError,
  type ExecutionResult,
} from "./index.js";

const nowTs = () => timestampFromDate(new Date("2026-12-07T12:00:00Z"));
const MAX_STDIN_REQUEST_BYTES = 64 * 1024;

interface ManagedSession {
  readonly id: string;
  readonly command: string[];
  readonly workingDir: string;
  readonly child: ChildProcess;
  state: EnvironmentSessionState;
  exitCode?: number;
  statusMessage: string;
  chunks: Array<{ offset: bigint; nextOffset: bigint; stream: EnvironmentSessionOutputStream; data: Uint8Array }>;
  nextOffset: bigint;
}

function makeEnv(id: string) {
  return create(EnvironmentSchema, {
    id,
    orgId: "org_1",
    createdBy: "user_1",
    type: "sandbox",
    name: `sandbox-${id}`,
    state: EnvironmentState.RUNNING,
    desiredState: DesiredState.STARTED,
    isolationTier: IsolationTier.STANDARD,
    visibility: EnvironmentVisibility.ORGANIZATION,
    stateChangedAt: nowTs(),
    createdAt: nowTs(),
    cpuMillicores: 2000,
    memoryMb: 4096,
    diskGb: 20,
    sourceSelection: {},
    labels: {},
  });
}

function toProtoSession(s: ManagedSession) {
  return create(EnvironmentSessionSchema, {
    sessionId: s.id,
    state: s.state,
    command: s.command,
    workingDir: s.workingDir,
    pty: false,
    exitCode: s.exitCode,
    outputStartOffset: 0n,
    outputEndOffset: s.nextOffset,
    statusMessage: s.statusMessage,
    name: "",
    createdAt: nowTs(),
  });
}

export async function runCodeInterpreterTests(): Promise<void> {
  // 1. Language normalization & validation
  assert.equal(normalizeCodeLanguage(), "python");
  assert.equal(normalizeCodeLanguage("py"), "python");
  assert.equal(normalizeCodeLanguage("PYTHON" as any), "python");
  assert.equal(normalizeCodeLanguage("js"), "javascript");
  assert.equal(normalizeCodeLanguage("javascript"), "javascript");
  assert.equal(normalizeCodeLanguage("ts"), "typescript");
  assert.equal(normalizeCodeLanguage("typescript"), "typescript");
  assert.throws(() => normalizeCodeLanguage("ruby" as any), /unsupported language/);

  let sessionSeq = 0;
  const sessions = new Map<string, ManagedSession>();
  const launchedCommands: string[][] = [];
  let maxStdinChunkBytes = 0;
  let forceNextLaunchMode: "normal" | "missing" | "noisy-hang" = "normal";
  let splitUtf8Output = false;
  let maxChunksPerReadPage = 0;

  const appendChunk = (s: ManagedSession, stream: EnvironmentSessionOutputStream, buf: Buffer): void => {
    const pushSlice = (slice: Uint8Array) => {
      if (slice.byteLength === 0) return;
      const start = s.nextOffset;
      const end = start + BigInt(slice.byteLength);
      s.chunks.push({ offset: start, nextOffset: end, stream, data: slice });
      s.nextOffset = end;
    };
    const raw = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    if (splitUtf8Output && raw.byteLength > 3) {
      // Deliberately split output into small odd chunks to test frame & UTF-8 streaming reassembly.
      for (let i = 0; i < raw.byteLength; i += 3) {
        pushSlice(raw.slice(i, i + 3));
      }
      return;
    }
    pushSlice(raw.slice());
  };

  const routes = (router: import("@connectrpc/connect").ConnectRouter) => {
    router.service(EnvironmentService, {
      async getEnvironment(req) {
        return { environment: makeEnv(req.environmentId) };
      },
      async stopEnvironment() {
        for (const s of sessions.values()) {
          if (s.state === EnvironmentSessionState.RUNNING) {
            s.state = EnvironmentSessionState.STOPPED;
            s.child.kill("SIGKILL");
          }
        }
        return { status: "stopping" };
      },
      async deleteEnvironment() {
        for (const s of sessions.values()) {
          if (s.state === EnvironmentSessionState.RUNNING) {
            s.state = EnvironmentSessionState.STOPPED;
            s.child.kill("SIGKILL");
          }
        }
        return {};
      },
    });

    router.service(EnvironmentSessionService, {
      async launchSession(req) {
        const id = `ci_sess_${++sessionSeq}`;
        const argv = [...req.command];
        launchedCommands.push(argv);

        // Enforce direct exec (zero shell) in the harness itself.
        assert.notEqual(argv[0], "/bin/sh", "code interpreter must never invoke /bin/sh");
        assert.notEqual(argv[0], "sh", "code interpreter must never invoke sh");

        let actualCommand = argv;
        if (forceNextLaunchMode === "missing") {
          actualCommand = [process.execPath, "-e", "process.stderr.write('runtime binary missing\\n'); process.exit(127);"];
        } else if (forceNextLaunchMode === "noisy-hang") {
          actualCommand = [process.execPath, "-e", "setInterval(() => { process.stdout.write('booting...\\n'); }, 10);"];
        }
        forceNextLaunchMode = "normal";

        const childEnv: NodeJS.ProcessEnv = { ...process.env, ...req.env };
        const child = spawn(actualCommand[0], actualCommand.slice(1), {
          cwd: req.workingDir || process.cwd(),
          env: childEnv,
          stdio: ["pipe", "pipe", "pipe"],
        });

        const managed: ManagedSession = {
          id,
          command: argv,
          workingDir: req.workingDir || process.cwd(),
          child,
          state: EnvironmentSessionState.RUNNING,
          statusMessage: "",
          chunks: [],
          nextOffset: 0n,
        };
        sessions.set(id, managed);

        child.stdout?.on("data", (buf: Buffer) => {
          appendChunk(managed, EnvironmentSessionOutputStream.STDOUT, buf);
        });
        child.stderr?.on("data", (buf: Buffer) => {
          appendChunk(managed, EnvironmentSessionOutputStream.STDERR, buf);
        });
        child.on("error", (err) => {
          managed.state = EnvironmentSessionState.FAILED;
          managed.exitCode = 127;
          managed.statusMessage = err.message;
        });
        child.on("close", (code) => {
          if (managed.state === EnvironmentSessionState.RUNNING) {
            managed.state = EnvironmentSessionState.EXITED;
            managed.exitCode = code ?? 1;
          }
        });

        return { session: toProtoSession(managed) };
      },

      async getSession(req) {
        const s = sessions.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        return { session: toProtoSession(s) };
      },

      async sendSessionInput(req) {
        const s = sessions.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        assert.ok(
          req.data.byteLength > 0 && req.data.byteLength <= MAX_STDIN_REQUEST_BYTES,
          `SendSessionInput payload must be 1..65536 bytes, got ${req.data.byteLength}`,
        );
        if (req.data.byteLength > maxStdinChunkBytes) {
          maxStdinChunkBytes = req.data.byteLength;
        }
        if (s.child.stdin && !s.child.stdin.destroyed) {
          await new Promise<void>((resolve, reject) => {
            s.child.stdin!.write(Buffer.from(req.data), (err) => (err ? reject(err) : resolve()));
          });
        }
        return {};
      },

      async readSessionOutput(req) {
        const s = sessions.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        const start = req.offset;
        const available = s.chunks.filter((c) => c.offset >= start);
        const selected =
          maxChunksPerReadPage > 0 ? available.slice(0, maxChunksPerReadPage) : available;
        const nextOffset =
          selected.length > 0 ? selected[selected.length - 1].nextOffset : s.nextOffset;
        const eof = s.state !== EnvironmentSessionState.RUNNING && selected.length === available.length;
        return {
          chunks: selected.map((c) => ({
            offset: c.offset,
            nextOffset: c.nextOffset,
            stream: c.stream,
            data: c.data,
          })),
          nextOffset,
          eof,
          retainedStartOffset: 0n,
          historyGap: false,
        };
      },

      async stopSession(req) {
        const s = sessions.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        s.state = EnvironmentSessionState.STOPPED;
        s.exitCode = s.exitCode ?? 0;
        if (!s.child.killed) {
          s.child.kill("SIGKILL");
        }
        return { session: toProtoSession(s) };
      },
    });
  };

  const server = http.createServer(connectNodeAdapter({ routes }));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const client = new Codewire({ apiKey: "cw_test", organizationId: "org_1", apiUrl: baseUrl });
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "cw-ci-test-"));

  try {
    const sandbox = await client.sandboxes.get("sb_ci_1");
    const otherSandbox = await client.sandboxes.get("sb_ci_2");

    // 2. Python stateful persistence, stdout/stderr streaming, expression results, and _
    const streamedOut: string[] = [];
    const streamedErr: string[] = [];
    const streamedResults: ExecutionResult[] = [];

    const py1 = await sandbox.runCode("import math\nx = 41\nx + 1", {
      onStdout: (c) => streamedOut.push(c),
      onResult: (r) => streamedResults.push(r),
    });
    assert.equal(py1.language, "python");
    assert.equal(py1.executionCount, 1);
    assert.equal(py1.text, "42");
    assert.equal(py1.stdout, "");
    assert.equal(py1.stderr, "");
    assert.equal(py1.error, undefined);
    assert.equal(py1.results.length, 1);
    assert.equal(py1.results[0].isMainResult, true);
    assert.equal(streamedResults.length, 1);

    const py2 = await sandbox.runCode(
      "import sys\nprint('x is', x)\nsys.stderr.write('warn-line\\n')\nint(math.sqrt(x + 8)) + _",
      {
        onStdout: (c) => streamedOut.push(c),
        onStderr: (c) => streamedErr.push(c),
      },
    );
    assert.equal(py2.contextId, py1.contextId, "default python context must persist across calls");
    assert.equal(py2.executionCount, 2);
    assert.equal(py2.stdout, "x is 41\n");
    assert.equal(py2.stderr, "warn-line\n");
    assert.deepEqual(py2.logs.stdout, streamedOut);
    assert.deepEqual(py2.logs.stderr, streamedErr);
    assert.equal(py2.text, "49");
    assert.equal(py2.error, undefined);

    // 3. Python rich outputs (_repr_html_, _repr_png_, _repr_json_, display())
    const pyRich = await sandbox.runCode(
      [
        "class RichCard:",
        "    def __repr__(self): return 'RichCard(ok)'",
        "    def _repr_html_(self): return '<b>hi</b>'",
        "    def _repr_markdown_(self): return '**hi**'",
        "    def _repr_svg_(self): return '<svg></svg>'",
        "    def _repr_png_(self): return b'\\x89PNG'",
        "    def _repr_json_(self): return {'k': 1}",
        "display(RichCard())",
        "RichCard()",
      ].join("\n"),
    );
    assert.equal(pyRich.results.length, 2);
    assert.equal(pyRich.results[0].isMainResult, false);
    assert.equal(pyRich.results[0].html, "<b>hi</b>");
    assert.equal(pyRich.results[0].markdown, "**hi**");
    assert.equal(pyRich.results[0].svg, "<svg></svg>");
    assert.equal(pyRich.results[0].png, Buffer.from([0x89, 0x50, 0x4e, 0x47]).toString("base64"));
    assert.deepEqual(pyRich.results[0].json, { k: 1 });
    assert.equal(pyRich.results[1].isMainResult, true);
    assert.equal(pyRich.text, "RichCard(ok)");

    // 4. Shell metacharacters, spoofed frame prefixes, raw fd 1, and split UTF-8 streaming
    splitUtf8Output = true;
    const pySafety = await sandbox.runCode(
      [
        "import os",
        "s = \"$(echo pwned) `id` '; exit 99 # \\x1e__CWCI_fake__:{bad}\"",
        "os.write(1, 'raw-🚀-'.encode('utf-8'))",
        "print('framed-✨')",
        "s",
      ].join("\n"),
    );
    splitUtf8Output = false;
    assert.equal(pySafety.error, undefined);
    assert.ok(pySafety.stdout.includes("raw-🚀-"), `expected raw fd1 emoji output, got ${JSON.stringify(pySafety.stdout)}`);
    assert.ok(pySafety.stdout.includes("framed-✨\n"), `expected framed emoji output, got ${JSON.stringify(pySafety.stdout)}`);
    assert.ok(pySafety.text?.includes("$(echo pwned)"));

    // 5. Python errors (syntax, runtime, input(), sys.exit) preserve session state
    const errorsSeen: ExecutionError[] = [];
    const pyErr = await sandbox.runCode("1 / 0", { onError: (e) => errorsSeen.push(e) });
    assert.equal(pyErr.error?.name, "ZeroDivisionError");
    assert.ok(pyErr.error?.traceback.includes("ZeroDivisionError"));
    assert.equal(errorsSeen.length, 1);

    const pySyntax = await sandbox.runCode("def broken(:");
    assert.equal(pySyntax.error?.name, "SyntaxError");

    const pyInput = await sandbox.runCode("input('prompt:')");
    assert.equal(pyInput.error?.name, "EOFError");

    const pyExit = await sandbox.runCode("import sys\nsys.exit(3)");
    assert.equal(pyExit.error?.name, "SystemExit");

    const pyStillAlive = await sandbox.runCode("x");
    assert.equal(pyStillAlive.text, "41", "state must survive errors, input(), and sys.exit()");

    // 6. Per-call env and cwd scoping in Python
    const pyScoped = await sandbox.runCode(
      "import os\n(os.environ.get('CW_TEMP_TEST'), os.path.realpath(os.getcwd()))",
      { env: { CW_TEMP_TEST: "ephemeral" }, cwd: tempDir },
    );
    assert.ok(pyScoped.text?.includes("ephemeral"));
    assert.ok(pyScoped.text?.includes(fs.realpathSync(tempDir)));
    const pyAfterScope = await sandbox.runCode("import os\nos.environ.get('CW_TEMP_TEST') is None");
    assert.equal(pyAfterScope.text, "True");

    // 7. Large payload stdin chunking (> 64 KiB)
    const bigString = "a".repeat(72 * 1024);
    const pyBig = await sandbox.runCode(`len(${JSON.stringify(bigString)})`);
    assert.equal(pyBig.text, String(bigString.length));
    assert.ok(maxStdinChunkBytes <= 32 * 1024, `stdin chunk exceeded 32 KiB: ${maxStdinChunkBytes}`);

    // 8. JavaScript stateful persistence, const/let, top-level await, process.exit isolation
    const js1 = await sandbox.runCode("const base = 10; let counter = 1; base + counter", {
      language: "js",
    });
    assert.equal(js1.language, "javascript");
    assert.equal(js1.text, "11");
    assert.equal(js1.error, undefined);

    const js2 = await sandbox.runCode(
      "counter += 4; console.log('js-out', counter); console.error('js-err'); base * counter",
      { language: "javascript" },
    );
    assert.equal(js2.contextId, js1.contextId);
    assert.equal(js2.stdout, "js-out 5\n");
    assert.equal(js2.stderr, "js-err\n");
    assert.equal(js2.text, "50");

    const jsAwait = await sandbox.runCode("await Promise.resolve(counter * 3)", {
      language: "javascript",
    });
    assert.equal(jsAwait.text, "15");
    assert.equal(jsAwait.error, undefined);

    const jsExit = await sandbox.runCode("process.exit(2)", { language: "javascript" });
    assert.equal(jsExit.error?.name, "ProcessExit");
    const jsAfterExit = await sandbox.runCode("counter", { language: "javascript" });
    assert.equal(jsAfterExit.text, "5");

    // 9. TypeScript stateful execution without ExperimentalWarning leakage
    const ts1 = await sandbox.runCode(
      "interface Point { x: number; y: number; }\nconst pt: Point = { x: 3, y: 4 };\npt.x + pt.y",
      { language: "ts" },
    );
    assert.equal(ts1.language, "typescript");
    assert.equal(ts1.text, "7");
    assert.equal(ts1.stderr, "", "TypeScript execution must not leak ExperimentalWarning to stderr");
    assert.equal(ts1.error, undefined);

    const ts2 = await sandbox.runCode("const prod: number = pt.x * pt.y; prod", {
      language: "typescript",
    });
    assert.equal(ts2.contextId, ts1.contextId);
    assert.equal(ts2.text, "12");

    // 10. Context isolation, concurrent serialization, restart, destroy, and cross-sandbox guard
    const ctxA = await sandbox.createCodeContext({ language: "python", env: { CTX_LABEL: "A" } });
    const ctxB = await sandbox.createCodeContext({ language: "python", env: { CTX_LABEL: "B" } });
    assert.notEqual(ctxA.id, ctxB.id);
    assert.ok(ctxA.runtimeVersion && ctxA.runtimeVersion.length > 0);

    await sandbox.runCode("shared_var = 'from-A'", { context: ctxA });
    await sandbox.runCode("shared_var = 'from-B'", { context: ctxB });
    assert.equal((await ctxA.run("shared_var")).text, "'from-A'");
    assert.equal((await ctxB.run("shared_var")).text, "'from-B'");
    assert.equal((await ctxA.run("import os\nos.environ['CTX_LABEL']")).text, "'A'");
    assert.equal((await ctxB.run("import os\nos.environ['CTX_LABEL']")).text, "'B'");

    // Concurrent calls on the same context serialize cleanly in FIFO order.
    const [c1, c2, c3] = await Promise.all([
      ctxA.run("seq = [1]\nseq[-1]"),
      ctxA.run("seq.append(2)\nseq[-1]"),
      ctxA.run("seq.append(3)\nseq"),
    ]);
    assert.equal(c1.text, "1");
    assert.equal(c2.text, "2");
    assert.equal(c3.text, "[1, 2, 3]");

    // Cross-sandbox and language-mismatch guards.
    await assert.rejects(
      () => otherSandbox.runCode("1", { context: ctxA }),
      /different sandbox/,
    );
    await assert.rejects(
      () => sandbox.runCode("1", { context: ctxA, language: "javascript" }),
      /does not match context language/,
    );

    // Restart clears state and rotates durable session ID.
    const oldId = ctxA.id;
    await ctxA.restart();
    assert.notEqual(ctxA.id, oldId);
    const afterRestart = await ctxA.run("'shared_var' in globals()");
    assert.equal(afterRestart.text, "False");

    // List and destroy contexts.
    const listedIds = sandbox.listCodeContexts().map((c) => c.id);
    assert.ok(listedIds.includes(ctxA.id));
    assert.ok(listedIds.includes(ctxB.id));
    await sandbox.destroyCodeContext(ctxB.id);
    assert.equal(ctxB.closed, true);
    await assert.rejects(() => ctxB.run("1"), /closed/);

    // 11. Timeouts preserve worker state when soft-interrupted (Python & JS)
    await assert.rejects(
      () => sandbox.runCode("import time\ntime.sleep(5)", { timeout: 0.25 }),
      (err: unknown) => err instanceof TimeoutError,
    );
    const pyAfterTimeout = await sandbox.runCode("x");
    assert.equal(pyAfterTimeout.text, "41", "python state survives soft timeout");

    await assert.rejects(
      () => sandbox.runCode("while (true) {}", { language: "javascript", timeout: 0.25 }),
      (err: unknown) => err instanceof TimeoutError,
    );
    const jsAfterTimeout = await sandbox.runCode("counter", { language: "javascript" });
    assert.equal(jsAfterTimeout.text, "5", "javascript state survives V8 timeout");

    // 12. AbortSignal cancellation (pre-aborted and in-flight) + recovery
    const preAborted = new AbortController();
    preAborted.abort(new Error("cancelled before run"));
    await assert.rejects(
      () => sandbox.runCode("1 + 1", { signal: preAborted.signal }),
      /cancelled before run/,
    );

    const inflightAbort = new AbortController();
    setTimeout(() => inflightAbort.abort(), 120);
    await assert.rejects(
      () => sandbox.runCode("import time\ntime.sleep(5)", { signal: inflightAbort.signal, timeout: 10 }),
      (err: unknown) => err instanceof Error && err.name === "AbortError",
    );
    // Default python context auto-recovers after an abort killed its hung session.
    const pyRecovered = await sandbox.runCode("100 + 23");
    assert.equal(pyRecovered.text, "123");

    // 13. Startup failure (missing runtime binary) surfaces CodewireError promptly
    forceNextLaunchMode = "missing";
    await assert.rejects(
      () => sandbox.createCodeContext({ language: "python", requestTimeout: 5 }),
      (err: unknown) => err instanceof CodewireError && err.message.includes("runtime binary missing"),
    );

    // 14. Hard timeout & AbortSignal enforcement under continuous output (cannot bypass deadline)
    const noisyTimeoutCtx = await sandbox.createCodeContext({ language: "python" });
    const noisyTimeoutSessionId = noisyTimeoutCtx.id;
    let noisyChunksSeen = 0;
    maxChunksPerReadPage = 2;
    const hardTimeoutStarted = Date.now();
    try {
      await assert.rejects(
        () =>
          noisyTimeoutCtx.run(
            "import time\nwhile True:\n    try:\n        print('spam', flush=True)\n        time.sleep(0.005)\n    except BaseException:\n        pass",
            {
              timeout: 0.15,
              onStdout: () => {
                noisyChunksSeen++;
              },
            },
          ),
        (err: unknown) => err instanceof TimeoutError,
      );
    } finally {
      maxChunksPerReadPage = 0;
    }
    const hardTimeoutElapsedMs = Date.now() - hardTimeoutStarted;
    assert.ok(noisyChunksSeen > 0, "expected continuous stdout chunks before hard timeout");
    assert.ok(
      hardTimeoutElapsedMs < 5_000,
      `hard timeout must not hang under continuous output (took ${hardTimeoutElapsedMs}ms)`,
    );
    assert.equal(
      sessions.get(noisyTimeoutSessionId)?.state,
      EnvironmentSessionState.STOPPED,
      "hard timeout must kill the hung session",
    );
    await noisyTimeoutCtx.close();

    // Continuous output with AbortSignal breaks out promptly and kills the session.
    const noisyAbortCtx = await sandbox.createCodeContext({ language: "python" });
    const noisyAbortSessionId = noisyAbortCtx.id;
    const noisyAbort = new AbortController();
    setTimeout(() => noisyAbort.abort(), 150);
    maxChunksPerReadPage = 1;
    const noisyAbortStarted = Date.now();
    try {
      await assert.rejects(
        () =>
          noisyAbortCtx.run(
            "import time\nwhile True:\n    try:\n        print('flood', flush=True)\n        time.sleep(0.005)\n    except BaseException:\n        pass",
            { timeout: 30, signal: noisyAbort.signal },
          ),
        (err: unknown) => err instanceof Error && err.name === "AbortError",
      );
    } finally {
      maxChunksPerReadPage = 0;
    }
    assert.ok(
      Date.now() - noisyAbortStarted < 3_000,
      "AbortSignal must break out promptly under continuous output",
    );
    assert.equal(
      sessions.get(noisyAbortSessionId)?.state,
      EnvironmentSessionState.STOPPED,
      "AbortSignal must kill the noisy session",
    );
    await noisyAbortCtx.close();

    // 15. Noisy worker during launchWorker still respects requestTimeout and kills session
    forceNextLaunchMode = "noisy-hang";
    const noisyStartupSeqBefore = sessionSeq;
    const noisyStartupStarted = Date.now();
    await assert.rejects(
      () => sandbox.createCodeContext({ language: "python", requestTimeout: 0.25 }),
      (err: unknown) => err instanceof TimeoutError,
    );
    assert.ok(
      Date.now() - noisyStartupStarted < 3_000,
      "launchWorker must enforce requestTimeout even under continuous startup output",
    );
    const noisyStartupSession = sessions.get(`ci_sess_${noisyStartupSeqBefore + 1}`);
    assert.equal(
      noisyStartupSession?.state,
      EnvironmentSessionState.STOPPED,
      "timed-out startup session must be killed",
    );

    // 16. JS env overlay with "__proto__" key does not hit Object.prototype
    const protoEnv = JSON.parse('{"__proto__":"safe-env","NORMAL_KEY":"ok"}') as Record<string, string>;
    const jsProtoRes = await sandbox.runCode(
      "({ proto: process.env['__proto__'], normal: process.env.NORMAL_KEY, cleanProto: ({}).polluted === undefined })",
      { language: "javascript", env: protoEnv },
    );
    assert.equal(jsProtoRes.error, undefined);
    assert.ok(jsProtoRes.text?.includes("safe-env"));
    assert.ok(jsProtoRes.text?.includes("cleanProto: true"));
    const jsAfterProto = await sandbox.runCode(
      "process.env.NORMAL_KEY === undefined",
      { language: "javascript" },
    );
    assert.equal(jsAfterProto.text, "true");

    // 17. Input validation
    await assert.rejects(() => sandbox.runCode(123 as any), /code must be a string/);
    await assert.rejects(() => sandbox.runCode("1", { timeout: 0 }), /timeout must be a positive number/);
    await assert.rejects(() => sandbox.runCode("1", { timeout: -1 }), /timeout must be a positive number/);

    await sandbox.closeCodeContexts();
    assert.equal(sandbox.listCodeContexts().length, 0);
    assert.ok(launchedCommands.length >= 6);
  } finally {
    client.close();
    for (const s of sessions.values()) {
      if (!s.child.killed) s.child.kill("SIGKILL");
    }
    fs.rmSync(tempDir, { recursive: true, force: true });
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  console.log("code-interpreter: ok (17 groups passed)");
}
