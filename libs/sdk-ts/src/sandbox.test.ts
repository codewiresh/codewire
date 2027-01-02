import assert from "node:assert/strict";
import http from "node:http";
import http2 from "node:http2";
import { create } from "@bufbuild/protobuf";
import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError } from "@connectrpc/connect";
import { connectNodeAdapter } from "@connectrpc/connect-node";
import { ErrorInfoSchema } from "@codewire/proto-ts";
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
import { ExecResponseSchema, ExecService } from "@codewire/proto-ts/gen/codewire/v1/exec_pb";
import { FileEntrySchema, FileService } from "@codewire/proto-ts/gen/codewire/v1/file_pb";
import { PortAccess, PortSchema, PortService } from "@codewire/proto-ts/gen/codewire/v1/port_pb";
import {
  SnapshotLiveCheckpointSchema,
  SnapshotSchema,
  SnapshotService,
  SnapshotState,
} from "@codewire/proto-ts/gen/codewire/v1/snapshot_pb";
import {
  Codewire,
  CodewireError,
  CommandExitError,
  NotFoundError,
  PermissionDeniedError,
  Sandbox,
  TimeoutError,
} from "./index.js";

const enc = new TextEncoder();
const dec = new TextDecoder();
const nowTs = () => timestampFromDate(new Date("2026-12-06T12:00:00Z"));

function canonicalizeSecretRef(raw: string | undefined, fallbackId: string): string {
  if (!raw) return "";
  return raw.startsWith("platform:id:") ? raw : `platform:id:${fallbackId}`;
}

function makeEnv(overrides: {
  id?: string;
  name?: string;
  state?: EnvironmentState;
  labels?: Record<string, string>;
  sourceSelection?: any;
} = {}) {
  return create(EnvironmentSchema, {
    id: overrides.id ?? "sb_1",
    orgId: "org_1",
    createdBy: "user_1",
    type: "sandbox",
    name: overrides.name ?? "my-sandbox",
    state: overrides.state ?? EnvironmentState.RUNNING,
    desiredState: DesiredState.STARTED,
    isolationTier: IsolationTier.STANDARD,
    visibility: EnvironmentVisibility.ORGANIZATION,
    stateChangedAt: nowTs(),
    createdAt: nowTs(),
    cpuMillicores: 2000,
    memoryMb: 4096,
    diskGb: 20,
    sourceSelection: overrides.sourceSelection ?? {},
    labels: overrides.labels ?? {},
  });
}

export async function runSandboxTests(): Promise<void> {
  let createRequestSeen: any = null;
  let createAndExecCalls = 0;
  let createAndExecRequestSeen: any = null;
  let createAndExecTimeoutHeader: string | null = null;
  let createAndExecMode: "ok" | "unimplemented" | "confidential" | "nonzero" = "ok";
  let listLabelsSeen: Record<string, string> | undefined;
  let listStateSeen: EnvironmentState | undefined;
  let extendTtlSeen = 0;
  let snapshotNameSeen = "";
  let getEnvPolls = 0;
  let stopCalled = false;
  let startCalled = false;
  let deleteCalled = false;

  const execCalls: Array<{
    command: string[];
    workingDir: string;
    env: Record<string, string>;
    user: string;
    timeoutSec?: number;
    connectTimeoutMs?: string | null;
  }> = [];
  const streamExecCalls: Array<{
    command: string[];
    workingDir: string;
    env: Record<string, string>;
    user: string;
    timeoutSeconds: bigint | undefined;
    connectTimeoutMs: string | null;
  }> = [];
  const runStdinSeen: string[] = [];
  let runCloseStdinSeen = false;

  const fileStore = new Map<string, Uint8Array>([
    ["/workspace/hello.txt", enc.encode("hello world")],
  ]);
  const mkdirCalls: Array<{ path: string; parents: boolean; mode: number }> = [];
  const removeCalls: Array<{ path: string; recursive: boolean; force: boolean }> = [];
  const ports = new Map<number, { id: string; port: number; label: string; access: PortAccess; previewUrl: string }>();
  let createPortCalls = 0;

  let sessionCounter = 0;
  const sessions = new Map<string, {
    id: string;
    command: string[];
    workingDir: string;
    pty: boolean;
    cols: number;
    rows: number;
    term: string;
    name: string;
    state: EnvironmentSessionState;
    exitCode?: number;
    stdinReceived: string[];
    chunks: Array<{ stream: EnvironmentSessionOutputStream; data: Uint8Array }>;
    polls: number;
  }>();

  const routes = (router: import("@connectrpc/connect").ConnectRouter) => {
    router.service(EnvironmentService, {
      async createEnvironment(req) {
        createRequestSeen = req;
        getEnvPolls = 0;
        const reqSecrets = req.projectSpec?.secrets;
        const sourceSelection = reqSecrets
          ? {
              secrets: {
                project: canonicalizeSecretRef(
                  reqSecrets.project,
                  "11111111-1111-4111-8111-111111111111",
                ),
                environment: canonicalizeSecretRef(
                  reqSecrets.environment,
                  "22222222-2222-4222-8222-222222222222",
                ),
                organization: reqSecrets.organization,
                user: reqSecrets.user,
              },
            }
          : {};
        return {
          environment: makeEnv({
            id: "sb_1",
            name: req.name || "my-sandbox",
            state:
              req.name === "already-running"
                ? EnvironmentState.RUNNING
                : EnvironmentState.STARTING,
            labels: { ...req.labels },
            sourceSelection,
          }),
        };
      },
      async createAndExec(req, ctx) {
        createAndExecCalls++;
        createAndExecRequestSeen = req;
        createAndExecTimeoutHeader = ctx.requestHeader.get("connect-timeout-ms");
        if (createAndExecMode === "unimplemented") {
          throw new ConnectError("CreateAndExec is not implemented", Code.Unimplemented);
        }
        if (
          createAndExecMode === "confidential" ||
          req.create?.isolationTier === IsolationTier.CONFIDENTIAL
        ) {
          throw new ConnectError(
            "control-plane exec is disabled for confidential sandboxes",
            Code.FailedPrecondition,
          );
        }
        const exitCode = createAndExecMode === "nonzero" ? 7 : 0;
        return {
          create: {
            environment: makeEnv({
              id: "sb_cae_1",
              name: req.create?.name || "cae-sandbox",
              state: EnvironmentState.RUNNING,
              labels: { ...(req.create?.labels ?? {}) },
            }),
          },
          exec: create(ExecResponseSchema, {
            exitCode,
            stdout: enc.encode("cae-stdout"),
            stderr: enc.encode(exitCode === 0 ? "" : "cae-stderr"),
          }),
        };
      },
      async getEnvironment(req) {
        if (req.environmentId === "missing") {
          throw new ConnectError("environment not found", Code.NotFound);
        }
        if (req.environmentId === "forbidden") {
          throw new ConnectError("lacks read:environments", Code.PermissionDenied);
        }
        if (req.environmentId === "timeout") {
          throw new ConnectError("deadline exceeded", Code.DeadlineExceeded);
        }
        if (req.environmentId === "never-ready") {
          return {
            environment: makeEnv({ id: "never-ready", state: EnvironmentState.STARTING }),
            pollInterval: { seconds: 0n, nanos: 10_000_000 },
          };
        }
        getEnvPolls++;
        const state = getEnvPolls >= 2 ? EnvironmentState.RUNNING : EnvironmentState.STARTING;
        return {
          environment: makeEnv({
            id: req.environmentId,
            state: req.environmentId === "sb_1" ? state : EnvironmentState.RUNNING,
            labels: { team: "sdk" },
          }),
          pollInterval: { seconds: 0n, nanos: 10_000_000 },
        };
      },
      async listEnvironments(req) {
        listLabelsSeen = { ...req.labels };
        listStateSeen = req.state;
        return {
          environments: [makeEnv({ id: "sb_1", labels: { team: "sdk" } })],
        };
      },
      async stopEnvironment() {
        stopCalled = true;
        return { status: "stopping" };
      },
      async startEnvironment() {
        startCalled = true;
        return { status: "starting" };
      },
      async deleteEnvironment() {
        deleteCalled = true;
        return {};
      },
      async extendEnvironmentTtl(req) {
        extendTtlSeen = req.additionalSeconds;
        return { status: "ttl_extended" };
      },
      async updateEnvironmentLabels(req) {
        return { labels: { ...req.set } };
      },
    });

    router.service(SnapshotService, {
      async createSnapshot(req) {
        snapshotNameSeen = req.name;
        return {
          snapshot: create(SnapshotSchema, {
            id: "snap_1",
            orgId: req.orgId,
            name: req.name,
            sourceEnvironmentId: req.environmentId,
            state: SnapshotState.CAPTURING,
            createdAt: nowTs(),
            hasLiveCheckpoint: true,
            liveCheckpoint: create(SnapshotLiveCheckpointSchema, {
              memoryBytes: 512n * 1024n * 1024n,
              vcpuCount: 2,
              memoryMib: 4096,
              diskGib: 60,
              restorableLive: true,
              liveRestoreUnavailableReason: "",
            }),
          }),
        };
      },
    });

    router.service(ExecService, {
      async exec(req, ctx) {
        execCalls.push({
          command: [...req.command],
          workingDir: req.workingDir,
          env: { ...req.env },
          user: req.user,
          timeoutSec: req.timeout ? Number(req.timeout.seconds) : undefined,
          connectTimeoutMs: ctx.requestHeader.get("connect-timeout-ms"),
        });
        if (req.command[2] === "fail") {
          return create(ExecResponseSchema, {
            exitCode: 42,
            stdout: enc.encode("partial\n"),
            stderr: enc.encode("boom\n"),
          });
        }
        if (req.command[0] === "rm" && req.command.at(-1) === "/workspace/fail-rm") {
          return create(ExecResponseSchema, {
            exitCode: 1,
            stdout: new Uint8Array(),
            stderr: enc.encode("rm: cannot remove\n"),
          });
        }
        return create(ExecResponseSchema, {
          exitCode: 0,
          stdout: enc.encode(`ran:${req.command.join(" ")}`),
          stderr: new Uint8Array(),
        });
      },
      async *streamExec(req, ctx) {
        streamExecCalls.push({
          command: [...req.command],
          workingDir: req.workingDir,
          env: { ...req.env },
          user: req.user,
          timeoutSeconds: req.timeout?.seconds,
          connectTimeoutMs: ctx.requestHeader.get("connect-timeout-ms"),
        });
        yield { event: { case: undefined } };
        yield { event: { case: "stdout", value: enc.encode("line1\n") } };
        yield { event: { case: "stderr", value: enc.encode("warn1\n") } };
        yield { event: { case: "stdout", value: enc.encode("line2\n") } };
        yield { event: { case: "exitCode", value: 0 } };
      },
      async *run(requests) {
        let cmd: string[] = [];
        for await (const req of requests) {
          if (req.input.case === "start") {
            cmd = [...req.input.value.command];
          } else if (req.input.case === "stdin") {
            runStdinSeen.push(dec.decode(req.input.value));
          } else if (req.input.case === "closeStdin") {
            runCloseStdinSeen = true;
          }
        }
        yield {
          event: {
            case: "stdout",
            value: enc.encode(`echo(${cmd.join(" ")}):${runStdinSeen.join("")}`),
          },
        };
        yield { event: { case: "exitCode", value: 0 } };
      },
    });

    router.service(EnvironmentSessionService, {
      async launchSession(req) {
        sessionCounter++;
        const id = `sess_${sessionCounter}`;
        const record = {
          id,
          command: [...req.command],
          workingDir: req.workingDir,
          pty: req.pty,
          cols: req.columns,
          rows: req.rows,
          term: req.term,
          name: req.name,
          state: EnvironmentSessionState.RUNNING,
          exitCode: undefined as number | undefined,
          stdinReceived: [] as string[],
          chunks: [
            { stream: req.pty ? EnvironmentSessionOutputStream.PTY : EnvironmentSessionOutputStream.STDOUT, data: enc.encode("started\n") },
          ],
          polls: 0,
        };
        sessions.set(id, record);
        return {
          session: create(EnvironmentSessionSchema, {
            sessionId: id,
            state: record.state,
            command: record.command,
            workingDir: record.workingDir,
            pty: record.pty,
            name: record.name,
            createdAt: nowTs(),
            startedAt: nowTs(),
          }),
        };
      },
      async listSessions() {
        return {
          sessions: [...sessions.values()].map((s) =>
            create(EnvironmentSessionSchema, {
              sessionId: s.id,
              state: s.state,
              command: s.command,
              workingDir: s.workingDir,
              pty: s.pty,
              name: s.name,
              exitCode: s.exitCode,
            }),
          ),
        };
      },
      async getSession(req) {
        const s = sessions.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        s.polls++;
        if (s.command.includes("finish-soon") && s.polls >= 2 && s.state === EnvironmentSessionState.RUNNING) {
          s.state = EnvironmentSessionState.EXITED;
          s.exitCode = 0;
          s.chunks.push({ stream: EnvironmentSessionOutputStream.STDERR, data: enc.encode("done-err\n") });
        }
        return {
          session: create(EnvironmentSessionSchema, {
            sessionId: s.id,
            state: s.state,
            command: s.command,
            workingDir: s.workingDir,
            pty: s.pty,
            name: s.name,
            exitCode: s.exitCode,
          }),
        };
      },
      async sendSessionInput(req) {
        const s = sessions.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        const text = dec.decode(req.data);
        s.stdinReceived.push(text);
        s.chunks.push({
          stream: s.pty ? EnvironmentSessionOutputStream.PTY : EnvironmentSessionOutputStream.STDOUT,
          data: enc.encode(`in:${text}`),
        });
        return {};
      },
      async readSessionOutput(req) {
        const s = sessions.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        const start = Number(req.offset);
        let cursor = 0;
        const out = [];
        for (const chunk of s.chunks) {
          const next = cursor + chunk.data.byteLength;
          if (cursor >= start) {
            out.push({
              offset: BigInt(cursor),
              nextOffset: BigInt(next),
              stream: chunk.stream,
              data: chunk.data,
            });
          }
          cursor = next;
        }
        return {
          chunks: out,
          nextOffset: BigInt(cursor),
          eof: s.state !== EnvironmentSessionState.RUNNING,
          retainedStartOffset: 0n,
          historyGap: false,
        };
      },
      async stopSession(req) {
        const s = sessions.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        s.state = EnvironmentSessionState.STOPPED;
        s.exitCode = 143;
        return {
          session: create(EnvironmentSessionSchema, {
            sessionId: s.id,
            state: s.state,
            command: s.command,
            workingDir: s.workingDir,
            pty: s.pty,
            exitCode: s.exitCode,
          }),
        };
      },
    });

    router.service(FileService, {
      async listFiles() {
        return {
          entries: [...fileStore.entries()].map(([p, bytes]) =>
            create(FileEntrySchema, {
              name: p.split("/").at(-1)!,
              size: BigInt(bytes.byteLength),
              isDir: false,
              mode: 0o100644,
              modTime: nowTs(),
            }),
          ),
        };
      },
      async statFile(req) {
        const bytes = fileStore.get(req.path);
        if (!bytes) {
          throw new ConnectError("file not found", Code.NotFound, undefined, [
            { desc: ErrorInfoSchema, value: { reason: "FILE_NOT_FOUND", domain: "codewire.sh", metadata: {} } },
          ]);
        }
        return {
          entry: create(FileEntrySchema, {
            name: req.path.split("/").at(-1)!,
            size: BigInt(bytes.byteLength),
            isDir: false,
            mode: 0o100644,
            modTime: nowTs(),
          }),
        };
      },
      async *downloadFile(req) {
        const bytes = fileStore.get(req.path);
        if (!bytes) throw new ConnectError("file not found", Code.NotFound);
        yield { payload: { case: "chunk", value: bytes } };
      },
      async writeFiles(req) {
        const written = [];
        for (const f of req.files) {
          fileStore.set(f.path, f.content);
          written.push({ path: f.path, size: BigInt(f.content.byteLength) });
        }
        return { files: written };
      },
      async mkdir(req) {
        mkdirCalls.push({ path: req.path, parents: req.parents, mode: req.mode });
        return { path: req.path };
      },
      async remove(req) {
        removeCalls.push({ path: req.path, recursive: req.recursive, force: req.force });
        if (req.path === "/workspace/fail-rm") {
          throw new ConnectError("permission denied", Code.PermissionDenied);
        }
        fileStore.delete(req.path);
        return {};
      },
    });

    router.service(PortService, {
      async listPorts() {
        return {
          ports: [...ports.values()].map((p) =>
            create(PortSchema, {
              id: p.id,
              environmentId: "sb_1",
              port: p.port,
              label: p.label,
              access: p.access,
              previewUrl: p.previewUrl,
              createdAt: nowTs(),
            }),
          ),
        };
      },
      async createPort(req) {
        createPortCalls++;
        const record = {
          id: `port_${req.port}`,
          port: req.port,
          label: req.label,
          access: req.access === PortAccess.UNSPECIFIED ? PortAccess.CREATOR : req.access,
          previewUrl: `https://${req.port}-sb1.preview.example.test`,
        };
        ports.set(req.port, record);
        return {
          port: create(PortSchema, {
            id: record.id,
            environmentId: req.environmentId,
            port: record.port,
            label: record.label,
            access: record.access,
            previewUrl: record.previewUrl,
            createdAt: nowTs(),
          }),
        };
      },
      async deletePort(req) {
        for (const [portNum, record] of ports.entries()) {
          if (record.id === req.portId) ports.delete(portNum);
        }
        return {};
      },
    });
  };

  const adapter = connectNodeAdapter({ routes });
  const http1Server = http.createServer(adapter);
  const http2Server = http2.createServer(adapter);
  const http2Sessions = new Set<http2.ServerHttp2Session>();
  http2Server.on("session", (session) => {
    http2Sessions.add(session);
    session.once("close", () => http2Sessions.delete(session));
  });

  await new Promise<void>((resolve) => http1Server.listen(0, "127.0.0.1", resolve));
  await new Promise<void>((resolve) => http2Server.listen(0, "127.0.0.1", resolve));
  const addr1 = http1Server.address() as { port: number };
  const addr2 = http2Server.address() as { port: number };
  const baseUrl1 = `http://127.0.0.1:${addr1.port}`;
  const baseUrl2 = `http://127.0.0.1:${addr2.port}`;

  const cw = new Codewire({
    apiKey: "synthetic-test-key",
    organizationId: "org_1",
    apiUrl: baseUrl1,
  });

  try {

    // 1. Sandbox.create with full options & default wait=true
    const sb = await Sandbox.create({
      client: cw,
      image: "python:3.12-slim",
      name: "native-test",
      env: { APP_ENV: "test" },
      timeout: 600,
      resources: { cpu: 2, memoryMb: 4096, diskGb: 20 },
      labels: { team: "sdk", stage: "unit" },
      networkPolicy: "restricted",
      snapshot: "snap_base",
      waitTimeout: 5_000,
    });
    assert.equal(sb.id, "sb_1");
    assert.equal(sb.orgId, "org_1");
    assert.equal(sb.state, "running");
    assert.equal(createRequestSeen.ttlSeconds, 600);
    assert.equal(createRequestSeen.networkPolicy, "restricted");
    assert.equal(createRequestSeen.sourceSnapshotId, "snap_base");
    assert.deepEqual(createRequestSeen.labels, { team: "sdk", stage: "unit" });
    assert.equal(createRequestSeen.projectSpec.image, "python:3.12-slim");
    assert.deepEqual(createRequestSeen.projectSpec.environment, { APP_ENV: "test" });
    assert.equal(createRequestSeen.projectSpec.resources.cpuMillicores, 2000);
    assert.equal(createRequestSeen.projectSpec.resources.memoryMib, 4096n);
    assert.equal(createRequestSeen.projectSpec.resources.diskGib, 20n);
    assert.ok(getEnvPolls >= 2, "wait=true polled until running");

    const unready = await Sandbox.create({ client: cw, image: "alpine", wait: false });
    assert.equal(unready.state, "starting");
    assert.equal(getEnvPolls, 0, "wait=false skips readiness polling");

    // 2. Sandbox.get & Sandbox.list (also via standalone auth options)
    const fetched = await Sandbox.get("sb_1", {
      apiKey: "synthetic-test-key",
      organizationId: "org_1",
      apiUrl: baseUrl1,
    });
    assert.equal(fetched.id, "sb_1");
    assert.deepEqual(fetched.labels, { team: "sdk" });

    const listed = await Sandbox.list({
      client: cw,
      labels: { team: "sdk" },
      state: "running",
    });
    assert.equal(listed.length, 1);
    assert.deepEqual(listLabelsSeen, { team: "sdk" });
    assert.equal(listStateSeen, EnvironmentState.RUNNING);

    // 3. Lifetime: setTimeout, snapshot, updateLabels, stop, start, delete
    await sb.setTimeout(300);
    assert.equal(extendTtlSeen, 300);

    const snap = await sb.snapshot("checkpoint-1");
    assert.equal(snap.id, "snap_1");
    assert.equal(snap.name, "checkpoint-1");
    assert.equal(snap.state, "capturing");
    assert.equal(snap.hasLiveCheckpoint, true);
    assert.deepEqual(snap.liveCheckpoint, {
      memoryBytes: 512n * 1024n * 1024n,
      vcpuCount: 2,
      memoryMib: 4096,
      diskGib: 60,
      restorableLive: true,
      liveRestoreUnavailableReason: "",
    });
    assert.equal(snapshotNameSeen, "checkpoint-1");

    const updatedLabels = await sb.updateLabels({ set: { team: "platform" }, replace: true });
    assert.deepEqual(updatedLabels, { team: "platform" });
    assert.deepEqual(sb.labels, { team: "platform" });

    await sb.stop();
    await sb.start();
    await sb.delete();
    assert.ok(stopCalled && startCalled && deleteCalled);

    // 4. Commands: unary string, argv array (including empty args), >30s timeout forwarding, check=true
    const res1 = await sb.commands.run("echo hi", { cwd: "/workspace", env: { FOO: "bar" }, timeout: 60 });
    assert.equal(res1.exitCode, 0);
    assert.equal(res1.stdout, "ran:/bin/sh -c echo hi");
    assert.deepEqual(execCalls.at(-1), {
      command: ["/bin/sh", "-c", "echo hi"],
      workingDir: "/workspace",
      env: { FOO: "bar" },
      user: "",
      timeoutSec: 60,
      connectTimeoutMs: "65000",
    });

    const rootRes = await sb.commands.run("mkdir -p /logs/agent", { user: "root" });
    assert.equal(rootRes.exitCode, 0);
    assert.equal(execCalls.at(-1)?.user, "root");

    await assert.rejects(
      sb.commands.run("sleep 1", { background: true, user: "root" }),
      /user is not supported for background sessions/,
    );

    const resArgv = await sb.commands.run(["git", "commit", "--allow-empty-message", "-m", ""]);
    assert.equal(resArgv.exitCode, 0);
    assert.deepEqual(execCalls.at(-1)!.command, ["git", "commit", "--allow-empty-message", "-m", ""]);

    const uncheckedFail = await sb.commands.run("fail");
    assert.equal(uncheckedFail.exitCode, 42);
    assert.equal(uncheckedFail.stderr, "boom\n");

    await assert.rejects(
      sb.commands.run("fail", { check: true }),
      (error: unknown) =>
        error instanceof CommandExitError &&
        error instanceof CodewireError &&
        error.exitCode === 42 &&
        error.stdout === "partial\n" &&
        error.stderr === "boom\n",
    );

    // 5. Commands: streaming callbacks via StreamExec
    const outChunks: string[] = [];
    const errChunks: string[] = [];
    const streamRes = await sb.commands.run("echo stream", {
      cwd: "/workspace",
      onStdout: (c) => outChunks.push(c),
      onStderr: (c) => errChunks.push(c),
    });
    assert.equal(streamRes.exitCode, 0);
    assert.equal(streamRes.stdout, "line1\nline2\n");
    assert.equal(streamRes.stderr, "warn1\n");
    assert.deepEqual(outChunks, ["line1\n", "line2\n"]);
    assert.deepEqual(errChunks, ["warn1\n"]);
    assert.equal(streamExecCalls.length, 1);

    const longRes = await sb.commands.run("long-task", { timeout: 120 });
    assert.equal(longRes.exitCode, 0);
    assert.equal(longRes.stdout, "line1\nline2\n");
    assert.equal(longRes.stderr, "warn1\n");
    assert.equal(streamExecCalls.length, 2);
    assert.equal(streamExecCalls.at(-1)?.timeoutSeconds, 120n);
    assert.equal(streamExecCalls.at(-1)?.connectTimeoutMs, "125000");

    // 6. Commands: stdin via ExecService.Run over HTTP/2 (h2c).
    // Node's global fetch speaks HTTP/1.1 on plaintext http://, so route unary
    // fetch calls to the HTTP/1.1 listener while execRun speaks HTTP/2 to baseUrl2.
    const sbH2 = await Sandbox.get("sb_1", {
      apiKey: "synthetic-test-key",
      organizationId: "org_1",
      apiUrl: baseUrl2,
      fetch: (input, init) => {
        const url = typeof input === "string"
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url;
        return globalThis.fetch(url.replace(baseUrl2, baseUrl1), init);
      },
    });
    const stdinOut: string[] = [];
    try {
      const stdinRes = await sbH2.commands.run(["cat"], {
        stdin: "hello stdin",
        onStdout: (c) => stdinOut.push(c),
      });
      assert.equal(stdinRes.exitCode, 0);
      assert.equal(stdinRes.stdout, "echo(cat):hello stdin");
      assert.deepEqual(stdinOut, ["echo(cat):hello stdin"]);
      assert.ok(runCloseStdinSeen, "ExecService.Run closed stdin");
    } finally {
      sbH2.close();
    }

    // 7. Commands: background session handle (sendStdin, wait, kill, timeout)
    const bgOut: string[] = [];
    const bgErr: string[] = [];
    const handle = await sb.commands.run(["worker", "finish-soon"], {
      background: true,
      stdin: "seed\n",
      onStdout: (c) => bgOut.push(c),
      onStderr: (c) => bgErr.push(c),
    });
    assert.equal(handle.sessionId, "sess_1");
    await handle.sendStdin("more\n");
    const waited = await handle.wait({ pollIntervalMs: 10, timeout: 5 });
    assert.equal(waited.exitCode, 0);
    assert.equal(waited.stdout, "started\nin:seed\nin:more\n");
    assert.equal(waited.stderr, "done-err\n");
    assert.equal(bgOut.join(""), "started\nin:seed\nin:more\n");
    assert.deepEqual(bgErr, ["done-err\n"]);

    const longHandle = await sb.commands.run(["sleep", "60"], { background: true });
    await assert.rejects(
      longHandle.wait({ timeout: 0.03, pollIntervalMs: 10 }),
      (error: unknown) => error instanceof TimeoutError && error instanceof CodewireError,
    );
    await longHandle.kill();
    assert.equal((await longHandle.status()).state, "stopped");
    assert.equal((await sb.commands.list()).length, 2);

    // 8. Terminal: open PTY session (positional & options)
    const term = await sb.terminal.open(120, 40);
    assert.equal(term.cols, 120);
    assert.equal(term.rows, 40);
    const termRecord = sessions.get(term.sessionId)!;
    assert.equal(termRecord.pty, true);
    assert.equal(termRecord.cols, 120);
    assert.equal(termRecord.rows, 40);
    await term.sendStdin("ls\n");
    const page = await term.readOutput();
    assert.ok(page.chunks.some((c) => c.stream === "pty" && c.text.includes("in:ls\n")));
    await term.close();
    assert.equal((await term.status()).state, "stopped");

    // 9. Files: read, readBytes, write, writeMany, list, stat, exists, remove, rename, makeDir
    assert.equal(await sb.files.read("/workspace/hello.txt"), "hello world");
    assert.deepEqual(await sb.files.readBytes("/workspace/hello.txt"), enc.encode("hello world"));
    await sb.files.write("/workspace/new.txt", "created");
    assert.equal(await sb.files.read("/workspace/new.txt"), "created");
    const written = await sb.files.writeMany({
      "/workspace/a.txt": "alpha",
      "/workspace/b.bin": new Uint8Array([1, 2, 3]),
    });
    assert.equal(written.length, 2);
    assert.equal(await sb.files.exists("/workspace/a.txt"), true);
    assert.equal(await sb.files.exists("/workspace/nope.txt"), false);
    assert.equal((await sb.files.stat("/workspace/a.txt")).size, 5);
    assert.ok((await sb.files.list("/workspace")).some((e) => e.name === "a.txt"));

    await sb.files.makeDir("/workspace/sub/dir");
    assert.deepEqual(mkdirCalls.at(-1), { path: "/workspace/sub/dir", parents: true, mode: 0 });
    await sb.files.rename("/workspace/a.txt", "/workspace/a2.txt");
    assert.deepEqual(execCalls.at(-1)!.command, ["mv", "--", "/workspace/a.txt", "/workspace/a2.txt"]);
    await sb.files.remove("/workspace/sub");
    assert.deepEqual(removeCalls.at(-1), { path: "/workspace/sub", recursive: true, force: true });
    await sb.files.remove("/workspace/a2.txt", { recursive: false });
    assert.deepEqual(removeCalls.at(-1), { path: "/workspace/a2.txt", recursive: false, force: true });
    await assert.rejects(
      sb.files.remove("/workspace/fail-rm"),
      (error: unknown) => error instanceof PermissionDeniedError,
    );

    // 10. Ports: url reuses existing port, enforces access match, and creates when absent
    const url1 = await sb.ports.url(8080);
    assert.equal(url1, "https://8080-sb1.preview.example.test");
    assert.equal(createPortCalls, 1);
    const url2 = await sb.ports.url(8080);
    assert.equal(url2, url1);
    assert.equal(createPortCalls, 1, "second url() call reused existing port");
    const url3 = await sb.ports.url(8080, { access: "creator" });
    assert.equal(url3, url1);
    assert.equal(createPortCalls, 1, "matching access reuses existing port");
    await assert.rejects(
      sb.ports.url(8080, { access: "public" }),
      (error: unknown) => error instanceof CodewireError && error.status === 409,
    );
    assert.equal((await sb.ports.list()).length, 1);
    await sb.ports.delete("port_8080");
    assert.equal((await sb.ports.list()).length, 0);

    // 11. Typed errors: NotFoundError, PermissionDeniedError, TimeoutError
    await assert.rejects(
      Sandbox.get("missing", { client: cw }),
      (error: unknown) => error instanceof NotFoundError && error instanceof CodewireError && error.status === 404,
    );
    await assert.rejects(
      Sandbox.get("forbidden", { client: cw }),
      (error: unknown) => error instanceof PermissionDeniedError && error instanceof CodewireError && error.status === 403,
    );
    await assert.rejects(
      Sandbox.get("timeout", { client: cw }),
      (error: unknown) => error instanceof TimeoutError && error instanceof CodewireError && error.status === 504,
    );
    const stuck = await Sandbox.get("never-ready", { client: cw });
    await assert.rejects(
      stuck.waitReady({ timeout: 25, interval: 10 }),
      (error: unknown) => error instanceof TimeoutError && error instanceof CodewireError,
    );

    // 12. Input validation before network calls
    await assert.rejects(
      Sandbox.create({ client: cw, preset: "a", presetId: "b" }),
      /preset or presetId/,
    );
    await assert.rejects(
      Sandbox.create({ client: cw, image: "alpine", resources: { cpu: 2, cpuMillicores: 2000 } }),
      /cpu or resources\.cpuMillicores/,
    );
    await assert.rejects(sb.commands.run(""), /non-empty/);
    await assert.rejects(sb.commands.run(["", "arg"]), /executable/);
    await assert.rejects(sb.ports.url(0), /1 and 65535/);
    await assert.rejects(sb.setTimeout(-10), /positive integer/);

    // 13. Application-secret selection on Sandbox.create (string selector and ProjectSecretBindings)
    await Sandbox.create({
      client: cw,
      image: "workspace",
      secrets: "anchor",
      networkPolicy: "anchor-only",
      wait: false,
    });
    assert.equal(createRequestSeen.projectSpec.secrets.project, "anchor");
    assert.equal(createRequestSeen.projectSpec.secrets.environment, "");
    assert.equal(createRequestSeen.projectSpec.secrets.organization, false);
    assert.equal(createRequestSeen.networkPolicy, "anchor-only");

    await Sandbox.create({
      client: cw,
      image: "workspace",
      secrets: "platform:anchor/prod",
      wait: false,
    });
    assert.equal(createRequestSeen.projectSpec.secrets.project, "platform:anchor");
    assert.equal(createRequestSeen.projectSpec.secrets.environment, "prod");

    await Sandbox.create({
      client: cw,
      image: "workspace",
      secrets: { project: "anchor", environment: "staging", organization: true, user: "platform" },
      confirmPersonalSecrets: true,
      wait: false,
    });
    assert.equal(createRequestSeen.projectSpec.secrets.project, "anchor");
    assert.equal(createRequestSeen.projectSpec.secrets.environment, "staging");
    assert.equal(createRequestSeen.projectSpec.secrets.organization, true);
    assert.equal(createRequestSeen.confirmPersonalSecrets, true);

    await assert.rejects(
      Sandbox.create({ client: cw, secrets: "" }),
      /secrets/,
    );
    await assert.rejects(
      Sandbox.create({ client: cw, secrets: "local:anchor" }),
      /local/,
    );
    await assert.rejects(
      Sandbox.create({ client: cw, secrets: "anchor/" }),
      /project\/environment/,
    );
    await assert.rejects(
      Sandbox.create({ client: cw, secrets: "anchor/prod/extra" }),
      /project\/environment/,
    );
    await assert.rejects(
      Sandbox.create({ client: cw, secrets: { environment: "prod" } }),
      /secrets\.project/,
    );

    // 14. Fast-path create skips redundant GetEnvironment when already running,
    // and waitReady clamps sleep to the remaining timeout deadline.
    const instant = await Sandbox.create({
      client: cw,
      name: "already-running",
      image: "workspace",
    });
    assert.equal(instant.state, "running");
    assert.equal(getEnvPolls, 0, "already-running create should not issue GetEnvironment");

    const waitStart = Date.now();
    await assert.rejects(
      stuck.waitReady({ timeout: 30, interval: 5_000 }),
      (error: unknown) => error instanceof TimeoutError && error instanceof CodewireError,
    );
    assert.ok(
      Date.now() - waitStart < 1_000,
      "waitReady must clamp sleep to remaining timeout instead of sleeping full interval",
    );

    // 15. CreateAndExec single-RTT fast path, check option, UNIMPLEMENTED fallback,
    //     and fail-closed confidential refusal.
    createAndExecCalls = 0;
    createAndExecMode = "ok";
    const cae = await Sandbox.createAndExec("echo hi", {
      client: cw,
      image: "python:3.12-slim",
      name: "one-shot",
      cwd: "/workspace/app",
      commandEnv: { GREETING: "hi" },
      commandTimeout: 25,
      user: "root",
      labels: { mode: "cae" },
    });
    assert.equal(createAndExecCalls, 1);
    assert.equal(cae.sandbox.id, "sb_cae_1");
    assert.equal(cae.sandbox.state, "running");
    assert.equal(cae.result.exitCode, 0);
    assert.equal(cae.result.stdout, "cae-stdout");
    assert.deepEqual(createAndExecRequestSeen.initialCommand.command, ["/bin/sh", "-c", "echo hi"]);
    assert.equal(createAndExecRequestSeen.initialCommand.workingDir, "/workspace/app");
    assert.deepEqual(createAndExecRequestSeen.initialCommand.env, { GREETING: "hi" });
    assert.equal(createAndExecRequestSeen.initialCommand.timeout.seconds, 25n);
    assert.equal(createAndExecRequestSeen.initialCommand.user, "root");
    assert.equal(
      createAndExecTimeoutHeader,
      "330000",
      "waitTimeout (300s) + commandTimeout (25s) + 5s transport buffer",
    );

    // Custom waitTimeout + commandTimeout -> 60s + 25s + 5s = 90s.
    await cw.sandboxes.createAndExec("echo custom-wait", {
      image: "alpine",
      waitTimeout: 60_000,
      commandTimeout: 25,
    });
    assert.equal(
      createAndExecTimeoutHeader,
      "90000",
      "custom waitTimeout + commandTimeout + 5s transport buffer",
    );

    // Omitted commandTimeout -> default waitTimeout (300s) + default exec (600s) + 5s = 905s.
    await cw.sandboxes.createAndExec("echo default-timeouts", {
      image: "alpine",
    });
    assert.equal(
      createAndExecTimeoutHeader,
      "905000",
      "waitTimeout (300s) + default exec timeout (600s) + 5s transport buffer",
    );

    // Non-zero exit with check: true raises CommandExitError.
    createAndExecMode = "nonzero";
    await assert.rejects(
      cw.sandboxes.createAndExec(["false"], { image: "alpine", check: true }),
      (error: unknown) =>
        error instanceof CommandExitError &&
        error.exitCode === 7 &&
        error.stderr === "cae-stderr",
    );

    // Older server UNIMPLEMENTED cleanly falls back to CreateEnvironment + wait + Exec.
    createAndExecMode = "unimplemented";
    createRequestSeen = null;
    const execCountBeforeFallback = execCalls.length;
    const fallback = await cw.sandboxes.createAndExec(["uname", "-a"], {
      name: "fallback-sb",
      image: "alpine",
      cwd: "/tmp",
      commandEnv: { FALLBACK: "1" },
      commandTimeout: 12,
      user: "root",
    });
    assert.equal(fallback.sandbox.id, "sb_1");
    assert.equal(fallback.sandbox.state, "running");
    assert.equal(createRequestSeen.name, "fallback-sb");
    assert.equal(execCalls.length, execCountBeforeFallback + 1);
    assert.deepEqual(execCalls[execCalls.length - 1].command, ["uname", "-a"]);
    assert.equal(execCalls[execCalls.length - 1].workingDir, "/tmp");
    assert.equal(execCalls[execCalls.length - 1].user, "root");
    assert.equal(execCalls[execCalls.length - 1].connectTimeoutMs, "17000");

    // Fallback with omitted commandTimeout still uses 600s + 5s transport budget.
    await cw.sandboxes.createAndExec(["uname"], { image: "alpine" });
    assert.equal(execCalls[execCalls.length - 1].connectTimeoutMs, "605000");

    // Confidential refusal (FailedPrecondition) fails closed without falling back.
    createAndExecMode = "ok";
    createRequestSeen = null;
    const execCountBeforeConf = execCalls.length;
    await assert.rejects(
      cw.sandboxes.createAndExec("echo no", {
        isolationTier: "confidential",
      }),
      (error: unknown) =>
        error instanceof CodewireError &&
        error.status === 400 &&
        error.detail.includes("confidential"),
    );
    assert.equal(createRequestSeen, null, "confidential refusal must not fall back to createEnvironment");
    assert.equal(execCalls.length, execCountBeforeConf, "confidential refusal must not fall back to exec");

    // Low-level Environments.createAndExec validation & happy path.
    const envCae = await cw.environments.createAndExec(
      { project_spec: { schema_version: 1, working_directory: "/workspace" } },
      { command: ["id"], user: "root", timeout: 10 },
    );
    assert.equal(envCae.environment.id, "sb_cae_1");
    assert.equal(envCae.exec.exit_code, 0);
    assert.equal(envCae.exec.stdout, "cae-stdout");

    await assert.rejects(
      cw.sandboxes.createAndExec("", { image: "alpine" }),
      /non-empty/,
    );
    await assert.rejects(
      cw.sandboxes.createAndExec("echo ok", { commandTimeout: 0 }),
      /commandTimeout/,
    );
    await assert.rejects(
      cw.sandboxes.createAndExec("echo ok", { waitTimeout: 0 }),
      /waitTimeout/,
    );

    console.log("sandbox: ok (15 groups passed)");
  } finally {
    cw.close();
    for (const session of http2Sessions) {
      session.destroy();
    }
    http1Server.closeAllConnections();
    await new Promise<void>((resolve) => http1Server.close(() => resolve()));
    await new Promise<void>((resolve) => http2Server.close(() => resolve()));
  }
}
