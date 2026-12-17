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
  AttachSessionResponseSchema,
  EnvironmentSessionOutputStream,
  EnvironmentSessionProgramStatusSchema,
  EnvironmentSessionProgramStatusState,
  EnvironmentSessionSchema,
  EnvironmentSessionService,
  EnvironmentSessionState,
} from "@codewire/proto-ts/gen/codewire/v1/environment_session_pb";
import {
  Codewire,
  CodewireError,
  CommandExitError,
  ManagedSession,
  NotFoundError,
  PermissionDeniedError,
  Sandbox,
  SessionHandle,
  TimeoutError,
  type SessionAttachEvent,
  type SessionOutputGap,
  type SessionProgramStatus,
} from "./index.js";

const enc = new TextEncoder();
const dec = new TextDecoder();
const ts = (iso: string) => timestampFromDate(new Date(iso));

interface StoredSession {
  sessionId: string;
  name: string;
  state: EnvironmentSessionState;
  command: string[];
  workingDir: string;
  env: Record<string, string>;
  pty: boolean;
  term: string;
  columns: number;
  rows: number;
  createdAt: ReturnType<typeof ts>;
  startedAt?: ReturnType<typeof ts>;
  finishedAt?: ReturnType<typeof ts>;
  exitCode?: number;
  outputStartOffset: bigint;
  outputEndOffset: bigint;
  statusMessage: string;
  parentSessionId?: string;
  cleanupUnknown: boolean;
  launchGeneration: bigint;
  endAfterDetachedSeconds: number;
  inputEndOffset?: bigint;
  programStatus?: {
    state: EnvironmentSessionProgramStatusState;
    app: string;
    kind: string;
    title: string;
    message: string;
    updatedAt: ReturnType<typeof ts>;
  };
  chunks: Array<{
    offset: bigint;
    nextOffset: bigint;
    stream: EnvironmentSessionOutputStream;
    data: Uint8Array;
  }>;
  stdinReceived: string[];
  polls: number;
}

function toProto(s: StoredSession) {
  return create(EnvironmentSessionSchema, {
    sessionId: s.sessionId,
    name: s.name,
    state: s.state,
    command: s.command,
    workingDir: s.workingDir,
    pty: s.pty,
    createdAt: s.createdAt,
    startedAt: s.startedAt,
    finishedAt: s.finishedAt,
    exitCode: s.exitCode,
    outputStartOffset: s.outputStartOffset,
    outputEndOffset: s.outputEndOffset,
    statusMessage: s.statusMessage,
    parentSessionId: s.parentSessionId,
    cleanupUnknown: s.cleanupUnknown,
    launchGeneration: s.launchGeneration,
    endAfterDetachedSeconds: s.endAfterDetachedSeconds,
    inputEndOffset: s.inputEndOffset,
    programStatus: s.programStatus
      ? create(EnvironmentSessionProgramStatusSchema, s.programStatus)
      : undefined,
  });
}

export async function runSessionsTests(): Promise<void> {
  let counter = 0;
  const store = new Map<string, StoredSession>();
  const launchRequests: Array<{
    orgId: string;
    environmentId: string;
    command: string[];
    workingDir: string;
    env: Record<string, string>;
    pty: boolean;
    term: string;
    columns: number;
    rows: number;
    name: string;
    parentSessionId?: string;
    endAfterDetachedSeconds: number;
  }> = [];
  const restartRequests: Array<{
    sessionId: string;
    expectedLaunchGeneration?: bigint;
  }> = [];
  const readRequests: Array<{
    sessionId: string;
    offset: bigint;
    limit: bigint;
    allowHistoryGap: boolean;
  }> = [];
  const attachFramesSeen: Array<{
    case: string;
    value: unknown;
  }> = [];

  const routes = (router: import("@connectrpc/connect").ConnectRouter) => {
    router.service(EnvironmentService, {
      async getEnvironment(req) {
        return {
          environment: create(EnvironmentSchema, {
            id: req.environmentId,
            orgId: req.orgId || "org_1",
            createdBy: "user_1",
            type: "sandbox",
            name: "sessions-sb",
            state: EnvironmentState.RUNNING,
            desiredState: DesiredState.STARTED,
            isolationTier: IsolationTier.STANDARD,
            visibility: EnvironmentVisibility.ORGANIZATION,
            stateChangedAt: ts("2026-12-17T10:00:00Z"),
            createdAt: ts("2026-12-17T10:00:00Z"),
            cpuMillicores: 2000,
            memoryMb: 4096,
            diskGb: 20,
          }),
        };
      },
    });

    router.service(EnvironmentSessionService, {
      async launchSession(req) {
        launchRequests.push({
          orgId: req.orgId,
          environmentId: req.environmentId,
          command: [...req.command],
          workingDir: req.workingDir,
          env: { ...req.env },
          pty: req.pty,
          term: req.term,
          columns: req.columns,
          rows: req.rows,
          name: req.name,
          parentSessionId: req.parentSessionId,
          endAfterDetachedSeconds: req.endAfterDetachedSeconds,
        });
        if (req.name === "forbidden-name") {
          throw new ConnectError("permission denied", Code.PermissionDenied, undefined, [
            { desc: ErrorInfoSchema, value: { reason: "FORBIDDEN_SESSION", domain: "codewire.sh", metadata: {} } },
          ]);
        }
        counter++;
        const id = `msess_${counter}`;
        const firstData = enc.encode("boot\n");
        const record: StoredSession = {
          sessionId: id,
          name: req.name,
          state: EnvironmentSessionState.RUNNING,
          command: [...req.command],
          workingDir: req.workingDir || "/workspace",
          env: { ...req.env },
          pty: req.pty,
          term: req.term,
          columns: req.columns,
          rows: req.rows,
          createdAt: ts("2026-12-17T10:00:00Z"),
          startedAt: ts("2026-12-17T10:00:01Z"),
          outputStartOffset: 0n,
          outputEndOffset: BigInt(firstData.byteLength),
          statusMessage: "running",
          parentSessionId: req.parentSessionId,
          cleanupUnknown: req.name === "cleanup-unknown",
          launchGeneration: 1n,
          endAfterDetachedSeconds: req.endAfterDetachedSeconds,
          inputEndOffset: undefined,
          programStatus: req.pty
            ? {
                state: EnvironmentSessionProgramStatusState.WORKING,
                app: "agent",
                kind: "task",
                title: "Building",
                message: "Compiling SDK",
                updatedAt: ts("2026-12-17T10:00:02Z"),
              }
            : undefined,
          chunks: [
            {
              offset: 0n,
              nextOffset: BigInt(firstData.byteLength),
              stream: req.pty
                ? EnvironmentSessionOutputStream.PTY
                : EnvironmentSessionOutputStream.STDOUT,
              data: firstData,
            },
          ],
          stdinReceived: [],
          polls: 0,
        };
        store.set(id, record);
        return { session: toProto(record) };
      },

      async listSessions() {
        return { sessions: [...store.values()].map(toProto) };
      },

      async getSession(req) {
        const s = store.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        s.polls++;
        if (s.name === "wait-ok" && s.polls >= 2 && s.state === EnvironmentSessionState.RUNNING) {
          s.state = EnvironmentSessionState.EXITED;
          s.exitCode = 0;
          s.finishedAt = ts("2026-12-17T10:00:05Z");
          s.statusMessage = "exited cleanly";
        }
        if (s.name === "wait-fail" && s.polls >= 2 && s.state === EnvironmentSessionState.RUNNING) {
          s.state = EnvironmentSessionState.FAILED;
          s.exitCode = 7;
          s.finishedAt = ts("2026-12-17T10:00:06Z");
          s.statusMessage = "crashed with exit 7";
        }
        return { session: toProto(s) };
      },

      async stopSession(req) {
        const s = store.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        s.state = EnvironmentSessionState.STOPPED;
        s.exitCode = 143;
        s.finishedAt = ts("2026-12-17T10:00:10Z");
        s.statusMessage = "stopped by user";
        return { session: toProto(s) };
      },

      async restartSession(req) {
        restartRequests.push({
          sessionId: req.sessionId,
          expectedLaunchGeneration: req.expectedLaunchGeneration,
        });
        const s = store.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        if (
          req.expectedLaunchGeneration !== undefined &&
          req.expectedLaunchGeneration !== s.launchGeneration
        ) {
          throw new ConnectError("launch generation mismatch", Code.FailedPrecondition, undefined, [
            { desc: ErrorInfoSchema, value: { reason: "GENERATION_MISMATCH", domain: "codewire.sh", metadata: {} } },
          ]);
        }
        s.launchGeneration += 1n;
        s.state = EnvironmentSessionState.RUNNING;
        s.exitCode = undefined;
        s.finishedAt = undefined;
        s.startedAt = ts("2026-12-17T10:01:00Z");
        s.statusMessage = `restarted gen ${s.launchGeneration}`;
        return { session: toProto(s) };
      },

      async sendSessionInput(req) {
        const s = store.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        if (s.name === "timeout-input") {
          throw new ConnectError("input ack timed out", Code.DeadlineExceeded);
        }
        const text = dec.decode(req.data);
        s.stdinReceived.push(text);
        const out = enc.encode(`echo:${text}`);
        const start = s.outputEndOffset;
        const next = start + BigInt(out.byteLength);
        s.chunks.push({
          offset: start,
          nextOffset: next,
          stream: s.pty
            ? EnvironmentSessionOutputStream.PTY
            : EnvironmentSessionOutputStream.STDOUT,
          data: out,
        });
        s.outputEndOffset = next;
        return {};
      },

      async readSessionOutput(req) {
        readRequests.push({
          sessionId: req.sessionId,
          offset: req.offset,
          limit: req.limit,
          allowHistoryGap: req.allowHistoryGap,
        });
        const s = store.get(req.sessionId);
        if (!s) throw new ConnectError("session not found", Code.NotFound);
        const historyGap = req.offset < s.outputStartOffset;
        if (historyGap && !req.allowHistoryGap) {
          throw new ConnectError("requested offset precedes retained history", Code.OutOfRange);
        }
        const effectiveStart = historyGap ? s.outputStartOffset : req.offset;
        const out = [];
        let bytes = 0n;
        let lastOffset = effectiveStart;
        let moreRemaining = false;
        for (const chunk of s.chunks) {
          if (chunk.nextOffset <= effectiveStart) continue;
          if (req.limit > 0n && bytes > 0n && bytes + BigInt(chunk.data.byteLength) > req.limit) {
            moreRemaining = true;
            break;
          }
          out.push(chunk);
          bytes += BigInt(chunk.data.byteLength);
          lastOffset = chunk.nextOffset;
        }
        return {
          chunks: out,
          nextOffset: lastOffset,
          eof: !moreRemaining && s.state !== EnvironmentSessionState.RUNNING,
          retainedStartOffset: s.outputStartOffset,
          historyGap,
        };
      },

      async *attachSession(requests) {
        let attached: StoredSession | undefined;
        let inputStream = "";
        let inputOffset = 0n;
        for await (const frame of requests) {
          attachFramesSeen.push({ case: frame.input.case ?? "undefined", value: frame.input.value });
          if (frame.input.case === "open") {
            const open = frame.input.value;
            if (open.sessionId === "missing-attach") {
              throw new ConnectError("session not found", Code.NotFound);
            }
            attached = store.get(open.sessionId);
            if (!attached) {
              throw new ConnectError("session not found", Code.NotFound);
            }
            inputStream = open.inputStream;
            inputOffset = open.inputOffset;
            if (inputStream) {
              attached.inputEndOffset = inputOffset;
            }
            // Emit historyGap if requested outputOffset < outputStartOffset
            if (open.outputOffset < attached.outputStartOffset) {
              yield create(AttachSessionResponseSchema, {
                event: {
                  case: "historyGap",
                  value: {
                    requestedOffset: open.outputOffset,
                    retainedStartOffset: attached.outputStartOffset,
                  },
                },
              });
            }
            // Emit initial status (with programStatus if set)
            yield create(AttachSessionResponseSchema, {
              event: {
                case: "status",
                value: { session: toProto(attached) },
              },
            });
            // Replay chunks >= outputOffset
            for (const chunk of attached.chunks) {
              if (chunk.offset >= open.outputOffset) {
                yield create(AttachSessionResponseSchema, {
                  event: { case: "output", value: chunk },
                });
              }
            }
          } else if (frame.input.case === "resize" && attached) {
            attached.columns = frame.input.value.columns;
            attached.rows = frame.input.value.rows;
            // Repeat identical programStatus to test deduplication
            yield create(AttachSessionResponseSchema, {
              event: {
                case: "status",
                value: { session: toProto(attached) },
              },
            });
          } else if (frame.input.case === "stdin" && attached) {
            const text = dec.decode(frame.input.value);
            const data = enc.encode(`live:${text}`);
            const start = attached.outputEndOffset;
            const next = start + BigInt(data.byteLength);
            const chunk = {
              offset: start,
              nextOffset: next,
              stream: attached.pty
                ? EnvironmentSessionOutputStream.PTY
                : EnvironmentSessionOutputStream.STDOUT,
              data,
            };
            attached.chunks.push(chunk);
            attached.outputEndOffset = next;
            yield create(AttachSessionResponseSchema, {
              event: { case: "output", value: chunk },
            });
          } else if (frame.input.case === "stdinAt" && attached) {
            const text = dec.decode(frame.input.value.data);
            const end = frame.input.value.offset + BigInt(frame.input.value.data.byteLength);
            attached.inputEndOffset = end;
            // Update programStatus to DONE to verify change event
            attached.programStatus = {
              state: EnvironmentSessionProgramStatusState.DONE,
              app: "agent",
              kind: "task",
              title: "Finished",
              message: `ack:${text.trim()}`,
              updatedAt: ts("2026-12-17T10:02:00Z"),
            };
            yield create(AttachSessionResponseSchema, {
              event: {
                case: "status",
                value: { session: toProto(attached) },
              },
            });
          } else if (frame.input.case === "detach") {
            return;
          }
        }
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
  const baseUrl1 = `http://127.0.0.1:${(http1Server.address() as { port: number }).port}`;
  const baseUrl2 = `http://127.0.0.1:${(http2Server.address() as { port: number }).port}`;

  // Route unary fetch calls to HTTP/1.1 while bidi HTTP/2 streams hit baseUrl2.
  const cw = new Codewire({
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

  try {
    const sb = await Sandbox.get("sb_sessions", { client: cw });

    // 1. Alias identity & full launch() options + metadata fields
    assert.equal(ManagedSession, SessionHandle);
    const parent = await sb.sessions.launch({
      command: ["python3", "-u", "server.py"],
      workingDir: "/workspace/app",
      env: { PORT: "8080" },
      pty: true,
      term: "xterm-256color",
      cols: 120,
      rows: 40,
      name: "web-server",
      endAfterDetachedSeconds: 3600,
    });
    assert.ok(parent instanceof SessionHandle);
    assert.ok(parent instanceof ManagedSession);
    assert.equal(parent.sessionId, "msess_1");
    assert.equal(parent.name, "web-server");
    assert.equal(parent.state, "running");
    assert.deepEqual(parent.command, ["python3", "-u", "server.py"]);
    assert.equal(parent.workingDir, "/workspace/app");
    assert.equal(parent.pty, true);
    assert.equal(parent.createdAt, "2026-12-17T10:00:00.000Z");
    assert.equal(parent.startedAt, "2026-12-17T10:00:01.000Z");
    assert.equal(parent.finishedAt, undefined);
    assert.equal(parent.exitCode, undefined);
    assert.equal(parent.outputStartOffset, 0n);
    assert.equal(parent.outputEndOffset, 5n);
    assert.equal(parent.statusMessage, "running");
    assert.equal(parent.parentSessionId, undefined);
    assert.equal(parent.cleanupUnknown, false);
    assert.equal(parent.launchGeneration, 1n);
    assert.equal(parent.endAfterDetachedSeconds, 3600);
    assert.equal(parent.inputEndOffset, undefined);
    assert.deepEqual(parent.programStatus, {
      state: "working",
      app: "agent",
      kind: "task",
      title: "Building",
      message: "Compiling SDK",
      updatedAt: "2026-12-17T10:00:02.000Z",
    });

    assert.deepEqual(launchRequests.at(-1), {
      orgId: "org_1",
      environmentId: "sb_sessions",
      command: ["python3", "-u", "server.py"],
      workingDir: "/workspace/app",
      env: { PORT: "8080" },
      pty: true,
      term: "xterm-256color",
      columns: 120,
      rows: 40,
      name: "web-server",
      parentSessionId: undefined,
      endAfterDetachedSeconds: 3600,
    });

    // 2. run(cmd, opts) with parentSessionId, cwd, cleanupUnknown, and PTY shell default
    const child = await sb.sessions.run("echo hello", {
      cwd: "/workspace/child",
      name: "cleanup-unknown",
      parentSessionId: parent.sessionId,
      endAfterDetachedSeconds: 120,
    });
    assert.equal(child.parentSessionId, parent.sessionId);
    assert.equal(child.cleanupUnknown, true);
    assert.deepEqual(child.command, ["/bin/sh", "-c", "echo hello"]);
    assert.equal(child.workingDir, "/workspace/child");
    assert.equal(child.endAfterDetachedSeconds, 120);

    const defaultShellPty = await sb.sessions.launch({ pty: true, name: "shell-pty" });
    assert.deepEqual(defaultShellPty.command, []);
    assert.equal(launchRequests.at(-1)?.term, "xterm-256color");

    // Validation errors on launch
    await assert.rejects(
      sb.sessions.launch({ cwd: "/a", workingDir: "/b", command: "echo hi" }),
      /set either cwd or workingDir, not both/,
    );
    await assert.rejects(
      sb.sessions.launch({ pty: false }),
      /command is required when pty is false/,
    );
    await assert.rejects(
      sb.sessions.launch({ command: "echo hi", endAfterDetachedSeconds: -1 }),
      /non-negative integer/,
    );

    // 3. list(), get(), handle(), refresh()
    const listed = await sb.sessions.list();
    assert.equal(listed.length, 3);
    assert.equal(listed[0].sessionId, parent.sessionId);
    assert.equal(listed[1].parentSessionId, parent.sessionId);
    assert.equal(listed[1].cleanupUnknown, true);

    const fetched = await sb.sessions.get(parent.sessionId);
    assert.equal(fetched.sessionId, parent.sessionId);
    assert.equal(fetched.programStatus?.state, "working");

    const wrapped = await sb.sessions.handle(child.sessionId);
    assert.ok(wrapped instanceof SessionHandle);
    assert.equal(wrapped.sessionId, child.sessionId);
    assert.equal((await wrapped.refresh()).sessionId, child.sessionId);

    // 4. sendInput + cursor-based readOutput + maxBytes + historyGap/truncated
    await parent.sendInput("ping\n");
    await sb.sessions.sendInput(parent.sessionId, enc.encode("pong\n"));
    await assert.rejects(parent.sendInput(""), /must not be empty/);

    const page1 = await parent.readOutput({ offset: 0n, maxBytes: 10n });
    assert.equal(page1.chunks.length, 1);
    assert.equal(page1.chunks[0].text, "boot\n");
    assert.equal(page1.outputStartOffset, 0n);
    assert.equal(page1.retainedStartOffset, 0n);
    assert.equal(page1.outputEndOffset, 5n);
    assert.equal(page1.nextOffset, 5n);
    assert.equal(page1.hasMore, true);
    assert.equal(page1.eof, false);
    assert.equal(page1.truncated, false);
    assert.equal(page1.historyGap, false);
    assert.equal(readRequests.at(-1)?.limit, 10n);

    const page2 = await sb.sessions.readOutput(parent.sessionId, { offset: page1.outputEndOffset });
    assert.equal(page2.chunks.map((c) => c.text).join(""), "echo:ping\necho:pong\n");
    assert.equal(page2.outputEndOffset, 25n);

    // Simulate retention truncation
    store.get(parent.sessionId)!.outputStartOffset = 5n;
    await assert.rejects(
      parent.readOutput({ offset: 0n }),
      (err: unknown) => err instanceof CodewireError && err.status === 400,
    );
    const gapPage = await parent.readOutput({ offset: 0n, allowHistoryGap: true });
    assert.equal(gapPage.historyGap, true);
    assert.equal(gapPage.truncated, true);
    assert.equal(gapPage.outputStartOffset, 5n);
    assert.equal(gapPage.retainedStartOffset, 5n);
    assert.equal(gapPage.chunks.map((c) => c.text).join(""), "echo:ping\necho:pong\n");

    await assert.rejects(
      parent.readOutput({ maxBytes: 10, limit: 10 }),
      /set either maxBytes or limit, not both/,
    );

    // 5. stop() & restart() (with and without expectedLaunchGeneration CAS guard)
    const stopped = await parent.stop();
    assert.equal(stopped.state, "stopped");
    assert.equal(stopped.exitCode, 143);
    assert.equal(parent.state, "stopped");
    assert.equal(parent.exitCode, 143);

    await assert.rejects(
      parent.restart({ expectedLaunchGeneration: 99n }),
      (err: unknown) =>
        err instanceof CodewireError &&
        err.status === 400 &&
        err.reason === "GENERATION_MISMATCH",
    );

    const restarted = await parent.restart({ expectedLaunchGeneration: 1n });
    assert.equal(restarted.state, "running");
    assert.equal(restarted.launchGeneration, 2n);
    assert.equal(restarted.exitCode, undefined);
    assert.equal(parent.launchGeneration, 2n);
    assert.equal(restartRequests.at(-1)?.expectedLaunchGeneration, 1n);

    const restarted2 = await sb.sessions.restart(parent.sessionId);
    assert.equal(restarted2.launchGeneration, 3n);

    // 6. attach() streaming: historyGap, status, output, resize, stdin, stdinAt, programStatus, detach
    const cbOutputs: string[] = [];
    const cbGaps: SessionOutputGap[] = [];
    const cbProgramStatuses: SessionProgramStatus[] = [];
    const cbStatuses: number[] = [];
    const receivedEvents: SessionAttachEvent[] = [];

    const attachment = await parent.attach({
      outputOffset: 0n, // triggers historyGap because outputStartOffset is 5n
      inputStream: "stream-abc",
      inputOffset: 0n,
      cols: 100,
      rows: 30,
      onOutput: (chunk) => cbOutputs.push(chunk.text),
      onHistoryGap: (gap) => cbGaps.push(gap),
      onProgramStatus: (ps) => cbProgramStatuses.push(ps),
      onStatus: () => cbStatuses.push(1),
    });

    await attachment.sendInput("hello\n");
    await attachment.resize(140, 45);
    await attachment.sendInput("go\n", { offset: 0n });
    await attachment.detach();

    for await (const ev of attachment) {
      receivedEvents.push(ev);
    }
    await attachment.done;

    assert.equal(attachment.closed, true);
    assert.equal(cbGaps.length, 1);
    assert.deepEqual(cbGaps[0], { requestedOffset: 0n, retainedStartOffset: 5n });
    assert.ok(cbOutputs.join("").includes("live:hello\n"));
    // Initial WORKING + updated DONE (resize repeated WORKING and was deduplicated)
    assert.equal(cbProgramStatuses.length, 2);
    assert.equal(cbProgramStatuses[0].state, "working");
    assert.equal(cbProgramStatuses[1].state, "done");
    assert.equal(cbProgramStatuses[1].message, "ack:go");
    assert.equal(attachment.session?.inputEndOffset, 3n);
    assert.equal(parent.inputEndOffset, 3n);
    assert.equal(parent.programStatus?.state, "done");
    assert.ok(cbStatuses.length >= 3);
    assert.ok(receivedEvents.some((e) => e.type === "historyGap"));
    assert.ok(receivedEvents.some((e) => e.type === "output"));
    assert.ok(receivedEvents.some((e) => e.type === "status"));
    assert.ok(receivedEvents.some((e) => e.type === "programStatus"));

    // Verify wire frames sent: open, initial resize, stdin, resize, stdinAt, detach
    assert.deepEqual(
      attachFramesSeen.map((f) => f.case),
      ["open", "resize", "stdin", "resize", "stdinAt", "detach"],
    );

    // Attach error mapping (NotFound)
    const missingAtt = await sb.sessions.attach("missing-attach");
    await assert.rejects(
      async () => {
        for await (const _ev of missingAtt) {
          // drain
        }
      },
      (err: unknown) => err instanceof NotFoundError,
    );
    await assert.rejects(missingAtt.done, (err: unknown) => err instanceof NotFoundError);

    // Attach validation errors
    await assert.rejects(
      sb.sessions.attach(parent.sessionId, { cols: 80 }),
      /set both cols and rows together/,
    );

    // 7. wait(): success, check=true failure, and TimeoutError
    const waitOk = await sb.sessions.run("true", { name: "wait-ok" });
    const doneOk = await waitOk.wait({ pollIntervalMs: 10, timeout: 5, check: true });
    assert.equal(doneOk.state, "exited");
    assert.equal(doneOk.exitCode, 0);
    assert.equal(waitOk.state, "exited");

    const waitFail = await sb.sessions.run("false", { name: "wait-fail" });
    await assert.rejects(
      waitFail.wait({ pollIntervalMs: 10, timeout: 5, check: true }),
      (err: unknown) => err instanceof CommandExitError && err.exitCode === 7,
    );

    const waitSlow = await sb.sessions.run("sleep 60", { name: "wait-slow" });
    await assert.rejects(
      sb.sessions.wait(waitSlow.sessionId, { pollIntervalMs: 10, timeout: 0.03 }),
      (err: unknown) => err instanceof TimeoutError,
    );

    // 8. Deliverable 2: commands.run({ background: true }) and terminal.open() pass-throughs + restart()
    await assert.rejects(
      sb.commands.run("echo fg", { name: "nope" }),
      /only supported for background sessions/,
    );

    const bgCmd = await sb.commands.run("sleep 30", {
      background: true,
      name: "bg-named",
      parentSessionId: parent.sessionId,
      endAfterDetachedSeconds: 900,
    });
    assert.equal(bgCmd.session.name, "bg-named");
    assert.equal(bgCmd.session.parentSessionId, parent.sessionId);
    assert.equal(bgCmd.session.endAfterDetachedSeconds, 900);
    assert.equal(bgCmd.session.launchGeneration, 1n);

    const bgRestarted = await bgCmd.restart({ expectedLaunchGeneration: 1n });
    assert.equal(bgRestarted.launchGeneration, 2n);
    assert.equal(bgCmd.session.launchGeneration, 2n);

    const term = await sb.terminal.open({
      cols: 100,
      rows: 32,
      name: "term-named",
      parentSessionId: parent.sessionId,
      endAfterDetachedSeconds: 600,
    });
    assert.equal(term.session.name, "term-named");
    assert.equal(term.session.parentSessionId, parent.sessionId);
    assert.equal(term.session.endAfterDetachedSeconds, 600);
    const termRestarted = await term.restart();
    assert.equal(termRestarted.launchGeneration, 2n);

    // 9. Error mapping on unary RPCs
    await assert.rejects(
      sb.sessions.launch({ command: "echo no", name: "forbidden-name" }),
      (err: unknown) => err instanceof PermissionDeniedError && err.reason === "FORBIDDEN_SESSION",
    );
    await assert.rejects(
      sb.sessions.get("does-not-exist"),
      (err: unknown) => err instanceof NotFoundError,
    );
    const timeoutInput = await sb.sessions.run("cat", { name: "timeout-input" });
    await assert.rejects(
      timeoutInput.sendInput("x"),
      (err: unknown) => err instanceof TimeoutError,
    );

    console.log("sessions: ok (9 groups passed)");
  } finally {
    cw.close();
    for (const session of http2Sessions) {
      session.destroy();
    }
    await Promise.all([
      new Promise<void>((resolve) => http1Server.close(() => resolve())),
      new Promise<void>((resolve) => http2Server.close(() => resolve())),
    ]);
  }
}
