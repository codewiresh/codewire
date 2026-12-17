import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import {
  AttachSessionRequestSchema,
  EnvironmentSessionOutputStream,
  EnvironmentSessionProgramStatusState,
  EnvironmentSessionState,
  type EnvironmentSession,
  type EnvironmentSessionOutputChunk,
  type EnvironmentSessionProgramStatus,
} from "@codewire/proto-ts/gen/codewire/v1/environment_session_pb";
import type { CodewireClients } from "./transport.js";
import { CommandExitError, TimeoutError, mapConnectError } from "./types.js";

const DEFAULT_POLL_INTERVAL_MS = 200;
const UINT32_MAX = 4_294_967_295;
const UINT64_MAX = 0xffff_ffff_ffff_ffffn;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export type SandboxSessionState =
  | "unspecified"
  | "starting"
  | "running"
  | "stopping"
  | "stopped"
  | "exited"
  | "failed"
  | "interrupted";

export type SessionProgramStatusState =
  | "unspecified"
  | "idle"
  | "working"
  | "blocked"
  | "done"
  | "error";

/** Sanitized OSC 7501 Program Status Protocol report from a live PTY session. */
export interface SessionProgramStatus {
  readonly state: SessionProgramStatusState;
  readonly app: string;
  readonly kind: string;
  readonly title: string;
  readonly message: string;
  readonly updatedAt?: string;
}

/** Snapshot of one durable session inside a Sandbox. */
export interface SandboxSession {
  readonly sessionId: string;
  readonly name: string;
  readonly state: SandboxSessionState;
  readonly command: string[];
  readonly workingDir: string;
  readonly pty: boolean;
  readonly createdAt?: string;
  readonly startedAt?: string;
  readonly finishedAt?: string;
  readonly exitCode?: number;
  readonly outputStartOffset: bigint;
  readonly outputEndOffset: bigint;
  readonly statusMessage: string;
  readonly parentSessionId?: string;
  readonly cleanupUnknown: boolean;
  readonly launchGeneration: bigint;
  readonly endAfterDetachedSeconds: number;
  readonly inputEndOffset?: bigint;
  readonly programStatus?: SessionProgramStatus;
}

export type SessionOutputStreamName = "unspecified" | "stdout" | "stderr" | "pty";

export interface SessionOutputChunk {
  readonly offset: bigint;
  readonly nextOffset: bigint;
  readonly stream: SessionOutputStreamName;
  readonly data: Uint8Array;
  readonly text: string;
}

export interface SessionOutputPage {
  readonly chunks: SessionOutputChunk[];
  readonly nextOffset: bigint;
  readonly eof: boolean;
  readonly retainedStartOffset: bigint;
  readonly historyGap: boolean;
  /** Oldest retained absolute byte offset (alias for `retainedStartOffset`). */
  readonly outputStartOffset: bigint;
  /** Absolute byte offset immediately after the last returned chunk (alias for `nextOffset`). */
  readonly outputEndOffset: bigint;
  /** True when more output may still be produced (`!eof`). */
  readonly hasMore: boolean;
  /** True when the requested offset preceded retained history (alias for `historyGap`). */
  readonly truncated: boolean;
}

/** Emitted on attach before replay when the requested offset precedes retained history. */
export interface SessionOutputGap {
  readonly requestedOffset: bigint;
  readonly retainedStartOffset: bigint;
}

/** Options for `sandbox.sessions.launch`. */
export interface SessionLaunchOptions {
  /** Command string (run via `/bin/sh -c`) or argv array. Optional when `pty` is true (defaults to shell). */
  command?: string | readonly string[];
  /** Working directory inside the Sandbox. Mutually exclusive with `workingDir`. */
  cwd?: string;
  /** Working directory inside the Sandbox. Mutually exclusive with `cwd`. */
  workingDir?: string;
  /** Extra environment variables for the session. */
  env?: Record<string, string>;
  /** Allocate a PTY for interactive sessions. */
  pty?: boolean;
  /** Terminal type (e.g. `"xterm-256color"`). Defaults to `"xterm-256color"` when `pty` is true. */
  term?: string;
  /** Terminal width in columns (positive integer). */
  cols?: number;
  /** Terminal height in rows (positive integer). */
  rows?: number;
  /** Optional unique session label (1..64 ASCII bytes). */
  name?: string;
  /** Optional parent session UUID in the same environment. */
  parentSessionId?: string;
  /** End the session after this many seconds with no attached clients (0 = never). */
  endAfterDetachedSeconds?: number;
}

/** Options for `sandbox.sessions.run`. */
export type SessionRunOptions = Omit<SessionLaunchOptions, "command">;

/** Options for `sandbox.sessions.restart` / `handle.restart`. */
export interface SessionRestartOptions {
  /** Optional CAS guard requiring the session to currently be at this launch generation. */
  expectedLaunchGeneration?: bigint | number;
}

/** Options for `sandbox.sessions.readOutput` / `handle.readOutput`. */
export interface SessionReadOutputOptions {
  /** Starting absolute byte offset (default `0n`). */
  offset?: bigint | number;
  /** Maximum bytes to return. Mutually exclusive with `limit`. */
  maxBytes?: bigint | number;
  /** Maximum bytes to return (alias for `maxBytes`). Mutually exclusive with `maxBytes`. */
  limit?: bigint | number;
  /** Opt in to partial replay when `offset` precedes retained history. */
  allowHistoryGap?: boolean;
}

/** Options for `sandbox.sessions.wait` / `handle.wait`. */
export interface SessionWaitOptions {
  /** Maximum seconds to wait before throwing `TimeoutError`. */
  timeout?: number;
  /** Polling interval in milliseconds. Defaults to `200`. */
  pollIntervalMs?: number;
  /** Throw `CommandExitError` when the session reaches a terminal state with a non-zero exit code. */
  check?: boolean;
}

/** Event yielded by a live `SessionAttachment` stream. */
export type SessionAttachEvent =
  | { readonly type: "output"; readonly chunk: SessionOutputChunk }
  | { readonly type: "status"; readonly session: SandboxSession }
  | { readonly type: "historyGap"; readonly gap: SessionOutputGap }
  | {
      readonly type: "programStatus";
      readonly programStatus: SessionProgramStatus;
      readonly session: SandboxSession;
    };

/** Options for `sandbox.sessions.attach` / `handle.attach`. */
export interface SessionAttachOptions {
  /** Resume output replay from this absolute byte offset (default `0n`). */
  outputOffset?: bigint | number;
  /** Client input stream identifier for idempotent `stdinAt` writes. */
  inputStream?: string;
  /** Client's byte position in `inputStream` (default `0n`). */
  inputOffset?: bigint | number;
  /** Optional initial terminal columns to send immediately after opening. Must be paired with `rows`. */
  cols?: number;
  /** Optional initial terminal rows to send immediately after opening. Must be paired with `cols`. */
  rows?: number;
  /** Optional timeout in seconds for the attach stream. */
  timeout?: number;
  /** Optional `AbortSignal` to cancel the attach stream. */
  signal?: AbortSignal;
  /** Invoked for each output chunk as it arrives. */
  onOutput?: (chunk: SessionOutputChunk) => void;
  /** Invoked for each session status update as it arrives. */
  onStatus?: (session: SandboxSession) => void;
  /** Invoked when the server reports a history gap before replay. */
  onHistoryGap?: (gap: SessionOutputGap) => void;
  /** Invoked when a status update carries a new or changed OSC 7501 program status. */
  onProgramStatus?: (status: SessionProgramStatus, session: SandboxSession) => void;
  /** Invoked for every `SessionAttachEvent` as it arrives. */
  onEvent?: (event: SessionAttachEvent) => void;
}

/** Options for `SessionAttachment.sendInput`. */
export interface SessionAttachInputOptions {
  /** Absolute byte offset in the opening `inputStream` (sends `stdinAt` instead of raw `stdin`). */
  offset?: bigint | number;
}

function formatTimestamp(ts: Timestamp | undefined): string | undefined {
  return ts ? timestampDate(ts).toISOString() : undefined;
}

export function toSessionBytes(value: string | Uint8Array): Uint8Array {
  return typeof value === "string" ? textEncoder.encode(value) : value;
}

export function normalizeSessionCommand(cmd: string | readonly string[]): string[] {
  if (typeof cmd === "string") {
    if (cmd.trim() === "") {
      throw new Error("codewire: command must be a non-empty string");
    }
    return ["/bin/sh", "-c", cmd];
  }
  if (!Array.isArray(cmd) || cmd.length === 0) {
    throw new Error("codewire: command must be a non-empty string or string array");
  }
  if (typeof cmd[0] !== "string" || cmd[0].length === 0) {
    throw new Error("codewire: command executable must be a non-empty string");
  }
  for (const part of cmd) {
    if (typeof part !== "string") {
      throw new Error("codewire: command arguments must be strings");
    }
  }
  return [...cmd];
}

export function validateSessionId(sessionId: string): string {
  if (typeof sessionId !== "string" || sessionId.trim() === "") {
    throw new Error("codewire: sessionId must be a non-empty string");
  }
  return sessionId;
}

export function validatePositiveSessionInt(value: number, field: string): number {
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`codewire: ${field} must be a positive integer`);
  }
  return value;
}

export function validateNonNegativeUint32(value: number | undefined, field: string): number | undefined {
  if (value === undefined) return undefined;
  if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) {
    throw new Error(`codewire: ${field} must be a non-negative integer`);
  }
  return value;
}

export function toNonNegativeUint64(value: bigint | number | undefined, field: string): bigint | undefined {
  if (value === undefined) return undefined;
  if (typeof value === "bigint") {
    if (value < 0n || value > UINT64_MAX) {
      throw new Error(`codewire: ${field} must be a non-negative uint64`);
    }
    return value;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`codewire: ${field} must be a non-negative safe integer or bigint`);
  }
  return BigInt(value);
}

export function fromProtoSessionState(state: EnvironmentSessionState): SandboxSessionState {
  switch (state) {
    case EnvironmentSessionState.STARTING:
      return "starting";
    case EnvironmentSessionState.RUNNING:
      return "running";
    case EnvironmentSessionState.STOPPING:
      return "stopping";
    case EnvironmentSessionState.STOPPED:
      return "stopped";
    case EnvironmentSessionState.EXITED:
      return "exited";
    case EnvironmentSessionState.FAILED:
      return "failed";
    case EnvironmentSessionState.INTERRUPTED:
      return "interrupted";
    default:
      return "unspecified";
  }
}

export function isTerminalSessionState(state: SandboxSessionState): boolean {
  return (
    state === "exited" ||
    state === "stopped" ||
    state === "failed" ||
    state === "interrupted"
  );
}

export function fromProtoOutputStream(stream: EnvironmentSessionOutputStream): SessionOutputStreamName {
  switch (stream) {
    case EnvironmentSessionOutputStream.STDOUT:
      return "stdout";
    case EnvironmentSessionOutputStream.STDERR:
      return "stderr";
    case EnvironmentSessionOutputStream.PTY:
      return "pty";
    default:
      return "unspecified";
  }
}

function fromProtoProgramStatusState(
  state: EnvironmentSessionProgramStatusState,
): SessionProgramStatusState {
  switch (state) {
    case EnvironmentSessionProgramStatusState.IDLE:
      return "idle";
    case EnvironmentSessionProgramStatusState.WORKING:
      return "working";
    case EnvironmentSessionProgramStatusState.BLOCKED:
      return "blocked";
    case EnvironmentSessionProgramStatusState.DONE:
      return "done";
    case EnvironmentSessionProgramStatusState.ERROR:
      return "error";
    default:
      return "unspecified";
  }
}

function fromProtoProgramStatus(
  status: EnvironmentSessionProgramStatus | undefined,
): SessionProgramStatus | undefined {
  if (!status) return undefined;
  return {
    state: fromProtoProgramStatusState(status.state),
    app: status.app,
    kind: status.kind,
    title: status.title,
    message: status.message,
    updatedAt: formatTimestamp(status.updatedAt),
  };
}

function programStatusEquals(
  left: SessionProgramStatus | undefined,
  right: SessionProgramStatus | undefined,
): boolean {
  if (left === right) return true;
  if (!left || !right) return false;
  return (
    left.state === right.state &&
    left.app === right.app &&
    left.kind === right.kind &&
    left.title === right.title &&
    left.message === right.message &&
    left.updatedAt === right.updatedAt
  );
}

export function fromProtoOutputChunk(chunk: EnvironmentSessionOutputChunk): SessionOutputChunk {
  return {
    offset: chunk.offset,
    nextOffset: chunk.nextOffset,
    stream: fromProtoOutputStream(chunk.stream),
    data: chunk.data,
    text: textDecoder.decode(chunk.data),
  };
}

export function fromProtoSession(session: EnvironmentSession): SandboxSession {
  return {
    sessionId: session.sessionId,
    name: session.name,
    state: fromProtoSessionState(session.state),
    command: [...session.command],
    workingDir: session.workingDir,
    pty: session.pty,
    createdAt: formatTimestamp(session.createdAt),
    startedAt: formatTimestamp(session.startedAt),
    finishedAt: formatTimestamp(session.finishedAt),
    exitCode: session.exitCode,
    outputStartOffset: session.outputStartOffset,
    outputEndOffset: session.outputEndOffset,
    statusMessage: session.statusMessage,
    parentSessionId: session.parentSessionId,
    cleanupUnknown: session.cleanupUnknown,
    launchGeneration: session.launchGeneration,
    endAfterDetachedSeconds: session.endAfterDetachedSeconds,
    inputEndOffset: session.inputEndOffset,
    programStatus: fromProtoProgramStatus(session.programStatus),
  };
}

export async function readSessionOutputPage(
  clients: CodewireClients,
  orgId: string,
  environmentId: string,
  sessionId: string,
  opts?: SessionReadOutputOptions,
): Promise<SessionOutputPage> {
  const validId = validateSessionId(sessionId);
  if (opts?.maxBytes !== undefined && opts?.limit !== undefined) {
    throw new Error("codewire: set either maxBytes or limit, not both");
  }
  const offset = toNonNegativeUint64(opts?.offset, "offset") ?? 0n;
  const limit = toNonNegativeUint64(opts?.maxBytes ?? opts?.limit, opts?.maxBytes !== undefined ? "maxBytes" : "limit") ?? 0n;
  try {
    const response = await clients.sessions.readSessionOutput({
      orgId,
      environmentId,
      sessionId: validId,
      offset,
      limit,
      allowHistoryGap: opts?.allowHistoryGap ?? false,
    });
    return {
      chunks: response.chunks.map(fromProtoOutputChunk),
      nextOffset: response.nextOffset,
      eof: response.eof,
      retainedStartOffset: response.retainedStartOffset,
      historyGap: response.historyGap,
      outputStartOffset: response.retainedStartOffset,
      outputEndOffset: response.nextOffset,
      hasMore: !response.eof,
      truncated: response.historyGap,
    };
  } catch (error) {
    throw mapConnectError(error);
  }
}

export async function restartSessionRpc(
  clients: CodewireClients,
  orgId: string,
  environmentId: string,
  sessionId: string,
  opts?: SessionRestartOptions,
): Promise<SandboxSession> {
  const validId = validateSessionId(sessionId);
  const expectedLaunchGeneration = toNonNegativeUint64(
    opts?.expectedLaunchGeneration,
    "expectedLaunchGeneration",
  );
  try {
    const response = await clients.sessions.restartSession({
      orgId,
      environmentId,
      sessionId: validId,
      expectedLaunchGeneration,
    });
    if (!response.session) throw new Error("restart session response omitted session");
    return fromProtoSession(response.session);
  } catch (error) {
    throw mapConnectError(error);
  }
}

class AsyncQueue<T> implements AsyncIterable<T> {
  private readonly items: T[] = [];
  private readonly waiters: Array<{
    resolve: (result: IteratorResult<T>) => void;
    reject: (error: unknown) => void;
  }> = [];
  private ended = false;
  private failure: unknown = undefined;
  private hasFailure = false;

  push(item: T): void {
    if (this.ended) return;
    const waiter = this.waiters.shift();
    if (waiter) {
      waiter.resolve({ value: item, done: false });
    } else {
      this.items.push(item);
    }
  }

  close(): void {
    if (this.ended) return;
    this.ended = true;
    while (this.waiters.length > 0) {
      this.waiters.shift()!.resolve({ value: undefined as never, done: true });
    }
  }

  fail(error: unknown): void {
    if (this.ended) return;
    this.ended = true;
    this.failure = error;
    this.hasFailure = true;
    while (this.waiters.length > 0) {
      this.waiters.shift()!.reject(error);
    }
  }

  async *[Symbol.asyncIterator](): AsyncGenerator<T, void, undefined> {
    try {
      while (true) {
        if (this.items.length > 0) {
          yield this.items.shift()!;
          continue;
        }
        if (this.hasFailure) {
          const err = this.failure;
          this.hasFailure = false;
          this.failure = undefined;
          throw err;
        }
        if (this.ended) {
          return;
        }
        const next = await new Promise<IteratorResult<T>>((resolve, reject) => {
          this.waiters.push({ resolve, reject });
        });
        if (next.done) return;
        yield next.value;
      }
    } finally {
      this.close();
    }
  }
}

/** Live bidirectional attachment to a durable session (`AttachSession`). */
export class SessionAttachment implements AsyncIterable<SessionAttachEvent> {
  readonly sessionId: string;
  readonly done: Promise<void>;
  private readonly requests = new AsyncQueue<MessageInitShape<typeof AttachSessionRequestSchema>>();
  private readonly events = new AsyncQueue<SessionAttachEvent>();
  private readonly controller = new AbortController();
  private _session: SandboxSession | undefined;
  private _outputOffset: bigint;
  private _closed = false;
  private _detached = false;
  private lastProgramStatus: SessionProgramStatus | undefined;

  constructor(
    clients: CodewireClients,
    orgId: string,
    environmentId: string,
    sessionId: string,
    opts: SessionAttachOptions = {},
    private readonly onSessionSnapshot?: (session: SandboxSession) => void,
  ) {
    this.sessionId = validateSessionId(sessionId);
    if ((opts.cols !== undefined) !== (opts.rows !== undefined)) {
      throw new Error("codewire: set both cols and rows together");
    }
    const cols = opts.cols !== undefined ? validatePositiveSessionInt(opts.cols, "cols") : undefined;
    const rows = opts.rows !== undefined ? validatePositiveSessionInt(opts.rows, "rows") : undefined;
    if (opts.timeout !== undefined && (!Number.isFinite(opts.timeout) || opts.timeout <= 0)) {
      throw new Error("codewire: timeout must be a positive number of seconds");
    }

    const outputOffset = toNonNegativeUint64(opts.outputOffset, "outputOffset") ?? 0n;
    const inputOffset = toNonNegativeUint64(opts.inputOffset, "inputOffset") ?? 0n;
    this._outputOffset = outputOffset;

    if (opts.signal) {
      if (opts.signal.aborted) {
        this.controller.abort(opts.signal.reason);
      } else {
        opts.signal.addEventListener("abort", () => this.controller.abort(opts.signal!.reason), {
          once: true,
        });
      }
    }

    this.requests.push(
      create(AttachSessionRequestSchema, {
        input: {
          case: "open",
          value: {
            orgId,
            environmentId,
            sessionId: this.sessionId,
            outputOffset,
            inputStream: opts.inputStream ?? "",
            inputOffset,
          },
        },
      }),
    );
    if (cols !== undefined && rows !== undefined) {
      this.requests.push(
        create(AttachSessionRequestSchema, {
          input: {
            case: "resize",
            value: { columns: cols, rows },
          },
        }),
      );
    }

    const callOptions = {
      signal: this.controller.signal,
      timeoutMs: opts.timeout !== undefined ? Math.ceil(opts.timeout * 1000) : undefined,
    };

    const stream = clients.sessionsAttach.attachSession(this.requests, callOptions);
    this.done = this.pump(stream, opts);
    // Prevent Node unhandledRejection when callers consume errors via `for await`.
    this.done.catch(() => {});
  }

  /** Latest `SandboxSession` metadata received on this attachment, if any. */
  get session(): SandboxSession | undefined {
    return this._session;
  }

  /** Latest output byte offset observed on this attachment. */
  get outputOffset(): bigint {
    return this._outputOffset;
  }

  /** True once the attach stream has ended or been detached/closed. */
  get closed(): boolean {
    return this._closed || this._detached;
  }

  /** Send bytes or UTF-8 text to the attached session's stdin/PTY. */
  async sendInput(data: string | Uint8Array, opts?: SessionAttachInputOptions): Promise<void> {
    if (this._detached || this._closed) {
      throw new Error("codewire: cannot send input on a detached or closed session attachment");
    }
    const bytes = toSessionBytes(data);
    if (bytes.byteLength === 0) {
      throw new Error("codewire: input payload must not be empty");
    }
    if (opts?.offset !== undefined) {
      const offset = toNonNegativeUint64(opts.offset, "offset")!;
      this.requests.push(
        create(AttachSessionRequestSchema, {
          input: {
            case: "stdinAt",
            value: { data: bytes, offset },
          },
        }),
      );
      return;
    }
    this.requests.push(
      create(AttachSessionRequestSchema, {
        input: {
          case: "stdin",
          value: bytes,
        },
      }),
    );
  }

  /** Resize the attached PTY session. */
  async resize(cols: number, rows: number): Promise<void> {
    if (this._detached || this._closed) {
      throw new Error("codewire: cannot resize a detached or closed session attachment");
    }
    const validCols = validatePositiveSessionInt(cols, "cols");
    const validRows = validatePositiveSessionInt(rows, "rows");
    this.requests.push(
      create(AttachSessionRequestSchema, {
        input: {
          case: "resize",
          value: { columns: validCols, rows: validRows },
        },
      }),
    );
  }

  /** Gracefully detach from the session without stopping it. */
  async detach(): Promise<void> {
    if (this._detached) return;
    this._detached = true;
    this.requests.push(
      create(AttachSessionRequestSchema, {
        input: {
          case: "detach",
          value: {},
        },
      }),
    );
    this.requests.close();
  }

  /** Detach and wait for the underlying stream to finish (or abort if still open). */
  async close(): Promise<void> {
    await this.detach();
    if (!this._closed) {
      this.controller.abort();
    }
    await this.done.catch(() => {});
  }

  [Symbol.asyncIterator](): AsyncIterator<SessionAttachEvent> {
    return this.events[Symbol.asyncIterator]();
  }

  private async pump(
    stream: AsyncIterable<{
      event:
        | { case: "output"; value: EnvironmentSessionOutputChunk }
        | { case: "status"; value: { session?: EnvironmentSession } }
        | { case: "historyGap"; value: { requestedOffset: bigint; retainedStartOffset: bigint } }
        | { case: undefined; value?: undefined };
    }>,
    opts: SessionAttachOptions,
  ): Promise<void> {
    try {
      for await (const response of stream) {
        if (response.event.case === "output") {
          const chunk = fromProtoOutputChunk(response.event.value);
          if (chunk.nextOffset > this._outputOffset) {
            this._outputOffset = chunk.nextOffset;
          }
          const event: SessionAttachEvent = { type: "output", chunk };
          opts.onOutput?.(chunk);
          opts.onEvent?.(event);
          this.events.push(event);
        } else if (response.event.case === "status") {
          if (!response.event.value.session) continue;
          const session = fromProtoSession(response.event.value.session);
          this._session = session;
          this.onSessionSnapshot?.(session);
          const statusEvent: SessionAttachEvent = { type: "status", session };
          opts.onStatus?.(session);
          opts.onEvent?.(statusEvent);
          this.events.push(statusEvent);

          if (
            session.programStatus &&
            !programStatusEquals(this.lastProgramStatus, session.programStatus)
          ) {
            this.lastProgramStatus = session.programStatus;
            const psEvent: SessionAttachEvent = {
              type: "programStatus",
              programStatus: session.programStatus,
              session,
            };
            opts.onProgramStatus?.(session.programStatus, session);
            opts.onEvent?.(psEvent);
            this.events.push(psEvent);
          }
        } else if (response.event.case === "historyGap") {
          const gap: SessionOutputGap = {
            requestedOffset: response.event.value.requestedOffset,
            retainedStartOffset: response.event.value.retainedStartOffset,
          };
          if (gap.retainedStartOffset > this._outputOffset) {
            this._outputOffset = gap.retainedStartOffset;
          }
          const event: SessionAttachEvent = { type: "historyGap", gap };
          opts.onHistoryGap?.(gap);
          opts.onEvent?.(event);
          this.events.push(event);
        }
      }
      this._closed = true;
      this.requests.close();
      this.events.close();
    } catch (error) {
      this._closed = true;
      this.requests.close();
      const mapped = mapConnectError(error);
      this.events.fail(mapped);
      throw mapped;
    }
  }
}

/** Handle to a durable managed session inside a `Sandbox`. */
export class SessionHandle {
  readonly sessionId: string;
  private _session: SandboxSession;

  constructor(
    private readonly sessions: SandboxSessions,
    session: SandboxSession,
  ) {
    this.sessionId = session.sessionId;
    this._session = session;
  }

  /** Latest cached `SandboxSession` metadata snapshot. */
  get session(): SandboxSession {
    return this._session;
  }

  get name(): string {
    return this._session.name;
  }

  get state(): SandboxSessionState {
    return this._session.state;
  }

  get command(): readonly string[] {
    return this._session.command;
  }

  get workingDir(): string {
    return this._session.workingDir;
  }

  get pty(): boolean {
    return this._session.pty;
  }

  get createdAt(): string | undefined {
    return this._session.createdAt;
  }

  get startedAt(): string | undefined {
    return this._session.startedAt;
  }

  get finishedAt(): string | undefined {
    return this._session.finishedAt;
  }

  get exitCode(): number | undefined {
    return this._session.exitCode;
  }

  get outputStartOffset(): bigint {
    return this._session.outputStartOffset;
  }

  get outputEndOffset(): bigint {
    return this._session.outputEndOffset;
  }

  get statusMessage(): string {
    return this._session.statusMessage;
  }

  get parentSessionId(): string | undefined {
    return this._session.parentSessionId;
  }

  get cleanupUnknown(): boolean {
    return this._session.cleanupUnknown;
  }

  get launchGeneration(): bigint {
    return this._session.launchGeneration;
  }

  get endAfterDetachedSeconds(): number {
    return this._session.endAfterDetachedSeconds;
  }

  get inputEndOffset(): bigint | undefined {
    return this._session.inputEndOffset;
  }

  get programStatus(): SessionProgramStatus | undefined {
    return this._session.programStatus;
  }

  /** Fetch the latest session metadata from the server and update this handle. */
  async get(): Promise<SandboxSession> {
    const updated = await this.sessions.get(this.sessionId);
    this._session = updated;
    return updated;
  }

  /** Alias for `get()` to reload session metadata. */
  async refresh(): Promise<SandboxSession> {
    return this.get();
  }

  /** Stop the running session and return its updated metadata. */
  async stop(): Promise<SandboxSession> {
    const updated = await this.sessions.stop(this.sessionId);
    this._session = updated;
    return updated;
  }

  /** Restart the session via `RestartSession` and return its updated metadata. */
  async restart(opts?: SessionRestartOptions): Promise<SandboxSession> {
    const updated = await this.sessions.restart(this.sessionId, opts);
    this._session = updated;
    return updated;
  }

  /** Write bytes or UTF-8 text to the session's stdin/PTY. */
  async sendInput(data: string | Uint8Array): Promise<void> {
    await this.sessions.sendInput(this.sessionId, data);
  }

  /** Read cursor-addressed retained output chunks from this session. */
  async readOutput(opts?: SessionReadOutputOptions): Promise<SessionOutputPage> {
    return this.sessions.readOutput(this.sessionId, opts);
  }

  /** Open a live bidirectional attachment stream to this session. */
  async attach(opts?: SessionAttachOptions): Promise<SessionAttachment> {
    return this.sessions.attachWithCallback(this.sessionId, opts, (snapshot) => {
      this._session = snapshot;
    });
  }

  /** Poll until the session reaches a terminal state and return its final metadata. */
  async wait(opts?: SessionWaitOptions): Promise<SandboxSession> {
    const finalSession = await this.sessions.wait(this.sessionId, opts);
    this._session = finalSession;
    return finalSession;
  }
}

/** Alias for `SessionHandle` representing a managed durable session. */
export { SessionHandle as ManagedSession };

/** Managed durable sessions namespace on a `Sandbox` (`sandbox.sessions`). */
export class SandboxSessions {
  constructor(
    private readonly clients: CodewireClients,
    private readonly orgId: string,
    private readonly environmentId: string,
  ) {}

  /** Launch a durable command or PTY session with full `LaunchSessionRequest` control. */
  async launch(opts: SessionLaunchOptions): Promise<SessionHandle> {
    if (opts.cwd !== undefined && opts.workingDir !== undefined) {
      throw new Error("codewire: set either cwd or workingDir, not both");
    }
    const pty = opts.pty ?? false;
    const command = opts.command !== undefined
      ? normalizeSessionCommand(opts.command)
      : pty
        ? []
        : (() => {
            throw new Error("codewire: command is required when pty is false");
          })();
    const cols = opts.cols !== undefined ? validatePositiveSessionInt(opts.cols, "cols") : 0;
    const rows = opts.rows !== undefined ? validatePositiveSessionInt(opts.rows, "rows") : 0;
    const endAfterDetachedSeconds =
      validateNonNegativeUint32(opts.endAfterDetachedSeconds, "endAfterDetachedSeconds") ?? 0;

    try {
      const response = await this.clients.sessions.launchSession({
        orgId: this.orgId,
        environmentId: this.environmentId,
        command,
        workingDir: opts.workingDir ?? opts.cwd ?? "",
        env: opts.env ? { ...opts.env } : {},
        pty,
        term: opts.term ?? (pty ? "xterm-256color" : ""),
        columns: cols,
        rows,
        name: opts.name ?? "",
        parentSessionId: opts.parentSessionId,
        endAfterDetachedSeconds,
      });
      if (!response.session) throw new Error("launch session response omitted session");
      return new SessionHandle(this, fromProtoSession(response.session));
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Convenience wrapper to launch a durable session for `cmd` and return a `SessionHandle`. */
  async run(
    cmd: string | readonly string[],
    opts: SessionRunOptions = {},
  ): Promise<SessionHandle> {
    return this.launch({ ...opts, command: cmd });
  }

  /** List all durable sessions in this Sandbox with full metadata. */
  async list(): Promise<SandboxSession[]> {
    try {
      const response = await this.clients.sessions.listSessions({
        orgId: this.orgId,
        environmentId: this.environmentId,
      });
      return response.sessions.map(fromProtoSession);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Fetch full metadata for a single durable session by ID. */
  async get(sessionId: string): Promise<SandboxSession> {
    const validId = validateSessionId(sessionId);
    try {
      const response = await this.clients.sessions.getSession({
        orgId: this.orgId,
        environmentId: this.environmentId,
        sessionId: validId,
      });
      if (!response.session) throw new Error("session response omitted session");
      return fromProtoSession(response.session);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Fetch a durable session by ID and wrap it in a `SessionHandle`. */
  async handle(sessionId: string): Promise<SessionHandle> {
    const session = await this.get(sessionId);
    return new SessionHandle(this, session);
  }

  /** Stop a running durable session and return its updated metadata. */
  async stop(sessionId: string): Promise<SandboxSession> {
    const validId = validateSessionId(sessionId);
    try {
      const response = await this.clients.sessions.stopSession({
        orgId: this.orgId,
        environmentId: this.environmentId,
        sessionId: validId,
      });
      if (!response.session) throw new Error("stop session response omitted session");
      return fromProtoSession(response.session);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Restart a durable session via `RestartSession` and return its updated metadata. */
  async restart(sessionId: string, opts?: SessionRestartOptions): Promise<SandboxSession> {
    return restartSessionRpc(this.clients, this.orgId, this.environmentId, sessionId, opts);
  }

  /** Write bytes or UTF-8 text to a session's stdin/PTY. */
  async sendInput(sessionId: string, data: string | Uint8Array): Promise<void> {
    const validId = validateSessionId(sessionId);
    const bytes = toSessionBytes(data);
    if (bytes.byteLength === 0) {
      throw new Error("codewire: input payload must not be empty");
    }
    try {
      await this.clients.sessions.sendSessionInput({
        orgId: this.orgId,
        environmentId: this.environmentId,
        sessionId: validId,
        data: bytes,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Read cursor-addressed retained output chunks from a session. */
  async readOutput(
    sessionId: string,
    opts?: SessionReadOutputOptions,
  ): Promise<SessionOutputPage> {
    return readSessionOutputPage(this.clients, this.orgId, this.environmentId, sessionId, opts);
  }

  /** Open a live bidirectional attachment stream to a session. */
  async attach(sessionId: string, opts?: SessionAttachOptions): Promise<SessionAttachment> {
    return this.attachWithCallback(sessionId, opts);
  }

  /** @internal */
  async attachWithCallback(
    sessionId: string,
    opts?: SessionAttachOptions,
    onSessionSnapshot?: (session: SandboxSession) => void,
  ): Promise<SessionAttachment> {
    return new SessionAttachment(
      this.clients,
      this.orgId,
      this.environmentId,
      sessionId,
      opts,
      onSessionSnapshot,
    );
  }

  /** Poll until a session reaches a terminal state and return its final metadata. */
  async wait(sessionId: string, opts?: SessionWaitOptions): Promise<SandboxSession> {
    const validId = validateSessionId(sessionId);
    if (opts?.timeout !== undefined && (!Number.isFinite(opts.timeout) || opts.timeout <= 0)) {
      throw new Error("codewire: timeout must be a positive number of seconds");
    }
    if (
      opts?.pollIntervalMs !== undefined &&
      (!Number.isFinite(opts.pollIntervalMs) || opts.pollIntervalMs <= 0)
    ) {
      throw new Error("codewire: pollIntervalMs must be a positive number");
    }
    const pollMs = opts?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    const deadline = opts?.timeout !== undefined ? Date.now() + opts.timeout * 1000 : undefined;

    while (true) {
      const session = await this.get(validId);
      if (isTerminalSessionState(session.state)) {
        if (opts?.check) {
          const exitCode = session.exitCode ?? (session.state === "exited" ? 0 : 1);
          if (exitCode !== 0) {
            throw new CommandExitError(exitCode, "", session.statusMessage, session.command);
          }
        }
        return session;
      }
      if (deadline !== undefined && Date.now() >= deadline) {
        throw new TimeoutError(
          `session ${validId} did not finish within ${opts?.timeout}s`,
          undefined,
          undefined,
          "TIMEOUT",
        );
      }
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
  }
}
