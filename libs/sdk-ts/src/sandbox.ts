import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import { RunRequestSchema } from "@codewire/proto-ts/gen/codewire/v1/exec_pb";
import {
  fromProtoSnapshot,
  type SandboxSnapshot,
  type SandboxSnapshotLiveCheckpoint,
  type SandboxSnapshotState,
} from "./snapshots.js";
import type { SandboxVolumeMount } from "./volumes.js";
import { Environment } from "./environment.js";
import { Browser } from "./browser.js";
import { Environments } from "./environments.js";
import {
  runStreamExec,
  SERVER_TIMEOUT_BUFFER_MS,
  shouldStreamExec,
} from "./exec.js";
import {
  SandboxCodeInterpreter,
  type CodeContext,
  type CodeContextOptions,
  type CodeExecution,
  type RunCodeOptions,
} from "./code-interpreter.js";
import {
  SandboxSessions,
  SessionAttachment,
  SessionHandle,
  fromProtoSession,
  isTerminalSessionState,
  normalizeSessionCommand,
  readSessionOutputPage,
  restartSessionRpc,
  toSessionBytes,
  validateNonNegativeUint32,
  type SandboxSession,
  type SandboxSessionState,
  type SessionAttachEvent,
  type SessionAttachInputOptions,
  type SessionAttachOptions,
  type SessionLaunchOptions,
  type SessionOutputChunk,
  type SessionOutputGap,
  type SessionOutputPage,
  type SessionOutputStreamName,
  type SessionProgramStatus,
  type SessionProgramStatusState,
  type SessionReadOutputOptions,
  type SessionRestartOptions,
  type SessionRunOptions,
  type SessionWaitOptions,
} from "./sessions.js";
import { reportOnce, resolveSettings } from "./settings.js";
import { createCodewireClients, type CodewireClients } from "./transport.js";
import {
  CodewireError,
  CommandExitError,
  TimeoutError,
  mapConnectError,
  type ClientOptions,
  type CreateEnvironmentRequest,
  type EnvironmentPort,
  type EnvironmentVisibility,
  type FileEntry,
  type IsolationTier,
  type ListEnvironmentsParams,
  type MkdirOptions,
  type ProjectResources,
  type ProjectSecretBindings,
  type ProjectSpec,
  type UpdateEnvironmentLabelsRequest,
  type WrittenFile,
} from "./types.js";

const WRITE_MANY_LIMIT_BYTES = 16 * 1024 * 1024;
const STDIN_CHUNK_BYTES = 32 * 1024;
const DEFAULT_POLL_INTERVAL_MS = 200;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** Any Codewire client exposing the `sandboxes` entry point. */
export interface SandboxClientLike {
  readonly sandboxes: Sandboxes;
}

/** Authentication and transport overrides when calling static `Sandbox` methods directly. */
export interface SandboxClientOptions extends Omit<ClientOptions, "timeout"> {
  /** Reuse an existing `Codewire` client instead of creating a new one. */
  client?: SandboxClientLike;
  /** Per-request HTTP timeout in milliseconds (distinct from Sandbox TTL `timeout`). */
  requestTimeout?: number;
}

/** Resource sizing for a new Sandbox. */
export interface SandboxResources {
  /** vCPU count (e.g. `2` -> `2000` millicores). Mutually exclusive with `cpuMillicores`. */
  cpu?: number;
  cpuMillicores?: number;
  /** Memory in MiB. Mutually exclusive with `memoryMib`. */
  memoryMb?: number;
  memoryMib?: number | bigint;
  /** Disk in GiB. Mutually exclusive with `diskGib`. */
  diskGb?: number;
  diskGib?: number | bigint;
}

/** Options for `Sandbox.create`. */
export interface SandboxCreateOptions extends SandboxClientOptions {
  /** Container image reference (e.g. `"python:3.12-slim"`). */
  image?: string;
  /** Organization or official preset slug. */
  preset?: string;
  /** Exact preset ID (mutually exclusive with `preset`). */
  presetId?: string;
  /** Optional Sandbox name. */
  name?: string;
  /** Environment variables baked into the Sandbox project spec. */
  env?: Record<string, string>;
  /** Sandbox lifetime TTL in seconds. */
  timeout?: number;
  /** Compute and disk sizing. */
  resources?: SandboxResources;
  /** Key-value labels for discovery and grouping. */
  labels?: Record<string, string>;
  /** Organization network policy name; omitted selects the default `open` policy. */
  networkPolicy?: string;
  /** Hosted disk snapshot ID to boot from. */
  snapshot?: string;
  /** Initial working directory (defaults to `"/workspace"`). */
  workingDirectory?: string;
  /** Optional credential profile to bind (requires a user token and `confirmPersonalCredentials: true`). */
  profile?: string;
  confirmPersonalCredentials?: boolean;
  /**
   * Application-secret bindings to attach to the Sandbox: either a secret
   * project selector (`"my-project"` or `"my-project/prod"`, optionally
   * prefixed with `"platform:"`) or an explicit `ProjectSecretBindings`
   * object (`{ project, environment, organization, user }`).
   */
  secrets?: string | ProjectSecretBindings;
  /** Explicit confirmation required when `secrets.user` selects personal secrets. */
  confirmPersonalSecrets?: boolean;
  isolationTier?: IsolationTier;
  visibility?: EnvironmentVisibility;
  network?: string;
  /** Optional persistent volumes to mount inside the Sandbox (`CWVOL0..CWVOL3`). */
  volumes?: SandboxVolumeMount[];
  /** Wait until the Sandbox reaches `"running"` before returning. Defaults to `true`. */
  wait?: boolean;
  /** Maximum milliseconds to wait for readiness when `wait` is true. Defaults to `300_000`. */
  waitTimeout?: number;
}

/** Options for `Sandbox.createAndExec` and `client.sandboxes.createAndExec`. */
export interface SandboxCreateAndExecOptions extends Omit<SandboxCreateOptions, "wait"> {
  /** Working directory for the initial command (defaults to the Sandbox working directory). */
  cwd?: string;
  /** Extra environment variables for the initial command. */
  commandEnv?: Record<string, string>;
  /** Initial command timeout in seconds (must be positive and at most 3600). */
  commandTimeout?: number;
  /** Optional OS user to run the initial command as (e.g. `"root"`). */
  user?: string;
  /** Throw `CommandExitError` when the initial command exits with a non-zero status. */
  check?: boolean;
}

/** Combined result of `Sandbox.createAndExec` / `client.sandboxes.createAndExec`. */
export interface SandboxCreateAndExecResult {
  readonly sandbox: Sandbox;
  readonly result: CommandResult;
}

/** Filters for `Sandbox.list`. */
export interface SandboxListOptions extends SandboxClientOptions {
  labels?: Record<string, string>;
  state?: string;
  type?: string;
}

/** Output of a completed command. */
export interface CommandResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Options for `sandbox.commands.run`. */
export interface CommandRunOptions {
  /** Working directory inside the Sandbox. */
  cwd?: string;
  /** Extra environment variables for this command. */
  env?: Record<string, string>;
  /** Command timeout in seconds. */
  timeout?: number;
  /** Invoked with decoded UTF-8 stdout chunks as they arrive. */
  onStdout?: (chunk: string) => void;
  /** Invoked with decoded UTF-8 stderr chunks as they arrive. */
  onStderr?: (chunk: string) => void;
  /** Run as a durable background session and return a `CommandHandle` immediately. */
  background?: boolean;
  /** Standard input to deliver to the command. */
  stdin?: string | Uint8Array;
  /** Optional OS user to run the command as (e.g. `"root"`). Empty defaults to the workspace user (`uid=1000`). */
  user?: string;
  /** Throw `CommandExitError` when the command exits with a non-zero exit code. */
  check?: boolean;
  /** Optional unique session label (1..64 ASCII bytes). Only supported with `background: true`. */
  name?: string;
  /** Optional parent session UUID in the same environment. Only supported with `background: true`. */
  parentSessionId?: string;
  /** End the session after this many seconds with no attached clients (0 = never). Only supported with `background: true`. */
  endAfterDetachedSeconds?: number;
}

/** Options for waiting on a background command or terminal session. */
export interface CommandWaitOptions {
  /** Maximum seconds to wait before throwing `TimeoutError`. */
  timeout?: number;
  /** Polling interval in milliseconds. Defaults to `200`. */
  pollIntervalMs?: number;
  /** Throw `CommandExitError` when the session exits with a non-zero exit code. */
  check?: boolean;
}

export {
  SandboxSessions,
  SessionAttachment,
  SessionHandle,
  SessionHandle as ManagedSession,
};
export type {
  SandboxSessionState,
  SandboxSession,
  SessionProgramStatusState,
  SessionProgramStatus,
  SessionOutputStreamName,
  SessionOutputChunk,
  SessionOutputPage,
  SessionOutputGap,
  SessionLaunchOptions,
  SessionRunOptions,
  SessionRestartOptions,
  SessionReadOutputOptions,
  SessionWaitOptions,
  SessionAttachEvent,
  SessionAttachOptions,
  SessionAttachInputOptions,
};

export type {
  SandboxSnapshot,
  SandboxSnapshotLiveCheckpoint,
  SandboxSnapshotState,
};
export type {
  CreateVolumeOptions,
  ListVolumesOptions,
  PersistentVolume,
  PersistentVolumeState,
  SandboxVolumeMount,
} from "./volumes.js";

/** Options for `sandbox.terminal.open`. */
export interface TerminalOpenOptions {
  cols?: number;
  rows?: number;
  command?: string | string[];
  cwd?: string;
  env?: Record<string, string>;
  term?: string;
  name?: string;
  parentSessionId?: string;
  endAfterDetachedSeconds?: number;
}

/** Options for `sandbox.files.read`. */
export interface FileReadOptions {
  format?: "text" | "bytes";
}

/** Options for `sandbox.files.remove`. */
export interface FileRemoveOptions {
  recursive?: boolean;
  force?: boolean;
}

/** Options for `sandbox.ports.url` and `sandbox.ports.expose`. */
export interface PortUrlOptions {
  access?: string;
  label?: string;
}

function formatTimestamp(ts: Timestamp | undefined): string | undefined {
  return ts ? timestampDate(ts).toISOString() : undefined;
}

const toBytes = toSessionBytes;
const normalizeCommand = normalizeSessionCommand;

function validatePositiveInt(value: number, field: string): number {
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`codewire: ${field} must be a positive integer`);
  }
  return value;
}

function validateNonEmptyPath(path: string, field = "path"): string {
  if (typeof path !== "string" || path.trim() === "") {
    throw new Error(`codewire: ${field} must be a non-empty string`);
  }
  return path;
}

function resolveProjectResources(resources?: SandboxResources): ProjectResources | undefined {
  if (!resources) return undefined;
  const out: ProjectResources = {};

  if (resources.cpu !== undefined && resources.cpuMillicores !== undefined) {
    throw new Error("codewire: set either resources.cpu or resources.cpuMillicores, not both");
  }
  if (resources.cpu !== undefined) {
    if (!Number.isFinite(resources.cpu) || resources.cpu <= 0) {
      throw new Error("codewire: resources.cpu must be a positive number");
    }
    out.cpu_millicores = Math.round(resources.cpu * 1000);
  } else if (resources.cpuMillicores !== undefined) {
    out.cpu_millicores = validatePositiveInt(resources.cpuMillicores, "resources.cpuMillicores");
  }

  if (resources.memoryMb !== undefined && resources.memoryMib !== undefined) {
    throw new Error("codewire: set either resources.memoryMb or resources.memoryMib, not both");
  }
  const rawMemory = resources.memoryMib ?? resources.memoryMb;
  if (rawMemory !== undefined) {
    const value = typeof rawMemory === "bigint"
      ? rawMemory
      : BigInt(validatePositiveInt(rawMemory, "resources.memoryMb"));
    if (value <= 0n) throw new Error("codewire: resources.memoryMib must be positive");
    out.memory_mib = value;
  }

  if (resources.diskGb !== undefined && resources.diskGib !== undefined) {
    throw new Error("codewire: set either resources.diskGb or resources.diskGib, not both");
  }
  const rawDisk = resources.diskGib ?? resources.diskGb;
  if (rawDisk !== undefined) {
    const value = typeof rawDisk === "bigint"
      ? rawDisk
      : BigInt(validatePositiveInt(rawDisk, "resources.diskGb"));
    if (value <= 0n) throw new Error("codewire: resources.diskGib must be positive");
    out.disk_gib = value;
  }

  return Object.keys(out).length === 0 ? undefined : out;
}

function resolveProjectSecrets(
  secrets?: string | ProjectSecretBindings,
): ProjectSecretBindings | undefined {
  if (secrets === undefined) return undefined;
  if (typeof secrets === "string") {
    const trimmed = secrets.trim();
    if (!trimmed || /\s/.test(trimmed)) {
      throw new Error("codewire: secrets selector must be a non-empty string without whitespace");
    }
    if (trimmed.startsWith("local:")) {
      throw new Error("codewire: cloud sandboxes cannot use local secrets");
    }
    const hasPlatform = trimmed.startsWith("platform:");
    const selector = hasPlatform ? trimmed.slice("platform:".length) : trimmed;
    if (!selector) {
      throw new Error("codewire: secrets project selector must not be empty");
    }
    if (selector.includes("/")) {
      const parts = selector.split("/");
      if (parts.length !== 2 || !parts[0] || !parts[1] || parts[0].startsWith("local:") || parts[1].includes(":")) {
        throw new Error("codewire: secrets selector must be 'project' or 'project/environment'");
      }
      return {
        project: hasPlatform ? `platform:${parts[0]}` : parts[0],
        environment: parts[1],
      };
    }
    return { project: trimmed };
  }
  if (typeof secrets === "object" && secrets !== null && !Array.isArray(secrets)) {
    if (secrets.user === "local" || secrets.project?.startsWith("local:") || secrets.environment?.startsWith("local:")) {
      throw new Error("codewire: cloud sandboxes cannot use local secrets");
    }
    if (secrets.environment && !secrets.project) {
      throw new Error("codewire: secrets.environment requires secrets.project");
    }
    const out: ProjectSecretBindings = {};
    if (secrets.project !== undefined) out.project = secrets.project;
    if (secrets.environment !== undefined) out.environment = secrets.environment;
    if (secrets.organization !== undefined) out.organization = secrets.organization;
    if (secrets.user !== undefined) out.user = secrets.user;
    return Object.keys(out).length === 0 ? undefined : out;
  }
  throw new Error("codewire: secrets must be a string selector or ProjectSecretBindings object");
}

function checkCommandResult(
  result: CommandResult,
  command: string | readonly string[],
  check?: boolean,
): CommandResult {
  if (check && result.exitCode !== 0) {
    throw new CommandExitError(result.exitCode, result.stdout, result.stderr, command);
  }
  return result;
}

/** Handle to a durable command session started with `background: true`. */
export class CommandHandle {
  readonly sessionId: string;
  readonly command: readonly string[];
  private _session: SandboxSession;
  private cursor = 0n;

  constructor(
    private readonly clients: CodewireClients,
    private readonly orgId: string,
    private readonly environmentId: string,
    session: SandboxSession,
    private readonly onStdout?: (chunk: string) => void,
    private readonly onStderr?: (chunk: string) => void,
  ) {
    this.sessionId = session.sessionId;
    this.command = session.command;
    this._session = session;
  }

  /** Latest cached `SandboxSession` metadata snapshot. */
  get session(): SandboxSession {
    return this._session;
  }

  /** Fetch the latest durable session status. */
  async status(): Promise<SandboxSession> {
    try {
      const response = await this.clients.sessions.getSession({
        orgId: this.orgId,
        environmentId: this.environmentId,
        sessionId: this.sessionId,
      });
      if (!response.session) throw new Error("session response omitted session");
      const updated = fromProtoSession(response.session);
      this._session = updated;
      return updated;
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Write bytes or UTF-8 text to the session's stdin. */
  async sendStdin(data: string | Uint8Array): Promise<void> {
    const bytes = toBytes(data);
    if (bytes.byteLength === 0) {
      throw new Error("codewire: stdin payload must not be empty");
    }
    try {
      await this.clients.sessions.sendSessionInput({
        orgId: this.orgId,
        environmentId: this.environmentId,
        sessionId: this.sessionId,
        data: bytes,
      });
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Read retained output chunks starting from `offset` (default `0`). */
  async readOutput(opts?: SessionReadOutputOptions): Promise<SessionOutputPage> {
    return readSessionOutputPage(
      this.clients,
      this.orgId,
      this.environmentId,
      this.sessionId,
      opts,
    );
  }

  /** Restart the durable session via `RestartSession` and return its updated metadata. */
  async restart(opts?: SessionRestartOptions): Promise<SandboxSession> {
    const updated = await restartSessionRpc(
      this.clients,
      this.orgId,
      this.environmentId,
      this.sessionId,
      opts,
    );
    this._session = updated;
    this.cursor = updated.outputEndOffset;
    return updated;
  }

  /** Open a live bidirectional attachment stream to this session. */
  async attach(opts?: SessionAttachOptions): Promise<SessionAttachment> {
    return new SessionAttachment(
      this.clients,
      this.orgId,
      this.environmentId,
      this.sessionId,
      opts,
      (snapshot) => {
        this._session = snapshot;
      },
    );
  }

  /** Stop the running session. */
  async kill(): Promise<void> {
    try {
      const response = await this.clients.sessions.stopSession({
        orgId: this.orgId,
        environmentId: this.environmentId,
        sessionId: this.sessionId,
      });
      if (response.session) {
        this._session = fromProtoSession(response.session);
      }
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Poll until the session reaches a terminal state and return its combined output. */
  async wait(opts?: CommandWaitOptions): Promise<CommandResult> {
    const pollMs = opts?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    const deadline = opts?.timeout !== undefined ? Date.now() + opts.timeout * 1000 : undefined;
    let stdout = "";
    let stderr = "";

    const drain = async (): Promise<void> => {
      while (true) {
        const page = await this.readOutput({ offset: this.cursor, allowHistoryGap: true });
        for (const chunk of page.chunks) {
          if (chunk.stream === "stderr") {
            stderr += chunk.text;
            this.onStderr?.(chunk.text);
          } else {
            stdout += chunk.text;
            this.onStdout?.(chunk.text);
          }
        }
        const advanced = page.nextOffset > this.cursor;
        this.cursor = page.nextOffset;
        if (!advanced || page.chunks.length === 0 || page.eof) return;
      }
    };

    while (true) {
      await drain();
      const session = await this.status();
      if (isTerminalSessionState(session.state)) {
        await drain();
        const exitCode = session.exitCode ?? (session.state === "exited" ? 0 : 1);
        return checkCommandResult({ exitCode, stdout, stderr }, this.command, opts?.check);
      }
      if (deadline !== undefined && Date.now() >= deadline) {
        throw new TimeoutError(
          `command session ${this.sessionId} did not finish within ${opts?.timeout}s`,
          undefined,
          undefined,
          "TIMEOUT",
        );
      }
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
  }
}

/** Handle to a PTY session opened via `sandbox.terminal.open`. */
export class TerminalSession extends CommandHandle {
  readonly cols: number;
  readonly rows: number;

  constructor(
    clients: CodewireClients,
    orgId: string,
    environmentId: string,
    session: SandboxSession,
    cols: number,
    rows: number,
  ) {
    super(clients, orgId, environmentId, session);
    this.cols = cols;
    this.rows = rows;
  }

  /** Alias for `kill()` to close the terminal session. */
  async close(): Promise<void> {
    await this.kill();
  }
}

/** Command execution namespace on a `Sandbox`. */
export class SandboxCommands {
  constructor(
    private readonly clients: CodewireClients,
    private readonly orgId: string,
    private readonly environmentId: string,
  ) {}

  run(cmd: string | readonly string[], opts: CommandRunOptions & { background: true }): Promise<CommandHandle>;
  run(cmd: string | readonly string[], opts?: CommandRunOptions & { background?: false }): Promise<CommandResult>;
  run(cmd: string | readonly string[], opts?: CommandRunOptions): Promise<CommandResult | CommandHandle>;
  async run(
    cmd: string | readonly string[],
    opts: CommandRunOptions = {},
  ): Promise<CommandResult | CommandHandle> {
    const argv = normalizeCommand(cmd);
    if (opts.timeout !== undefined && (!Number.isFinite(opts.timeout) || opts.timeout <= 0)) {
      throw new Error("codewire: timeout must be a positive number of seconds");
    }

    if (opts.background) {
      if (opts.user) {
        throw new Error("codewire: user is not supported for background sessions");
      }
      return this.launchBackground(argv, opts);
    }
    if (
      opts.name !== undefined ||
      opts.parentSessionId !== undefined ||
      opts.endAfterDetachedSeconds !== undefined
    ) {
      throw new Error(
        "codewire: name, parentSessionId, and endAfterDetachedSeconds are only supported for background sessions",
      );
    }
    if (opts.stdin !== undefined) {
      return this.runWithStdin(cmd, argv, opts);
    }
    if (opts.onStdout || opts.onStderr || shouldStreamExec(opts.timeout)) {
      return this.runStreaming(cmd, argv, opts);
    }
    return this.runUnary(cmd, argv, opts);
  }

  /** List durable command and terminal sessions in this Sandbox. */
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

  /** Fetch one durable session handle by ID. */
  async get(sessionId: string): Promise<CommandHandle> {
    try {
      const response = await this.clients.sessions.getSession({
        orgId: this.orgId,
        environmentId: this.environmentId,
        sessionId,
      });
      if (!response.session) throw new Error("session response omitted session");
      return new CommandHandle(
        this.clients,
        this.orgId,
        this.environmentId,
        fromProtoSession(response.session),
      );
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  private async runUnary(
    originalCmd: string | readonly string[],
    argv: string[],
    opts: CommandRunOptions,
  ): Promise<CommandResult> {
    try {
      const callOptions = opts.timeout !== undefined
        ? { timeoutMs: Math.ceil(opts.timeout * 1000) + SERVER_TIMEOUT_BUFFER_MS }
        : undefined;
      const response = await this.clients.exec.exec(
        {
          orgId: this.orgId,
          environmentId: this.environmentId,
          command: argv,
          workingDir: opts.cwd ?? "",
          env: opts.env ? { ...opts.env } : {},
          timeout: opts.timeout !== undefined
            ? { seconds: BigInt(Math.ceil(opts.timeout)), nanos: 0 }
            : undefined,
          user: opts.user ?? "",
        },
        callOptions,
      );
      const result: CommandResult = {
        exitCode: response.exitCode,
        stdout: textDecoder.decode(response.stdout),
        stderr: textDecoder.decode(response.stderr),
      };
      return checkCommandResult(result, originalCmd, opts.check);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  private async runStreaming(
    originalCmd: string | readonly string[],
    argv: string[],
    opts: CommandRunOptions,
  ): Promise<CommandResult> {
    try {
      const result = await runStreamExec(
        this.clients.exec,
        this.orgId,
        this.environmentId,
        argv,
        {
          cwd: opts.cwd,
          env: opts.env,
          timeoutSeconds: opts.timeout,
          onStdout: opts.onStdout,
          onStderr: opts.onStderr,
          user: opts.user,
        },
      );
      return checkCommandResult(result, originalCmd, opts.check);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  private async runWithStdin(
    originalCmd: string | readonly string[],
    argv: string[],
    opts: CommandRunOptions,
  ): Promise<CommandResult> {
    const stdinBytes = toBytes(opts.stdin ?? "");
    const orgId = this.orgId;
    const environmentId = this.environmentId;

    async function* requests(): AsyncGenerator<MessageInitShape<typeof RunRequestSchema>> {
      yield create(RunRequestSchema, {
        input: {
          case: "start",
          value: {
            orgId,
            environmentId,
            command: argv,
            workingDir: opts.cwd ?? "",
            env: opts.env ? { ...opts.env } : {},
            timeout: opts.timeout !== undefined
              ? { seconds: BigInt(Math.ceil(opts.timeout)), nanos: 0 }
              : undefined,
            allocateTty: false,
            term: "",
            columns: 0,
            rows: 0,
            user: opts.user ?? "",
          },
        },
      });
      for (let offset = 0; offset < stdinBytes.byteLength; offset += STDIN_CHUNK_BYTES) {
        yield create(RunRequestSchema, {
          input: {
            case: "stdin",
            value: stdinBytes.slice(offset, offset + STDIN_CHUNK_BYTES),
          },
        });
      }
      yield create(RunRequestSchema, {
        input: {
          case: "closeStdin",
          value: {},
        },
      });
    }

    try {
      const stdoutChunks: Uint8Array[] = [];
      const stderrChunks: Uint8Array[] = [];
      let exitCode = 0;
      const callOptions = opts.timeout !== undefined
        ? { timeoutMs: Math.ceil(opts.timeout * 1000) + SERVER_TIMEOUT_BUFFER_MS }
        : undefined;
      for await (const response of this.clients.execRun.run(requests(), callOptions)) {
        if (response.event.case === "stdout") {
          stdoutChunks.push(response.event.value);
          opts.onStdout?.(textDecoder.decode(response.event.value));
        } else if (response.event.case === "stderr") {
          stderrChunks.push(response.event.value);
          opts.onStderr?.(textDecoder.decode(response.event.value));
        } else if (response.event.case === "exitCode") {
          exitCode = response.event.value;
        }
      }
      const result: CommandResult = {
        exitCode,
        stdout: concatText(stdoutChunks),
        stderr: concatText(stderrChunks),
      };
      return checkCommandResult(result, originalCmd, opts.check);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  private async launchBackground(
    argv: string[],
    opts: CommandRunOptions,
  ): Promise<CommandHandle> {
    const endAfterDetachedSeconds =
      validateNonNegativeUint32(opts.endAfterDetachedSeconds, "endAfterDetachedSeconds") ?? 0;
    try {
      const response = await this.clients.sessions.launchSession({
        orgId: this.orgId,
        environmentId: this.environmentId,
        command: argv,
        workingDir: opts.cwd ?? "",
        env: opts.env ? { ...opts.env } : {},
        pty: false,
        name: opts.name ?? "",
        parentSessionId: opts.parentSessionId,
        endAfterDetachedSeconds,
      });
      if (!response.session) throw new Error("launch session response omitted session");
      const handle = new CommandHandle(
        this.clients,
        this.orgId,
        this.environmentId,
        fromProtoSession(response.session),
        opts.onStdout,
        opts.onStderr,
      );
      if (opts.stdin !== undefined) {
        const bytes = toBytes(opts.stdin);
        if (bytes.byteLength > 0) {
          await handle.sendStdin(bytes);
        }
      }
      return handle;
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

function concatText(chunks: Uint8Array[]): string {
  let length = 0;
  for (const chunk of chunks) length += chunk.byteLength;
  const merged = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return textDecoder.decode(merged);
}

/** Terminal (PTY) namespace on a `Sandbox`. */
export class SandboxTerminal {
  constructor(
    private readonly clients: CodewireClients,
    private readonly orgId: string,
    private readonly environmentId: string,
  ) {}

  /** Open a durable PTY session in this Sandbox. */
  open(cols?: number, rows?: number): Promise<TerminalSession>;
  open(opts: TerminalOpenOptions): Promise<TerminalSession>;
  async open(
    colsOrOpts?: number | TerminalOpenOptions,
    rowsArg?: number,
  ): Promise<TerminalSession> {
    const opts: TerminalOpenOptions = typeof colsOrOpts === "object" && colsOrOpts !== null
      ? colsOrOpts
      : { cols: colsOrOpts, rows: rowsArg };
    const cols = opts.cols !== undefined ? validatePositiveInt(opts.cols, "cols") : 80;
    const rows = opts.rows !== undefined ? validatePositiveInt(opts.rows, "rows") : 24;
    const command = opts.command !== undefined ? normalizeCommand(opts.command) : [];
    const endAfterDetachedSeconds =
      validateNonNegativeUint32(opts.endAfterDetachedSeconds, "endAfterDetachedSeconds") ?? 0;

    try {
      const response = await this.clients.sessions.launchSession({
        orgId: this.orgId,
        environmentId: this.environmentId,
        command,
        workingDir: opts.cwd ?? "",
        env: opts.env ? { ...opts.env } : {},
        pty: true,
        term: opts.term ?? "xterm-256color",
        columns: cols,
        rows,
        name: opts.name ?? "",
        parentSessionId: opts.parentSessionId,
        endAfterDetachedSeconds,
      });
      if (!response.session) throw new Error("launch session response omitted session");
      return new TerminalSession(
        this.clients,
        this.orgId,
        this.environmentId,
        fromProtoSession(response.session),
        cols,
        rows,
      );
    } catch (error) {
      throw mapConnectError(error);
    }
  }
}

/** High-level file operations on a `Sandbox`. */
export class SandboxFiles {
  constructor(
    private readonly environment: Environment,
    private readonly commands: SandboxCommands,
  ) {}

  /** Read a file as UTF-8 text (default) or raw bytes (`{ format: "bytes" }`). */
  read(path: string, opts?: { format?: "text" }): Promise<string>;
  read(path: string, opts: { format: "bytes" }): Promise<Uint8Array>;
  async read(path: string, opts?: FileReadOptions): Promise<string | Uint8Array> {
    const validated = validateNonEmptyPath(path);
    const bytes = new Uint8Array(await this.environment.files.download(validated));
    if (opts?.format === "bytes") return bytes;
    return textDecoder.decode(bytes);
  }

  /** Read a file as raw bytes. */
  async readBytes(path: string): Promise<Uint8Array> {
    return this.read(path, { format: "bytes" });
  }

  /** Write UTF-8 text or bytes to a path, creating parent directories as needed. */
  async write(path: string, data: string | Uint8Array): Promise<void> {
    const validated = validateNonEmptyPath(path);
    const bytes = toBytes(data);
    if (bytes.byteLength <= WRITE_MANY_LIMIT_BYTES) {
      await this.environment.files.writeMany([[validated, bytes]]);
      return;
    }
    await this.environment.files.upload(bytes, validated);
  }

  /** Write multiple files atomically in one `WriteFiles` request. */
  async writeMany(
    files:
      | Iterable<readonly [string, string | Uint8Array]>
      | Record<string, string | Uint8Array>,
  ): Promise<WrittenFile[]> {
    const entries = Symbol.iterator in files ? files : Object.entries(files);
    const pairs: Array<readonly [string, Uint8Array]> = [];
    for (const [path, content] of entries) {
      pairs.push([validateNonEmptyPath(path), toBytes(content)]);
    }
    return this.environment.files.writeMany(pairs);
  }

  /** List entries in a directory. */
  async list(dirPath?: string): Promise<FileEntry[]> {
    return this.environment.files.list(dirPath);
  }

  /** Inspect metadata for a single path without following a final symlink. */
  async stat(path: string): Promise<FileEntry> {
    return this.environment.files.stat(validateNonEmptyPath(path));
  }

  /** Return true when `path` exists and false only on `FILE_NOT_FOUND`. */
  async exists(path: string): Promise<boolean> {
    return this.environment.files.exists(validateNonEmptyPath(path));
  }

  /** Remove a file, symlink, or directory via `FileService.Remove`. Defaults to recursive+force removal. */
  async remove(path: string, opts?: FileRemoveOptions): Promise<void> {
    const validated = validateNonEmptyPath(path);
    await this.environment.files.remove(validated, {
      recursive: opts?.recursive !== false,
      force: opts?.force !== false,
    });
  }

  /** Rename or move a file or directory (`mv -- <oldPath> <newPath>`). */
  async rename(oldPath: string, newPath: string): Promise<void> {
    const src = validateNonEmptyPath(oldPath, "oldPath");
    const dst = validateNonEmptyPath(newPath, "newPath");
    await this.commands.run(["mv", "--", src, dst], { check: true });
  }

  /** Create a directory and any missing parent directories via `FileService.Mkdir`. */
  async makeDir(path: string, opts?: MkdirOptions): Promise<void> {
    const validated = validateNonEmptyPath(path);
    await this.environment.files.mkdir(validated, {
      parents: opts?.parents ?? true,
      mode: opts?.mode,
    });
  }
}

/** Port preview URL namespace on a `Sandbox`. */
export class SandboxPorts {
  constructor(private readonly environment: Environment) {}

  /** List exposed ports on this Sandbox. */
  async list(): Promise<EnvironmentPort[]> {
    return this.environment.listPorts();
  }

  /** Expose a port on this Sandbox. */
  async expose(port: number, opts?: PortUrlOptions): Promise<EnvironmentPort> {
    const validPort = validatePort(port);
    return this.environment.createPort({
      port: validPort,
      label: opts?.label ?? `port-${validPort}`,
      access: opts?.access,
    });
  }

  /** Remove an exposed port by its port record ID. */
  async delete(portId: string): Promise<void> {
    return this.environment.deletePort(portId);
  }

  /**
   * Return the preview URL for `port`, reusing an existing exposed port record
   * or exposing it when not yet registered. When `opts.access` is explicitly
   * requested and the port is already exposed with a different access level,
   * throws `CodewireError` (status 409) instead of silently returning a
   * mismatched-access URL.
   */
  async url(port: number, opts?: PortUrlOptions): Promise<string> {
    const validPort = validatePort(port);
    const existing = (await this.environment.listPorts()).find(
      (entry) => entry.port === validPort,
    );
    if (existing) {
      if (
        opts?.access !== undefined &&
        existing.access.toLowerCase() !== opts.access.toLowerCase()
      ) {
        throw new CodewireError(
          409,
          `port ${validPort} is already exposed with access "${existing.access}", not "${opts.access}"`,
        );
      }
      if (typeof existing.preview_url === "string" && existing.preview_url !== "") {
        return existing.preview_url;
      }
    }
    const created = await this.expose(validPort, opts);
    if (!created.preview_url) {
      throw new CodewireError(0, `port ${validPort} has no preview URL`);
    }
    return created.preview_url;
  }
}

function validatePort(port: number): number {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("codewire: port must be an integer between 1 and 65535");
  }
  return port;
}

/** Native high-level Sandbox handle over Codewire's Connect API. */
export class Sandbox {
  readonly commands: SandboxCommands;
  readonly sessions: SandboxSessions;
  readonly files: SandboxFiles;
  readonly ports: SandboxPorts;
  readonly terminal: SandboxTerminal;
  readonly browser: Browser;
  private readonly _codeInterpreter: SandboxCodeInterpreter;
  private _environment: Environment;

  constructor(
    environment: Environment,
    private readonly clients: CodewireClients,
    private readonly _orgId: string,
    private readonly ownsClients = false,
  ) {
    this._environment = environment;
    this.commands = new SandboxCommands(clients, _orgId, environment.id);
    this.sessions = new SandboxSessions(clients, _orgId, environment.id);
    this.files = new SandboxFiles(environment, this.commands);
    this.ports = new SandboxPorts(environment);
    this.terminal = new SandboxTerminal(clients, _orgId, environment.id);
    this.browser = new Browser(clients.browser, _orgId, environment.id);
    this._codeInterpreter = new SandboxCodeInterpreter(this.commands, environment.id);
  }

  /** The underlying `Environment` object. */
  get environment(): Environment {
    return this._environment;
  }

  get id(): string {
    return this._environment.id;
  }

  get orgId(): string {
    return this._orgId;
  }

  get name(): string | undefined {
    return this._environment.name;
  }

  get state(): string {
    return this._environment.state;
  }

  get labels(): Record<string, string> {
    return { ...this._environment.labels };
  }

  /** Create a new Sandbox and (by default) wait until it is running. */
  static async create(opts: SandboxCreateOptions = {}): Promise<Sandbox> {
    return resolveSandboxes(opts).create(opts);
  }

  /**
   * Create a new `standard` Sandbox and immediately execute an initial
   * non-interactive command in one RPC round trip (falling back to create +
   * exec on older servers that return `UNIMPLEMENTED`).
   */
  static async createAndExec(
    command: string | readonly string[],
    opts: SandboxCreateAndExecOptions = {},
  ): Promise<SandboxCreateAndExecResult> {
    return resolveSandboxes(opts).createAndExec(command, opts);
  }

  /** Fetch an existing Sandbox by ID. */
  static async get(id: string, opts: SandboxClientOptions = {}): Promise<Sandbox> {
    return resolveSandboxes(opts).get(id);
  }

  /** List Sandboxes, optionally filtered by `labels` and/or `state`. */
  static async list(opts: SandboxListOptions = {}): Promise<Sandbox[]> {
    return resolveSandboxes(opts).list(opts);
  }

  /** Start a stopped Sandbox. */
  async start(): Promise<void> {
    await this._environment.start();
  }

  /** Stop a running Sandbox. */
  async stop(): Promise<void> {
    await this._environment.stop();
    this._codeInterpreter.clearLocalState();
  }

  /** Delete this Sandbox. */
  async delete(): Promise<void> {
    await this._environment.remove();
    this._codeInterpreter.clearLocalState();
  }

  /**
   * Execute Python, JavaScript, or TypeScript code inside a persistent stateful
   * interpreter session in this Sandbox. Reuses a default per-language context
   * unless an explicit `context` created by `createCodeContext` is passed.
   */
  async runCode(code: string, opts?: RunCodeOptions): Promise<CodeExecution> {
    return this._codeInterpreter.runCode(code, opts);
  }

  /** Create an isolated persistent interpreter context inside this Sandbox. */
  async createCodeContext(opts?: CodeContextOptions): Promise<CodeContext> {
    return this._codeInterpreter.createContext(opts);
  }

  /** List active code interpreter contexts owned by this `Sandbox` handle. */
  listCodeContexts(): CodeContext[] {
    return this._codeInterpreter.listContexts();
  }

  /** Stop and remove a single code interpreter context by handle or session ID. */
  async destroyCodeContext(context: CodeContext | string): Promise<void> {
    return this._codeInterpreter.destroyContext(context);
  }

  /** Stop all active code interpreter contexts owned by this `Sandbox` handle. */
  async closeCodeContexts(): Promise<void> {
    return this._codeInterpreter.closeAll();
  }

  /** Extend this Sandbox's TTL by `seconds`. */
  async setTimeout(seconds: number): Promise<void> {
    await this._environment.extendTtl(validatePositiveInt(seconds, "seconds"));
  }

  /** Capture a hosted disk snapshot of this Sandbox. */
  async snapshot(name?: string): Promise<SandboxSnapshot> {
    const snapshotName = name?.trim() || `snap-${Date.now()}`;
    try {
      const response = await this.clients.snapshots.createSnapshot({
        orgId: this._orgId,
        environmentId: this.id,
        name: snapshotName,
      });
      if (!response.snapshot) {
        throw new Error("snapshot response omitted snapshot");
      }
      return fromProtoSnapshot(response.snapshot);
    } catch (error) {
      throw mapConnectError(error);
    }
  }

  /** Wait until this Sandbox reaches state `"running"`. */
  async waitReady(opts?: { timeout?: number; interval?: number }): Promise<void> {
    await this._environment.waitReady(opts);
  }

  /** Reload Sandbox metadata and state from the server. */
  async refresh(): Promise<this> {
    const environments = new Environments(this.clients, this._orgId);
    const updated = await environments.get(this.id);
    Object.assign(this._environment, updated);
    return this;
  }

  /** Update or replace labels on this Sandbox. */
  async updateLabels(request: UpdateEnvironmentLabelsRequest): Promise<Record<string, string>> {
    const environments = new Environments(this.clients, this._orgId);
    const updated = await environments.updateLabels(this.id, request);
    (this._environment as { labels: Record<string, string> }).labels = { ...updated };
    return updated;
  }

  /** Close pooled HTTP/2 sessions owned by this Sandbox (no-op when created with a shared `client`). */
  close(): void {
    if (this.ownsClients) {
      this.clients.close();
    }
  }
}

/** Client-bound entry point for creating, finding, and listing `Sandbox` objects. */
export class Sandboxes {
  constructor(
    private readonly clients: CodewireClients,
    private readonly orgId: string,
    private readonly environments: Environments,
    private readonly ownsClients = false,
  ) {}

  private buildCreateRequest(
    opts: Omit<SandboxCreateOptions, keyof SandboxClientOptions>,
  ): CreateEnvironmentRequest {
    if (opts.preset !== undefined && opts.presetId !== undefined) {
      throw new Error("codewire: set either preset or presetId, not both");
    }
    const projectSpec: ProjectSpec = {
      schema_version: 1,
      working_directory: opts.workingDirectory ?? "/workspace",
    };
    if (opts.image !== undefined) projectSpec.image = opts.image;
    if (opts.preset !== undefined) projectSpec.preset = opts.preset;
    if (opts.env !== undefined) projectSpec.environment = { ...opts.env };
    const resources = resolveProjectResources(opts.resources);
    if (resources !== undefined) projectSpec.resources = resources;
    const resolvedSecrets = resolveProjectSecrets(opts.secrets);
    if (resolvedSecrets !== undefined) projectSpec.secrets = resolvedSecrets;

    const request: CreateEnvironmentRequest = {
      project_spec: projectSpec,
    };
    if (opts.name !== undefined) request.name = opts.name;
    if (opts.presetId !== undefined) request.preset_id = opts.presetId;
    if (opts.timeout !== undefined) {
      request.ttl_seconds = validatePositiveInt(opts.timeout, "timeout");
    }
    if (opts.labels !== undefined) request.labels = { ...opts.labels };
    if (opts.networkPolicy !== undefined) request.network_policy = opts.networkPolicy;
    if (opts.snapshot !== undefined) request.source_snapshot_id = opts.snapshot;
    if (opts.profile !== undefined) request.profile = opts.profile;
    if (opts.confirmPersonalCredentials !== undefined) {
      request.confirm_personal_credentials = opts.confirmPersonalCredentials;
    }
    if (opts.confirmPersonalSecrets !== undefined) {
      request.confirm_personal_secrets = opts.confirmPersonalSecrets;
    }
    if (opts.isolationTier !== undefined) request.isolation_tier = opts.isolationTier;
    if (opts.visibility !== undefined) request.visibility = opts.visibility;
    if (opts.network !== undefined) request.network = opts.network;
    if (opts.volumes !== undefined && opts.volumes.length > 0) {
      request.volumes = opts.volumes.map((v) => ({
        volume_id: v.volumeId,
        mount_path: v.mountPath,
        read_only: v.readOnly ?? false,
      }));
    }
    return request;
  }

  async create(opts: Omit<SandboxCreateOptions, keyof SandboxClientOptions> = {}): Promise<Sandbox> {
    const request = this.buildCreateRequest(opts);
    const environment = await this.environments.create(request, {
      wait: opts.wait ?? true,
      waitTimeout: opts.waitTimeout,
    });
    return new Sandbox(environment, this.clients, environment.org_id || this.orgId, this.ownsClients);
  }

  async createAndExec(
    command: string | readonly string[],
    opts: Omit<SandboxCreateAndExecOptions, keyof SandboxClientOptions> = {},
  ): Promise<SandboxCreateAndExecResult> {
    const argv = normalizeCommand(command);
    if (
      opts.commandTimeout !== undefined &&
      (!Number.isFinite(opts.commandTimeout) || opts.commandTimeout <= 0)
    ) {
      throw new Error("codewire: commandTimeout must be a positive number of seconds");
    }
    const request = this.buildCreateRequest(opts);
    const { environment, exec } = await this.environments.createAndExec(
      request,
      {
        command: argv,
        working_dir: opts.cwd,
        env: opts.commandEnv,
        timeout: opts.commandTimeout,
        user: opts.user,
      },
      { waitTimeout: opts.waitTimeout },
    );
    const sandbox = new Sandbox(
      environment,
      this.clients,
      environment.org_id || this.orgId,
      this.ownsClients,
    );
    const result: CommandResult = {
      exitCode: exec.exit_code,
      stdout: exec.stdout,
      stderr: exec.stderr,
    };
    checkCommandResult(result, command, opts.check);
    return { sandbox, result };
  }

  async get(id: string): Promise<Sandbox> {
    const environment = await this.environments.get(id);
    return new Sandbox(environment, this.clients, environment.org_id || this.orgId, this.ownsClients);
  }

  async list(params?: ListEnvironmentsParams): Promise<Sandbox[]> {
    const environments = await this.environments.list(params);
    return environments.map(
      (environment) => new Sandbox(environment, this.clients, environment.org_id || this.orgId, this.ownsClients),
    );
  }
}

function resolveSandboxes(opts: SandboxClientOptions): Sandboxes {
  if (opts.client) {
    return opts.client.sandboxes;
  }
  const settings = resolveSettings(
    {
      apiKey: opts.apiKey,
      jwtToken: opts.jwtToken,
      organizationId: opts.organizationId,
      apiUrl: opts.apiUrl,
      orgId: opts.orgId,
      baseUrl: opts.baseUrl,
    },
    { env: process.env, cwd: process.cwd() },
  );
  reportOnce(settings.warnings);
  const clients = createCodewireClients({
    bearer: settings.bearer,
    baseUrl: settings.apiUrl,
    fetch: opts.fetch,
    timeout: opts.requestTimeout,
  });
  const environments = new Environments(clients, settings.organizationId, settings.credential);
  return new Sandboxes(clients, settings.organizationId, environments, true);
}
