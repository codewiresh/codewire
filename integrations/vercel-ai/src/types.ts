/**
 * Structural TypeScript contracts for Vercel AI SDK sandbox sessions,
 * HarnessAgent network sandboxes, and Codewire's `@codewire/sdk` Sandbox.
 *
 * Keeping these interfaces structurally compatible with `ai`, `@ai-sdk/harness`,
 * and `@codewire/sdk` allows consumers to drop `CodewireNetworkSandboxSession`
 * directly into `HarnessAgent.createSession({ sandboxSession })` or
 * `generateText({ experimental_sandbox: sandboxSession.restricted() })` without
 * forcing peer packages at runtime.
 */

export type SandboxFileType = "file" | "directory" | "other";

export interface Experimental_SandboxFileStat {
  readonly type: SandboxFileType;
  readonly size: number;
}

export interface Experimental_SandboxDirectoryEntry {
  readonly name: string;
  readonly type: SandboxFileType;
  readonly size: number;
}

export interface SandboxRunOptions {
  readonly command: string | readonly string[];
  /** Optional explicit argv tail when `command` is an executable name/path. */
  readonly args?: readonly string[];
  readonly workingDirectory?: string;
  /** Alias for `workingDirectory`. */
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
  /** Command timeout in milliseconds. */
  readonly timeoutMs?: number;
  readonly stdin?: string | Uint8Array;
  readonly abortSignal?: AbortSignal;
}

export interface SandboxRunResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface SandboxSpawnOptions {
  readonly command: string | readonly string[];
  /** Optional explicit argv tail when `command` is an executable name/path. */
  readonly args?: readonly string[];
  readonly workingDirectory?: string;
  /** Alias for `workingDirectory`. */
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
  readonly stdin?: boolean;
  readonly abortSignal?: AbortSignal;
}

export interface Experimental_SandboxProcess {
  readonly id: string;
  readonly stdout: ReadableStream<Uint8Array>;
  readonly stderr: ReadableStream<Uint8Array>;
  readonly stdin: WritableStream<Uint8Array> | null;
  /** Resolves with the process exit code once the command terminates. */
  readonly exited: Promise<number>;
  /** Alias for `exited` used by some harness runtimes. */
  readonly exitCode: Promise<number>;
  /** Wait for completion and return exit code plus accumulated UTF-8 output. */
  wait(options?: { timeoutMs?: number; abortSignal?: AbortSignal }): Promise<SandboxRunResult>;
  /** Terminate the running process inside the sandbox. */
  kill(signal?: string): Promise<void>;
}

export interface SandboxPathOptions {
  readonly path: string;
  readonly abortSignal?: AbortSignal;
}

export interface SandboxReadTextOptions extends SandboxPathOptions {
  readonly encoding?: string;
  /** 1-based inclusive starting line number. */
  readonly startLine?: number;
  /** 1-based inclusive ending line number. */
  readonly endLine?: number;
}

export interface SandboxWriteFileOptions extends SandboxPathOptions {
  readonly content: ReadableStream<Uint8Array>;
}

export interface SandboxWriteBinaryOptions extends SandboxPathOptions {
  readonly content: Uint8Array;
}

export interface SandboxWriteTextOptions extends SandboxPathOptions {
  readonly content: string;
  readonly encoding?: string;
}

export interface SandboxRemoveOptions extends SandboxPathOptions {
  readonly recursive?: boolean;
  readonly force?: boolean;
}

export interface SandboxMakeDirectoryOptions extends SandboxPathOptions {
  readonly recursive?: boolean;
}

/**
 * Tool-safe sandbox session contract matching Vercel AI SDK's
 * `Experimental_SandboxSession`. Exposes only command execution and filesystem
 * operations, with infrastructure, port, and lifecycle controls omitted.
 */
export interface Experimental_SandboxSession {
  readonly description: string;
  readonly run: (options: SandboxRunOptions) => Promise<SandboxRunResult>;
  readonly spawn: (options: SandboxSpawnOptions) => Promise<Experimental_SandboxProcess>;
  readonly readFile: (options: SandboxPathOptions) => Promise<ReadableStream<Uint8Array> | null>;
  readonly readBinaryFile: (options: SandboxPathOptions) => Promise<Uint8Array | null>;
  readonly readTextFile: (options: SandboxReadTextOptions) => Promise<string | null>;
  readonly writeFile: (options: SandboxWriteFileOptions) => Promise<void>;
  readonly writeBinaryFile: (options: SandboxWriteBinaryOptions) => Promise<void>;
  readonly writeTextFile: (options: SandboxWriteTextOptions) => Promise<void>;
  readonly deleteFile: (options: SandboxPathOptions) => Promise<boolean>;
  readonly remove: (options: SandboxRemoveOptions) => Promise<void>;
  readonly exists: (options: SandboxPathOptions) => Promise<boolean>;
  readonly stat: (options: SandboxPathOptions) => Promise<Experimental_SandboxFileStat | null>;
  readonly listDirectory: (
    options: SandboxPathOptions,
  ) => Promise<Experimental_SandboxDirectoryEntry[] | null>;
  readonly makeDirectory: (options: SandboxMakeDirectoryOptions) => Promise<void>;
}

export type SandboxPortProtocol = "http" | "https" | "ws" | "wss";

export interface HarnessV1PortEndpointOptions {
  readonly port: number;
  readonly protocol?: SandboxPortProtocol;
  readonly access?: string;
  readonly label?: string;
  readonly abortSignal?: AbortSignal;
}

export interface HarnessV1PortEndpoint {
  readonly url: string;
  readonly headers: Record<string, string>;
}

export interface HarnessV1SetPortsOptions {
  readonly access?: string;
  readonly abortSignal?: AbortSignal;
}

/**
 * Extended network sandbox session contract matching Vercel AI SDK's
 * `HarnessV1NetworkSandboxSession` (`@ai-sdk/harness` / `@ai-sdk/sandbox-vercel`).
 */
export interface HarnessV1NetworkSandboxSession extends Experimental_SandboxSession {
  readonly id: string;
  readonly workingDirectory: string;
  readonly ports: readonly number[];
  readonly restricted: () => Experimental_SandboxSession;
  readonly getPortEndpoint: (
    options: HarnessV1PortEndpointOptions,
  ) => Promise<HarnessV1PortEndpoint>;
  readonly getPortUrl: (
    options: number | HarnessV1PortEndpointOptions,
  ) => Promise<string>;
  readonly setPorts: (
    ports: readonly number[],
    options?: HarnessV1SetPortsOptions,
  ) => Promise<void>;
  readonly stop: () => Promise<void>;
  readonly destroy: () => Promise<void>;
}

export interface HarnessV1SandboxTemplateFile {
  readonly path: string;
  readonly content: string | Uint8Array;
}

/**
 * Structural contract matching `HarnessV1SandboxTemplate` / `HarnessSandboxTemplate`
 * returned by `agent.getSandboxTemplate()`.
 */
export interface HarnessV1SandboxTemplate {
  readonly id?: string;
  readonly name?: string;
  readonly image?: string;
  readonly snapshot?: string;
  readonly workingDirectory?: string;
  readonly ports?: readonly number[];
  readonly env?: Readonly<Record<string, string>>;
  readonly files?:
    | readonly HarnessV1SandboxTemplateFile[]
    | Readonly<Record<string, string | Uint8Array>>;
  readonly commands?: readonly (string | readonly string[])[];
  readonly setupCommands?: readonly (string | readonly string[])[];
  readonly prepare?: (
    session: HarnessV1NetworkSandboxSession,
  ) => Promise<void> | void;
  readonly onBootstrap?: (
    session: HarnessV1NetworkSandboxSession,
  ) => Promise<void> | void;
}

export type OutputOverflowPolicy = "throw" | "truncate";

export interface CodewireSandboxResourcesLike {
  readonly cpu?: number;
  readonly cpuMillicores?: number;
  readonly memoryMb?: number;
  readonly memoryMib?: number | bigint;
  readonly diskGb?: number;
  readonly diskGib?: number | bigint;
}

export interface CodewireFileEntryLike {
  readonly name: string;
  readonly path?: string;
  readonly is_dir: boolean;
  readonly is_symlink?: boolean;
  readonly size: number;
  readonly mode?: string | number;
}

export interface CodewirePortLike {
  readonly id: string;
  readonly port: number;
  readonly label?: string;
  readonly access: string;
  readonly preview_url?: string;
}

export interface CodewireSnapshotLike {
  readonly id: string;
  readonly name: string;
  readonly state: string;
}

export interface CodewireSessionStatusLike {
  readonly sessionId: string;
  readonly state:
    | "unspecified"
    | "starting"
    | "running"
    | "stopping"
    | "stopped"
    | "exited"
    | "failed"
    | "interrupted";
  readonly exitCode?: number;
  readonly statusMessage?: string;
}

export interface CodewireSessionOutputChunkLike {
  readonly offset: bigint;
  readonly nextOffset: bigint;
  readonly stream: "unspecified" | "stdout" | "stderr" | "pty";
  readonly data: Uint8Array;
  readonly text: string;
}

export interface CodewireSessionOutputPageLike {
  readonly chunks: readonly CodewireSessionOutputChunkLike[];
  readonly nextOffset: bigint;
  readonly eof: boolean;
  readonly retainedStartOffset: bigint;
  readonly historyGap: boolean;
}

export interface CodewireCommandResultLike {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface CodewireCommandHandleLike {
  readonly sessionId: string;
  readonly command?: readonly string[];
  status(): Promise<CodewireSessionStatusLike>;
  sendStdin(data: string | Uint8Array): Promise<void>;
  readOutput(opts?: {
    offset?: bigint | number;
    limit?: bigint | number;
    allowHistoryGap?: boolean;
  }): Promise<CodewireSessionOutputPageLike>;
  kill(): Promise<void>;
  wait(opts?: {
    timeout?: number;
    pollIntervalMs?: number;
    check?: boolean;
  }): Promise<CodewireCommandResultLike>;
}

export interface CodewireCommandRunOptionsLike {
  cwd?: string;
  env?: Record<string, string>;
  timeout?: number;
  onStdout?: (chunk: string) => void;
  onStderr?: (chunk: string) => void;
  background?: boolean;
  stdin?: string | Uint8Array;
  check?: boolean;
}

export interface CodewireSandboxCommandsLike {
  run(
    cmd: string | readonly string[],
    opts: CodewireCommandRunOptionsLike & { background: true },
  ): Promise<CodewireCommandHandleLike>;
  run(
    cmd: string | readonly string[],
    opts?: CodewireCommandRunOptionsLike & { background?: false },
  ): Promise<CodewireCommandResultLike>;
  run(
    cmd: string | readonly string[],
    opts?: CodewireCommandRunOptionsLike,
  ): Promise<CodewireCommandResultLike | CodewireCommandHandleLike>;
}

export interface CodewireSandboxFilesLike {
  read(path: string, opts?: { format?: "text" }): Promise<string>;
  read(path: string, opts: { format: "bytes" }): Promise<Uint8Array>;
  readBytes(path: string): Promise<Uint8Array>;
  write(path: string, data: string | Uint8Array): Promise<void>;
  list(dirPath?: string): Promise<CodewireFileEntryLike[]>;
  stat(path: string): Promise<CodewireFileEntryLike>;
  exists(path: string): Promise<boolean>;
  remove(path: string, opts?: { recursive?: boolean; force?: boolean }): Promise<void>;
  makeDir(path: string, opts?: { parents?: boolean; mode?: number }): Promise<void>;
}

export interface CodewireSandboxPortsLike {
  list(): Promise<CodewirePortLike[]>;
  expose(port: number, opts?: { access?: string; label?: string }): Promise<CodewirePortLike>;
  delete(portId: string): Promise<void>;
  url(port: number, opts?: { access?: string; label?: string }): Promise<string>;
}

/**
 * Structural subset of `@codewire/sdk`'s `Sandbox` used by this adapter.
 * Any real `Sandbox` instance satisfies this interface directly.
 */
export interface CodewireSandboxLike {
  readonly id: string;
  readonly commands: CodewireSandboxCommandsLike;
  readonly files: CodewireSandboxFilesLike;
  readonly ports: CodewireSandboxPortsLike;
  stop(): Promise<void>;
  delete(): Promise<void>;
  setTimeout?(seconds: number): Promise<void>;
  snapshot?(name?: string): Promise<CodewireSnapshotLike>;
  close?(): void;
}

export type CodewireIsolationTier = "standard" | "gvisor" | "confidential";
export type CodewireEnvironmentVisibility = "private" | "organization";

export interface CodewireSandboxCreateOptionsLike {
  image?: string;
  preset?: string;
  presetId?: string;
  name?: string;
  env?: Record<string, string>;
  timeout?: number;
  resources?: CodewireSandboxResourcesLike;
  labels?: Record<string, string>;
  networkPolicy?: string;
  snapshot?: string;
  workingDirectory?: string;
  profile?: string;
  confirmPersonalCredentials?: boolean;
  isolationTier?: CodewireIsolationTier;
  visibility?: CodewireEnvironmentVisibility;
  network?: string;
  wait?: boolean;
  waitTimeout?: number;
  apiKey?: string;
  jwtToken?: string;
  organizationId?: string;
  apiUrl?: string;
  requestTimeout?: number;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  client?: any;
}

export interface CodewireSandboxFactoryLike {
  create(opts?: CodewireSandboxCreateOptionsLike): Promise<CodewireSandboxLike>;
  get?(id: string, opts?: Record<string, unknown>): Promise<CodewireSandboxLike>;
}

export interface CodewireSandboxSessionWrapOptions {
  /** Base working directory for relative paths and commands (default `"/workspace"`). */
  readonly workingDirectory?: string;
  /**
   * Directories accessible to file operations and `cwd`. Defaults to
   * `[workingDirectory]`. Relative paths and `..` segments cannot escape these roots.
   */
  readonly allowedRoots?: readonly string[];
  /** Reject symlink targets and intermediate symlink path components (default `true`). */
  readonly rejectSymlinks?: boolean;
  /** Maximum combined UTF-8 bytes allowed for command stdout + stderr (default 10 MiB). */
  readonly maxOutputBytes?: number;
  /** Behavior when command output exceeds `maxOutputBytes` (default `"throw"`). */
  readonly outputOverflow?: OutputOverflowPolicy;
  /** Maximum bytes allowed for a single file read or write (default 16 MiB). */
  readonly maxFileBytes?: number;
  /** Polling interval in milliseconds for spawned background processes (default `100`). */
  readonly pollIntervalMs?: number;
  /** Default access level when exposing ports (e.g. `"private"` or `"public"`). */
  readonly portAccess?: string;
  /** Optional static headers returned alongside `getPortEndpoint()` URLs. */
  readonly portHeaders?: Readonly<Record<string, string>>;
  /** Optional custom description exposed on `Experimental_SandboxSession.description`. */
  readonly description?: string;
  /** Initial ports already known to be exposed on a wrapped sandbox. */
  readonly initialPorts?: readonly number[];
  /** Whether `destroy()` deletes the underlying Codewire sandbox (default `true`). */
  readonly ownsSandbox?: boolean;
}

export interface CodewireNetworkSandboxSessionOptions
  extends CodewireSandboxSessionWrapOptions {
  /** Container image reference (e.g. `"node:24-slim"`). */
  readonly image?: string;
  /** Shorthand runtime alias mapped to a container image when `image`/`preset`/`snapshot` are unset (e.g. `"node24"`, `"node22"`, `"python3.12"`). */
  readonly runtime?: string;
  /** Codewire organization or official preset slug. */
  readonly preset?: string;
  /** Exact Codewire preset ID. */
  readonly presetId?: string;
  /** Hosted Codewire snapshot ID to boot from. */
  readonly snapshot?: string;
  /** Optional sandbox name. */
  readonly name?: string;
  /** Environment variables baked into the sandbox. */
  readonly env?: Readonly<Record<string, string>>;
  /** Sandbox lifetime TTL in seconds. */
  readonly timeout?: number;
  /** Compute and disk sizing. */
  readonly resources?: CodewireSandboxResourcesLike;
  /** Key-value labels attached to the Codewire sandbox. */
  readonly labels?: Readonly<Record<string, string>>;
  /** Codewire network egress policy name (e.g. `"open"`, `"web"`, `"locked"`). */
  readonly networkPolicy?: string;
  readonly isolationTier?: CodewireIsolationTier;
  readonly visibility?: CodewireEnvironmentVisibility;
  readonly network?: string;
  readonly profile?: string;
  readonly confirmPersonalCredentials?: boolean;
  /** Wait for the sandbox to reach `"running"` before returning (default `true`). */
  readonly wait?: boolean;
  /** Readiness wait timeout in milliseconds. */
  readonly waitTimeout?: number;
  /** Ports to expose immediately after sandbox creation. */
  readonly ports?: readonly number[];
  /** Harness template returned by `agent.getSandboxTemplate()`. */
  readonly template?: HarnessV1SandboxTemplate;
  /** Optional post-creation bootstrap hook (rolls back sandbox if it throws). */
  readonly onBootstrap?: (
    session: HarnessV1NetworkSandboxSession,
  ) => Promise<void> | void;
  /** Abort signal honored throughout provisioning, port setup, and template bootstrap. */
  readonly abortSignal?: AbortSignal;
  /** Codewire authentication & endpoint overrides. */
  readonly apiKey?: string;
  readonly jwtToken?: string;
  readonly organizationId?: string;
  readonly apiUrl?: string;
  readonly requestTimeout?: number;
  readonly client?: unknown;
  /** Injectable Sandbox factory (defaults to `@codewire/sdk`'s `Sandbox`). */
  readonly sandboxFactory?: CodewireSandboxFactoryLike;
}

export interface CodewireConnectSandboxSessionOptions
  extends CodewireSandboxSessionWrapOptions {
  readonly ports?: readonly number[];
  readonly abortSignal?: AbortSignal;
  readonly apiKey?: string;
  readonly jwtToken?: string;
  readonly organizationId?: string;
  readonly apiUrl?: string;
  readonly requestTimeout?: number;
  readonly client?: unknown;
  readonly sandboxFactory?: CodewireSandboxFactoryLike;
}
