/**
 * `CodewireNetworkSandboxSession` implementing Vercel AI SDK's
 * `HarnessV1NetworkSandboxSession` and `Experimental_SandboxSession` contracts
 * on top of `@codewire/sdk`'s `Sandbox`.
 */
import {
  CodewireSandboxError,
  OutputLimitExceededError,
  PathTraversalError,
  SandboxDestroyedError,
  createAbortError,
  isNotFoundError,
  throwIfAborted,
} from "./errors.ts";
import { CodewireSandboxProcess } from "./process.ts";
import {
  DEFAULT_MAX_FILE_BYTES,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_POLL_INTERVAL_MS,
  DEFAULT_WORKING_DIRECTORY,
  assertNoSymlinkEscape,
  enforceOutputCap,
  normalizeAbsoluteRoot,
  normalizeCommandInput,
  readStreamWithLimit,
  resolveSandboxPath,
  sliceTextLines,
  validateEnvMap,
  validateHeaders,
  validatePort,
  validatePorts,
  validatePositiveInt,
  validateSafeEntryName,
} from "./security.ts";
import type {
  CodewireFileEntryLike,
  CodewireSandboxLike,
  CodewireSnapshotLike,
  Experimental_SandboxDirectoryEntry,
  Experimental_SandboxFileStat,
  Experimental_SandboxProcess,
  Experimental_SandboxSession,
  HarnessV1NetworkSandboxSession,
  HarnessV1PortEndpoint,
  HarnessV1PortEndpointOptions,
  HarnessV1SetPortsOptions,
  OutputOverflowPolicy,
  SandboxFileType,
  SandboxMakeDirectoryOptions,
  SandboxPathOptions,
  SandboxPortProtocol,
  SandboxReadTextOptions,
  SandboxRemoveOptions,
  SandboxRunOptions,
  SandboxRunResult,
  SandboxSpawnOptions,
  SandboxWriteBinaryOptions,
  SandboxWriteFileOptions,
  SandboxWriteTextOptions,
  CodewireSandboxSessionWrapOptions,
} from "./types.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

function mapFileType(entry: CodewireFileEntryLike): SandboxFileType {
  if (entry.is_symlink) return "other";
  if (entry.is_dir) return "directory";
  return "file";
}

function rewriteUrlProtocol(rawUrl: string, protocol?: SandboxPortProtocol): string {
  if (!protocol) return rawUrl;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (error) {
    throw new CodewireSandboxError(
      `Sandbox returned an invalid preview URL: ${JSON.stringify(rawUrl)}`,
      "INVALID_PREVIEW_URL",
      { cause: error },
    );
  }
  parsed.protocol = `${protocol}:`;
  return parsed.toString();
}

function normalizeEncoding(encoding?: string): void {
  if (encoding === undefined) return;
  const lowered = encoding.trim().toLowerCase();
  if (lowered !== "utf8" && lowered !== "utf-8") {
    throw new CodewireSandboxError(
      `Unsupported text encoding ${JSON.stringify(encoding)}; only utf-8 is supported`,
      "UNSUPPORTED_ENCODING",
    );
  }
}

export class CodewireNetworkSandboxSession implements HarnessV1NetworkSandboxSession {
  readonly id: string;
  readonly workingDirectory: string;
  readonly description: string;
  readonly sandbox: CodewireSandboxLike;

  private readonly allowedRoots: readonly string[];
  private readonly rejectSymlinks: boolean;
  private readonly maxOutputBytes: number;
  private readonly outputOverflow: OutputOverflowPolicy;
  private readonly maxFileBytes: number;
  private readonly pollIntervalMs: number;
  private readonly portAccess?: string;
  private readonly portHeaders: Readonly<Record<string, string>>;
  private readonly ownsSandbox: boolean;
  private readonly activeProcesses = new Set<CodewireSandboxProcess>();
  private readonly exposedPorts = new Map<number, string>();
  private exposedPortOrder: number[] = [];
  private restrictedView: Experimental_SandboxSession | null = null;
  private stopped = false;
  private destroyed = false;

  constructor(
    sandbox: CodewireSandboxLike,
    options: CodewireSandboxSessionWrapOptions = {},
  ) {
    this.sandbox = sandbox;
    this.id = sandbox.id;
    this.workingDirectory = normalizeAbsoluteRoot(
      options.workingDirectory ?? DEFAULT_WORKING_DIRECTORY,
      "workingDirectory",
    );

    const configuredRoots = options.allowedRoots
      ? options.allowedRoots.map((root, idx) =>
          normalizeAbsoluteRoot(root, `allowedRoots[${idx}]`),
        )
      : [this.workingDirectory];
    if (configuredRoots.length === 0) {
      throw new CodewireSandboxError("allowedRoots must not be empty", "INVALID_CONFIG");
    }
    this.allowedRoots = Object.freeze([...new Set(configuredRoots)]);
    this.rejectSymlinks = options.rejectSymlinks ?? true;
    this.maxOutputBytes =
      options.maxOutputBytes !== undefined
        ? validatePositiveInt(options.maxOutputBytes, "maxOutputBytes")
        : DEFAULT_MAX_OUTPUT_BYTES;
    this.outputOverflow = options.outputOverflow ?? "throw";
    this.maxFileBytes =
      options.maxFileBytes !== undefined
        ? validatePositiveInt(options.maxFileBytes, "maxFileBytes")
        : DEFAULT_MAX_FILE_BYTES;
    this.pollIntervalMs =
      options.pollIntervalMs !== undefined
        ? validatePositiveInt(options.pollIntervalMs, "pollIntervalMs")
        : DEFAULT_POLL_INTERVAL_MS;
    this.portAccess = options.portAccess;
    this.portHeaders = Object.freeze(validateHeaders(options.portHeaders));
    this.ownsSandbox = options.ownsSandbox ?? true;

    if (options.initialPorts) {
      const initial = validatePorts(options.initialPorts);
      this.exposedPortOrder = [...initial];
    }

    this.description =
      options.description ??
      `Codewire isolated Linux microVM sandbox (working directory: ${this.workingDirectory}, allowed roots: ${this.allowedRoots.join(", ")})`;
  }

  get ports(): readonly number[] {
    return Object.freeze([...this.exposedPortOrder]);
  }

  /**
   * Return a frozen, tool-safe `Experimental_SandboxSession` view with all
   * infrastructure, port, and lifecycle controls removed.
   */
  readonly restricted = (): Experimental_SandboxSession => {
    if (this.restrictedView !== null) {
      return this.restrictedView;
    }
    this.restrictedView = Object.freeze({
      description: this.description,
      run: (options: SandboxRunOptions) => this.run(options),
      spawn: (options: SandboxSpawnOptions) => this.spawn(options),
      readFile: (options: SandboxPathOptions) => this.readFile(options),
      readBinaryFile: (options: SandboxPathOptions) => this.readBinaryFile(options),
      readTextFile: (options: SandboxReadTextOptions) => this.readTextFile(options),
      writeFile: (options: SandboxWriteFileOptions) => this.writeFile(options),
      writeBinaryFile: (options: SandboxWriteBinaryOptions) => this.writeBinaryFile(options),
      writeTextFile: (options: SandboxWriteTextOptions) => this.writeTextFile(options),
      deleteFile: (options: SandboxPathOptions) => this.deleteFile(options),
      remove: (options: SandboxRemoveOptions) => this.remove(options),
      exists: (options: SandboxPathOptions) => this.exists(options),
      stat: (options: SandboxPathOptions) => this.stat(options),
      listDirectory: (options: SandboxPathOptions) => this.listDirectory(options),
      makeDirectory: (options: SandboxMakeDirectoryOptions) => this.makeDirectory(options),
    });
    return this.restrictedView;
  };

  readonly run = async (options: SandboxRunOptions): Promise<SandboxRunResult> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const cmd = normalizeCommandInput(options.command, options.args);
    const requestedCwd = options.workingDirectory ?? options.cwd;
    const cwd =
      requestedCwd !== undefined
        ? this.resolvePath(requestedCwd)
        : this.workingDirectory;
    if (this.rejectSymlinks && requestedCwd !== undefined) {
      await assertNoSymlinkEscape(this.sandbox.files, cwd, this.allowedRoots);
    }

    const env = validateEnvMap(options.env);
    let timeoutSec: number | undefined;
    if (options.timeoutMs !== undefined) {
      if (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0) {
        throw new CodewireSandboxError(
          "timeoutMs must be a positive number",
          "INVALID_ARGUMENT",
        );
      }
      timeoutSec = options.timeoutMs / 1000;
    }

    const rawPromise = this.sandbox.commands.run(cmd, {
      cwd,
      env,
      timeout: timeoutSec,
      stdin: options.stdin,
      background: false,
    });

    const result = await raceWithAbort(rawPromise, options.abortSignal);
    const capped = enforceOutputCap(
      result.stdout,
      result.stderr,
      this.maxOutputBytes,
      this.outputOverflow,
    );
    return {
      exitCode: result.exitCode,
      stdout: capped.stdout,
      stderr: capped.stderr,
    };
  };

  readonly spawn = async (
    options: SandboxSpawnOptions,
  ): Promise<Experimental_SandboxProcess> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const cmd = normalizeCommandInput(options.command, options.args);
    const requestedCwd = options.workingDirectory ?? options.cwd;
    const cwd =
      requestedCwd !== undefined
        ? this.resolvePath(requestedCwd)
        : this.workingDirectory;
    if (this.rejectSymlinks && requestedCwd !== undefined) {
      await assertNoSymlinkEscape(this.sandbox.files, cwd, this.allowedRoots);
    }

    const env = validateEnvMap(options.env);
    const handle = await raceWithAbort(
      this.sandbox.commands.run(cmd, {
        cwd,
        env,
        background: true,
      }),
      options.abortSignal,
    );

    const proc = new CodewireSandboxProcess(handle, {
      enableStdin: options.stdin ?? false,
      pollIntervalMs: this.pollIntervalMs,
      maxOutputBytes: this.maxOutputBytes,
      outputOverflow: this.outputOverflow,
      abortSignal: options.abortSignal,
      onExit: () => {
        this.activeProcesses.delete(proc);
      },
    });
    this.activeProcesses.add(proc);
    return proc;
  };

  readonly readBinaryFile = async (
    options: SandboxPathOptions,
  ): Promise<Uint8Array | null> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const resolved = this.resolvePath(options.path);
    if (this.rejectSymlinks) {
      await assertNoSymlinkEscape(this.sandbox.files, resolved, this.allowedRoots);
    }

    let entry: CodewireFileEntryLike;
    try {
      entry = await raceWithAbort(this.sandbox.files.stat(resolved), options.abortSignal);
    } catch (error) {
      if (isNotFoundError(error)) {
        return null;
      }
      throw error;
    }

    if (entry.is_symlink && this.rejectSymlinks) {
      throw new PathTraversalError(
        `Refusing to read symlink ${JSON.stringify(resolved)}`,
        options.path,
      );
    }
    if (entry.is_dir) {
      throw new CodewireSandboxError(
        `Cannot read directory as file: ${JSON.stringify(resolved)}`,
        "EISDIR",
      );
    }
    if (entry.size > this.maxFileBytes) {
      throw new OutputLimitExceededError(
        `File ${JSON.stringify(resolved)} (${entry.size} bytes) exceeds maxFileBytes (${this.maxFileBytes})`,
        { limitBytes: this.maxFileBytes, actualBytes: entry.size },
      );
    }

    let bytes: Uint8Array;
    try {
      bytes = await raceWithAbort(this.sandbox.files.readBytes(resolved), options.abortSignal);
    } catch (error) {
      if (isNotFoundError(error)) {
        return null;
      }
      throw error;
    }

    if (bytes.byteLength > this.maxFileBytes) {
      throw new OutputLimitExceededError(
        `File ${JSON.stringify(resolved)} (${bytes.byteLength} bytes) exceeds maxFileBytes (${this.maxFileBytes})`,
        { limitBytes: this.maxFileBytes, actualBytes: bytes.byteLength },
      );
    }
    return bytes;
  };

  readonly readFile = async (
    options: SandboxPathOptions,
  ): Promise<ReadableStream<Uint8Array> | null> => {
    const bytes = await this.readBinaryFile(options);
    if (bytes === null) return null;
    return new ReadableStream<Uint8Array>({
      start(controller) {
        if (bytes.byteLength > 0) {
          controller.enqueue(bytes);
        }
        controller.close();
      },
    });
  };

  readonly readTextFile = async (
    options: SandboxReadTextOptions,
  ): Promise<string | null> => {
    normalizeEncoding(options.encoding);
    const bytes = await this.readBinaryFile(options);
    if (bytes === null) return null;
    const text = textDecoder.decode(bytes);
    return sliceTextLines(text, options.startLine, options.endLine);
  };

  readonly writeBinaryFile = async (options: SandboxWriteBinaryOptions): Promise<void> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    if (!(options.content instanceof Uint8Array)) {
      throw new CodewireSandboxError(
        "writeBinaryFile content must be a Uint8Array",
        "INVALID_ARGUMENT",
      );
    }
    if (options.content.byteLength > this.maxFileBytes) {
      throw new OutputLimitExceededError(
        `File payload (${options.content.byteLength} bytes) exceeds maxFileBytes (${this.maxFileBytes})`,
        { limitBytes: this.maxFileBytes, actualBytes: options.content.byteLength },
      );
    }

    const resolved = this.resolvePath(options.path);
    if (this.rejectSymlinks) {
      await assertNoSymlinkEscape(this.sandbox.files, resolved, this.allowedRoots, {
        allowMissingTarget: true,
      });
    }

    try {
      const existing = await raceWithAbort(
        this.sandbox.files.stat(resolved),
        options.abortSignal,
      );
      if (existing.is_dir) {
        throw new CodewireSandboxError(
          `Cannot overwrite directory with file: ${JSON.stringify(resolved)}`,
          "EISDIR",
        );
      }
      if (existing.is_symlink && this.rejectSymlinks) {
        throw new PathTraversalError(
          `Refusing to write through symlink ${JSON.stringify(resolved)}`,
          options.path,
        );
      }
    } catch (error) {
      if (!isNotFoundError(error)) {
        throw error;
      }
    }

    await raceWithAbort(
      this.sandbox.files.write(resolved, options.content),
      options.abortSignal,
    );
  };

  readonly writeTextFile = async (options: SandboxWriteTextOptions): Promise<void> => {
    normalizeEncoding(options.encoding);
    if (typeof options.content !== "string") {
      throw new CodewireSandboxError(
        "writeTextFile content must be a string",
        "INVALID_ARGUMENT",
      );
    }
    await this.writeBinaryFile({
      path: options.path,
      content: textEncoder.encode(options.content),
      abortSignal: options.abortSignal,
    });
  };

  readonly writeFile = async (options: SandboxWriteFileOptions): Promise<void> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);
    const bytes = await readStreamWithLimit(
      options.content,
      this.maxFileBytes,
      options.abortSignal,
    );
    await this.writeBinaryFile({
      path: options.path,
      content: bytes,
      abortSignal: options.abortSignal,
    });
  };

  readonly deleteFile = async (options: SandboxPathOptions): Promise<boolean> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const resolved = this.resolvePath(options.path);
    this.assertNotProtectedRoot(resolved, options.path);
    if (this.rejectSymlinks) {
      await assertNoSymlinkEscape(this.sandbox.files, resolved, this.allowedRoots);
    }

    let entry: CodewireFileEntryLike;
    try {
      entry = await raceWithAbort(this.sandbox.files.stat(resolved), options.abortSignal);
    } catch (error) {
      if (isNotFoundError(error)) {
        return false;
      }
      throw error;
    }

    if (entry.is_dir) {
      throw new CodewireSandboxError(
        `deleteFile refuses directory ${JSON.stringify(resolved)}; use remove({ path, recursive: true })`,
        "EISDIR",
      );
    }
    await raceWithAbort(
      this.sandbox.files.remove(resolved, { recursive: false, force: false }),
      options.abortSignal,
    );
    return true;
  };

  readonly remove = async (options: SandboxRemoveOptions): Promise<void> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const resolved = this.resolvePath(options.path);
    this.assertNotProtectedRoot(resolved, options.path);
    if (this.rejectSymlinks) {
      await assertNoSymlinkEscape(this.sandbox.files, resolved, this.allowedRoots);
    }

    await raceWithAbort(
      this.sandbox.files.remove(resolved, {
        recursive: options.recursive ?? false,
        force: options.force ?? false,
      }),
      options.abortSignal,
    );
  };

  readonly exists = async (options: SandboxPathOptions): Promise<boolean> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const resolved = this.resolvePath(options.path);
    if (this.rejectSymlinks) {
      await assertNoSymlinkEscape(this.sandbox.files, resolved, this.allowedRoots);
    }
    return raceWithAbort(this.sandbox.files.exists(resolved), options.abortSignal);
  };

  readonly stat = async (
    options: SandboxPathOptions,
  ): Promise<Experimental_SandboxFileStat | null> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const resolved = this.resolvePath(options.path);
    if (this.rejectSymlinks) {
      // Allow inspecting a final symlink as "other", while still blocking
      // traversal through an intermediate symlink parent component.
      const parent = resolved.slice(0, resolved.lastIndexOf("/")) || "/";
      if (parent !== resolved && this.allowedRoots.some((r) => parent === r || parent.startsWith(`${r}/`))) {
        await assertNoSymlinkEscape(this.sandbox.files, parent, this.allowedRoots);
      }
    }

    try {
      const entry = await raceWithAbort(this.sandbox.files.stat(resolved), options.abortSignal);
      return {
        type: mapFileType(entry),
        size: entry.size,
      };
    } catch (error) {
      if (isNotFoundError(error)) {
        return null;
      }
      throw error;
    }
  };

  readonly listDirectory = async (
    options: SandboxPathOptions,
  ): Promise<Experimental_SandboxDirectoryEntry[] | null> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const resolved = this.resolvePath(options.path);
    if (this.rejectSymlinks) {
      await assertNoSymlinkEscape(this.sandbox.files, resolved, this.allowedRoots);
    }

    let entries: CodewireFileEntryLike[];
    try {
      entries = await raceWithAbort(this.sandbox.files.list(resolved), options.abortSignal);
    } catch (error) {
      if (isNotFoundError(error)) {
        return null;
      }
      throw error;
    }

    return entries.map((entry) => ({
      name: validateSafeEntryName(entry.name),
      type: mapFileType(entry),
      size: entry.size,
    }));
  };

  readonly makeDirectory = async (
    options: SandboxMakeDirectoryOptions,
  ): Promise<void> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const resolved = this.resolvePath(options.path);
    if (this.rejectSymlinks) {
      await assertNoSymlinkEscape(this.sandbox.files, resolved, this.allowedRoots, {
        allowMissingTarget: true,
      });
    }
    await raceWithAbort(
      this.sandbox.files.makeDir(resolved, { parents: options.recursive ?? true }),
      options.abortSignal,
    );
  };

  readonly getPortEndpoint = async (
    options: HarnessV1PortEndpointOptions,
  ): Promise<HarnessV1PortEndpoint> => {
    this.assertAlive();
    throwIfAborted(options.abortSignal);

    const port = validatePort(options.port);
    const access = options.access ?? this.portAccess;
    const rawUrl = await raceWithAbort(
      this.sandbox.ports.url(port, {
        access,
        label: options.label,
      }),
      options.abortSignal,
    );

    if (!this.exposedPortOrder.includes(port)) {
      this.exposedPortOrder.push(port);
    }
    await this.syncPortRecordId(port);

    return {
      url: rewriteUrlProtocol(rawUrl, options.protocol),
      headers: { ...this.portHeaders },
    };
  };

  readonly getPortUrl = async (
    options: number | HarnessV1PortEndpointOptions,
  ): Promise<string> => {
    const resolvedOptions: HarnessV1PortEndpointOptions =
      typeof options === "number" ? { port: options } : options;
    const endpoint = await this.getPortEndpoint(resolvedOptions);
    return endpoint.url;
  };

  readonly setPorts = async (
    ports: readonly number[],
    options?: HarnessV1SetPortsOptions,
  ): Promise<void> => {
    this.assertAlive();
    throwIfAborted(options?.abortSignal);

    const desired = validatePorts(ports);
    const desiredSet = new Set(desired);
    const access = options?.access ?? this.portAccess;

    const existingRecords = await raceWithAbort(
      this.sandbox.ports.list(),
      options?.abortSignal,
    );
    const existingByPort = new Map<number, { id: string; access: string }>();
    for (const record of existingRecords) {
      existingByPort.set(record.port, { id: record.id, access: record.access });
    }

    for (const port of desired) {
      throwIfAborted(options?.abortSignal);
      const existing = existingByPort.get(port);
      if (existing) {
        if (
          access !== undefined &&
          existing.access.toLowerCase() !== access.toLowerCase()
        ) {
          throw new CodewireSandboxError(
            `Port ${port} is already exposed with access ${JSON.stringify(existing.access)}, not ${JSON.stringify(access)}`,
            "PORT_ACCESS_CONFLICT",
          );
        }
        this.exposedPorts.set(port, existing.id);
        continue;
      }
      const created = await raceWithAbort(
        this.sandbox.ports.expose(port, { access }),
        options?.abortSignal,
      );
      this.exposedPorts.set(port, created.id);
    }

    // Remove ports tracked by this session that are no longer requested.
    const trackedToRemove = new Map<number, string>(this.exposedPorts);
    for (const prevPort of this.exposedPortOrder) {
      if (!desiredSet.has(prevPort) && !trackedToRemove.has(prevPort)) {
        const record = existingByPort.get(prevPort);
        if (record) {
          trackedToRemove.set(prevPort, record.id);
        }
      }
    }
    for (const [port, portId] of trackedToRemove.entries()) {
      if (!desiredSet.has(port)) {
        throwIfAborted(options?.abortSignal);
        try {
          await raceWithAbort(this.sandbox.ports.delete(portId), options?.abortSignal);
        } catch (error) {
          if (!isNotFoundError(error)) {
            throw error;
          }
        }
        this.exposedPorts.delete(port);
      }
    }

    this.exposedPortOrder = [...desired];
  };

  readonly stop = async (): Promise<void> => {
    if (this.destroyed || this.stopped) {
      return;
    }
    this.stopped = true;
    await this.killActiveProcesses();
    await this.sandbox.stop();
  };

  readonly destroy = async (): Promise<void> => {
    if (this.destroyed) {
      return;
    }
    this.destroyed = true;
    this.stopped = true;
    try {
      await this.killActiveProcesses();
      if (this.ownsSandbox) {
        try {
          await this.sandbox.delete();
        } catch (error) {
          if (!isNotFoundError(error)) {
            throw error;
          }
        }
      }
    } finally {
      this.exposedPorts.clear();
      this.exposedPortOrder = [];
      this.sandbox.close?.();
    }
  };

  /** Capture a Codewire hosted disk snapshot of the underlying sandbox. */
  async snapshot(name?: string): Promise<CodewireSnapshotLike> {
    this.assertAlive();
    if (typeof this.sandbox.snapshot !== "function") {
      throw new CodewireSandboxError(
        "Underlying Codewire sandbox does not support snapshot()",
        "UNSUPPORTED_OPERATION",
      );
    }
    return this.sandbox.snapshot(name);
  }

  /** Extend the underlying Codewire sandbox TTL by `seconds`. */
  async extendTimeout(seconds: number): Promise<void> {
    this.assertAlive();
    const validSeconds = validatePositiveInt(seconds, "seconds");
    if (typeof this.sandbox.setTimeout !== "function") {
      throw new CodewireSandboxError(
        "Underlying Codewire sandbox does not support setTimeout()",
        "UNSUPPORTED_OPERATION",
      );
    }
    await this.sandbox.setTimeout(validSeconds);
  }

  private assertAlive(): void {
    if (this.destroyed) {
      throw new SandboxDestroyedError(this.id);
    }
  }

  private resolvePath(inputPath: string): string {
    return resolveSandboxPath(inputPath, this.workingDirectory, this.allowedRoots);
  }

  private assertNotProtectedRoot(resolvedPath: string, originalPath: string): void {
    if (resolvedPath === "/" || this.allowedRoots.includes(resolvedPath)) {
      throw new PathTraversalError(
        `Refusing to remove protected root directory ${JSON.stringify(resolvedPath)}`,
        originalPath,
      );
    }
  }

  private async syncPortRecordId(port: number): Promise<void> {
    if (this.exposedPorts.has(port)) return;
    try {
      const records = await this.sandbox.ports.list();
      const match = records.find((r) => r.port === port);
      if (match) {
        this.exposedPorts.set(port, match.id);
      }
    } catch {
      // Best-effort tracking of port record IDs for future setPorts() diffs.
    }
  }

  private async killActiveProcesses(): Promise<void> {
    const procs = [...this.activeProcesses];
    this.activeProcesses.clear();
    await Promise.allSettled(procs.map((proc) => proc.kill()));
  }
}

async function raceWithAbort<T>(
  promise: Promise<T>,
  abortSignal?: AbortSignal,
): Promise<T> {
  if (!abortSignal) return promise;
  if (abortSignal.aborted) {
    promise.catch(() => {});
    throw createAbortError(abortSignal);
  }
  let onAbort: (() => void) | null = null;
  const abortPromise = new Promise<never>((_, reject) => {
    onAbort = () => reject(createAbortError(abortSignal));
    abortSignal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([promise, abortPromise]);
  } finally {
    if (onAbort !== null) {
      abortSignal.removeEventListener("abort", onAbort);
    }
  }
}
