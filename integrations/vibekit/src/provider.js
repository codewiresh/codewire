import posixPath from "node:path/posix";
import {
  resolveVibeKitConfig,
  validatePort,
  validatePositiveInt,
  validatePositiveNumber,
  validateWorkingDirectory,
} from "./config.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

const PROVIDER_LABEL_KEY = "vibekit.provider";
const PROVIDER_LABEL_VALUE = "codewire";
const DEFAULT_STATE_WAIT_TIMEOUT_MS = 300_000;
const STATE_POLL_INTERVAL_MS = 250;

function isNotFoundError(err) {
  if (!err || typeof err !== "object") return false;
  return err.status === 404 || err.name === "NotFoundError" || err.reason === "FILE_NOT_FOUND";
}

function isDestroyingError(err) {
  if (!err || typeof err !== "object" || err.status !== 409) return false;
  const text = `${err.detail ?? ""} ${err.message ?? ""}`;
  return /destruct|delet/i.test(text);
}

function isTimeoutError(err) {
  if (!err || typeof err !== "object") return false;
  return err.status === 504 || err.name === "TimeoutError" || err.reason === "TIMEOUT";
}

function isPermissionError(err) {
  if (!err || typeof err !== "object") return false;
  return err.status === 403 || err.name === "PermissionDeniedError";
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isStopping(sandbox) {
  return (
    sandbox.state === "stopping" ||
    (sandbox.state === "running" && sandbox.environment?.desired_state === "stopped")
  );
}

async function waitUntilStopped(sandbox, waitTimeoutMs) {
  const timeoutMs = waitTimeoutMs ?? DEFAULT_STATE_WAIT_TIMEOUT_MS;
  const deadline = Date.now() + timeoutMs;
  if (typeof sandbox.refresh !== "function") return;
  while (isStopping(sandbox)) {
    if (Date.now() >= deadline) {
      const timeoutErr = new Error(
        `Sandbox ${sandbox.id} did not finish stopping within ${timeoutMs}ms`,
      );
      timeoutErr.name = "TimeoutError";
      throw timeoutErr;
    }
    await sandbox.refresh();
    if (isStopping(sandbox)) {
      await sleep(Math.min(STATE_POLL_INTERVAL_MS, Math.max(1, deadline - Date.now())));
    }
  }
}

async function ensureSandboxRunning(sandbox, waitTimeoutMs) {
  const waitOpts = waitTimeoutMs !== undefined ? { timeout: waitTimeoutMs } : undefined;
  await waitUntilStopped(sandbox, waitTimeoutMs);

  if (sandbox.state === "suspended") {
    if (typeof sandbox.environment?.resume === "function") {
      await sandbox.environment.resume();
    } else {
      await sandbox.start();
    }
    if (typeof sandbox.waitReady === "function") {
      await sandbox.waitReady(waitOpts);
    }
    return;
  }

  if (sandbox.state === "stopped") {
    await sandbox.start();
    if (typeof sandbox.waitReady === "function") {
      await sandbox.waitReady(waitOpts);
    }
    return;
  }

  if (
    (sandbox.state === "creating" || sandbox.state === "starting") &&
    typeof sandbox.waitReady === "function"
  ) {
    await sandbox.waitReady(waitOpts);
  }
}

function closeSandboxHandle(sandbox) {
  if (sandbox && typeof sandbox.close === "function") {
    sandbox.close();
  }
}

function validateUser(user) {
  if (
    typeof user !== "string" ||
    user.trim() === "" ||
    user.startsWith("-") ||
    /[\0\r\n]/.test(user)
  ) {
    throw new RangeError(`Invalid sandbox execution user: ${JSON.stringify(user)}`);
  }
  return user;
}

function shellQuote(arg) {
  return `'${arg.replaceAll("'", "'\\''")}'`;
}

function normalizeCommand(command, user) {
  let base;
  if (typeof command === "string") {
    if (command.trim() === "") {
      throw new RangeError("command must be a non-empty string");
    }
    if (command.includes("\0")) {
      throw new RangeError("command must not contain NUL bytes");
    }
    base = command;
  } else if (Array.isArray(command)) {
    if (command.length === 0 || typeof command[0] !== "string" || command[0] === "") {
      throw new RangeError("command must be a non-empty array of strings");
    }
    for (const part of command) {
      if (typeof part !== "string" || part.includes("\0")) {
        throw new RangeError("command arguments must be strings without NUL bytes");
      }
    }
    base = [...command];
  } else {
    throw new TypeError("command must be a string or array of strings");
  }

  if (user !== undefined) {
    const safeUser = validateUser(user);
    const shellCmd = typeof base === "string" ? base : base.map(shellQuote).join(" ");
    return ["su", "-s", "/bin/sh", safeUser, "-c", shellCmd];
  }
  return base;
}

function resolveSandboxPath(workingDirectory, targetPath, restrictToWorkingDirectory) {
  if (typeof targetPath !== "string" || targetPath.trim() === "") {
    throw new TypeError("path must be a non-empty string");
  }
  if (targetPath.includes("\0")) {
    throw new RangeError("path must not contain NUL bytes");
  }
  const normalized = posixPath.isAbsolute(targetPath)
    ? posixPath.normalize(targetPath)
    : posixPath.normalize(posixPath.join(workingDirectory, targetPath));

  if (restrictToWorkingDirectory) {
    const rel = posixPath.relative(workingDirectory, normalized);
    if (rel === ".." || rel.startsWith("../") || posixPath.isAbsolute(rel)) {
      throw new RangeError(
        `Refusing path outside workingDirectory (${workingDirectory}): ${JSON.stringify(targetPath)}`,
      );
    }
  }
  return normalized;
}

function truncateUtf8Bytes(bytes, maxBytes) {
  if (bytes.byteLength <= maxBytes) {
    return { text: textDecoder.decode(bytes), truncated: false };
  }
  // Back off from any UTF-8 continuation bytes so we never emit a split multi-byte sequence.
  let end = maxBytes;
  while (end > 0 && (bytes[end] & 0b1100_0000) === 0b1000_0000) {
    end -= 1;
  }
  return { text: textDecoder.decode(bytes.subarray(0, end)), truncated: true };
}

function capOutputPair(stdout, stderr, maxBytes) {
  const outBytes = textEncoder.encode(stdout);
  const errBytes = textEncoder.encode(stderr);
  if (outBytes.byteLength + errBytes.byteLength <= maxBytes) {
    return { stdout, stderr, truncated: false };
  }
  if (outBytes.byteLength >= maxBytes) {
    const capped = truncateUtf8Bytes(outBytes, maxBytes);
    return { stdout: capped.text, stderr: "", truncated: true };
  }
  const remaining = maxBytes - outBytes.byteLength;
  const cappedErr = truncateUtf8Bytes(errBytes, remaining);
  return { stdout, stderr: cappedErr.text, truncated: true };
}

async function loadCodewireSandboxClass(explicitClass) {
  if (explicitClass) return explicitClass;
  const sdk = await import("@codewire/sdk");
  return sdk.Sandbox;
}

/**
 * Active VibeKit `SandboxInstance` backed by a Codewire `Sandbox`.
 */
export class CodewireSandboxInstance {
  constructor(sandbox, options) {
    this._sandbox = sandbox;
    this._workingDirectory = options.workingDirectory;
    this._maxOutputBytes = options.maxOutputBytes;
    this._maxFileBytes = options.maxFileBytes;
    this._portAccess = options.portAccess;
    this._restrictToWorkingDirectory = options.restrictToWorkingDirectory;
    this._waitTimeout = options.waitTimeout;
    this._backgroundHandles = new Set();
    this._killed = false;

    this.sandboxId = String(sandbox.id);
    this.id = this.sandboxId;
    this.commands = {
      run: (command, opts) => this._runCommand(command, opts),
    };
  }

  /** Underlying `@codewire/sdk` `Sandbox` handle. */
  get sandbox() {
    return this._sandbox;
  }

  /** Configured working directory inside this sandbox. */
  get workingDirectory() {
    return this._workingDirectory;
  }

  async _runCommand(command, options = {}) {
    if (this._killed) {
      throw new Error(`Codewire sandbox ${this.sandboxId} has already been killed`);
    }

    const effectiveCmd = normalizeCommand(command, options.user);
    const cwd =
      options.cwd !== undefined
        ? resolveSandboxPath(this._workingDirectory, options.cwd, this._restrictToWorkingDirectory)
        : this._workingDirectory;

    let timeoutSeconds;
    if (options.timeoutMs !== undefined) {
      timeoutSeconds = validatePositiveNumber(options.timeoutMs, "timeoutMs") / 1000;
    } else if (options.timeout !== undefined) {
      timeoutSeconds = validatePositiveNumber(options.timeout, "timeout");
    }

    let streamedBytes = 0;
    const maxBytes = this._maxOutputBytes;
    const wrapStreamCallback = (cb) => {
      if (typeof cb !== "function") return undefined;
      return (chunk) => {
        if (!chunk || streamedBytes >= maxBytes) return;
        const encoded = textEncoder.encode(chunk);
        const remaining = maxBytes - streamedBytes;
        const { text } = truncateUtf8Bytes(encoded, remaining);
        if (text.length > 0) {
          streamedBytes += textEncoder.encode(text).byteLength;
          cb(text);
        }
      };
    };

    const runOpts = {
      cwd,
      env: options.env ? { ...options.env } : undefined,
      timeout: timeoutSeconds,
      onStdout: wrapStreamCallback(options.onStdout),
      onStderr: wrapStreamCallback(options.onStderr),
      stdin: options.stdin,
      background: Boolean(options.background),
    };

    try {
      const outcome = await this._sandbox.commands.run(effectiveCmd, runOpts);
      if (options.background) {
        this._backgroundHandles.add(outcome);
        return {
          exitCode: 0,
          stdout: "",
          stderr: "",
          truncated: false,
          sessionId: outcome?.sessionId,
          handle: outcome,
        };
      }
      const capped = capOutputPair(outcome.stdout ?? "", outcome.stderr ?? "", this._maxOutputBytes);
      return {
        exitCode: outcome.exitCode,
        stdout: capped.stdout,
        stderr: capped.stderr,
        truncated: capped.truncated,
      };
    } catch (err) {
      if (isTimeoutError(err)) {
        const timeoutErr = new Error(err.message || "Sandbox command timed out", { cause: err });
        timeoutErr.name = "TimeoutError";
        throw timeoutErr;
      }
      if (isPermissionError(err)) {
        const permErr = new Error(err.message || "Sandbox permission denied", { cause: err });
        permErr.name = "PermissionError";
        throw permErr;
      }
      throw err;
    }
  }

  /** Convenience alias matching providers that call `instance.exec(...)`. */
  async exec(command, options) {
    return this.commands.run(command, options);
  }

  /** Read a UTF-8 file from the sandbox, refusing symlinks, directories, and oversized files. */
  async readFile(filePath) {
    if (this._killed) {
      throw new Error(`Codewire sandbox ${this.sandboxId} has already been killed`);
    }
    const resolved = resolveSandboxPath(
      this._workingDirectory,
      filePath,
      this._restrictToWorkingDirectory,
    );
    const entry = await this._sandbox.files.stat(resolved);
    if (entry?.is_symlink) {
      throw new Error(`Refusing to read remote symlink: ${resolved}`);
    }
    if (entry?.is_dir) {
      throw new Error(`Cannot read directory as file: ${resolved}`);
    }
    if (typeof entry?.size === "number" && entry.size > this._maxFileBytes) {
      throw new RangeError(
        `Remote file ${resolved} (${entry.size} bytes) exceeds maxFileBytes (${this._maxFileBytes})`,
      );
    }
    const bytes = await this._sandbox.files.readBytes(resolved);
    if (bytes.byteLength > this._maxFileBytes) {
      throw new RangeError(
        `Remote file ${resolved} (${bytes.byteLength} bytes) exceeds maxFileBytes (${this._maxFileBytes})`,
      );
    }
    return textDecoder.decode(bytes);
  }

  /** Write UTF-8 text or raw bytes into the sandbox, refusing directory overwrites and oversized writes. */
  async writeFile(filePath, content) {
    if (this._killed) {
      throw new Error(`Codewire sandbox ${this.sandboxId} has already been killed`);
    }
    const resolved = resolveSandboxPath(
      this._workingDirectory,
      filePath,
      this._restrictToWorkingDirectory,
    );
    const payload = typeof content === "string" ? textEncoder.encode(content) : content;
    if (!(payload instanceof Uint8Array)) {
      throw new TypeError("content must be a string or Uint8Array");
    }
    if (payload.byteLength > this._maxFileBytes) {
      throw new RangeError(
        `File ${resolved} (${payload.byteLength} bytes) exceeds maxFileBytes (${this._maxFileBytes})`,
      );
    }
    try {
      const existing = await this._sandbox.files.stat(resolved);
      if (existing?.is_dir) {
        throw new Error(`Cannot overwrite directory with file: ${resolved}`);
      }
    } catch (err) {
      if (!isNotFoundError(err)) throw err;
    }
    await this._sandbox.files.write(resolved, payload);
  }

  /** Expose (if needed) and return the preview URL for an internal port. */
  async getHost(port) {
    if (this._killed) {
      throw new Error(`Codewire sandbox ${this.sandboxId} has already been killed`);
    }
    const validPort = validatePort(port);
    const opts = this._portAccess ? { access: this._portAccess } : undefined;
    return this._sandbox.ports.url(validPort, opts);
  }

  /** Stop the sandbox while preserving its disk state for a later `provider.resume(sandboxId)`. */
  async pause() {
    if (this._killed) return;
    await this._sandbox.stop();
    if (typeof this._sandbox.refresh === "function" && this._sandbox.state !== "stopped") {
      await this._sandbox.refresh();
      await waitUntilStopped(this._sandbox, this._waitTimeout);
    }
  }

  /** Capture a Codewire hosted disk snapshot of this sandbox. */
  async snapshot(name) {
    if (this._killed) {
      throw new Error(`Codewire sandbox ${this.sandboxId} has already been killed`);
    }
    return this._sandbox.snapshot(name);
  }

  /** Terminate the sandbox permanently (idempotent) and close owned transport handles. */
  async kill() {
    if (this._killed) return;
    this._killed = true;
    const handles = Array.from(this._backgroundHandles);
    this._backgroundHandles.clear();

    try {
      await Promise.allSettled(
        handles.map((handle) => (typeof handle?.kill === "function" ? handle.kill() : undefined)),
      );
      try {
        await this._sandbox.delete();
      } catch (err) {
        if (!isNotFoundError(err) && !isDestroyingError(err)) throw err;
      }
    } finally {
      closeSandboxHandle(this._sandbox);
    }
  }

  /** Alias for `kill()` for consumers using `destroy()`. */
  async destroy() {
    await this.kill();
  }
}

/**
 * VibeKit `SandboxProvider` implementation backed by `@codewire/sdk`.
 */
export class CodewireSandboxProvider {
  constructor(config = {}, env = process.env) {
    this.type = "codewire";
    this._config = resolveVibeKitConfig(config, env);
  }

  get config() {
    return this._config;
  }

  _clientOptions() {
    const opts = {};
    if (this._config.client !== undefined) opts.client = this._config.client;
    if (this._config.apiKey !== undefined) opts.apiKey = this._config.apiKey;
    if (this._config.organizationId !== undefined) opts.organizationId = this._config.organizationId;
    if (this._config.apiUrl !== undefined) opts.apiUrl = this._config.apiUrl;
    return opts;
  }

  _normalizeCreateArgs(envsOrOpts, agentType, workingDirectory) {
    if (
      envsOrOpts !== null &&
      typeof envsOrOpts === "object" &&
      agentType === undefined &&
      workingDirectory === undefined &&
      ("envs" in envsOrOpts ||
        "agentType" in envsOrOpts ||
        "workingDirectory" in envsOrOpts ||
        "image" in envsOrOpts ||
        "preset" in envsOrOpts ||
        "presetId" in envsOrOpts ||
        "snapshot" in envsOrOpts ||
        "timeout" in envsOrOpts ||
        "labels" in envsOrOpts ||
        "resources" in envsOrOpts ||
        "networkPolicy" in envsOrOpts ||
        "setupFiles" in envsOrOpts)
    ) {
      return envsOrOpts;
    }
    return {
      envs: envsOrOpts,
      agentType,
      workingDirectory,
    };
  }

  /**
   * Provision a new Codewire sandbox. Supports both VibeKit's positional signature
   * `create(envs?, agentType?, workingDirectory?)` and an options object.
   */
  async create(envsOrOpts, agentType, workingDirectory) {
    const req = this._normalizeCreateArgs(envsOrOpts, agentType, workingDirectory);
    const workdir = validateWorkingDirectory(req.workingDirectory ?? this._config.workingDirectory);

    const agent = req.agentType;
    const preset =
      req.preset ?? (agent ? this._config.agentPresets[agent] : undefined) ?? this._config.preset;
    const presetId = req.presetId ?? this._config.presetId;
    if (preset !== undefined && presetId !== undefined) {
      throw new RangeError("Set either preset or presetId, not both");
    }

    const image =
      req.image ?? (agent ? this._config.agentImages[agent] : undefined) ?? this._config.image;
    const snapshot = req.snapshot ?? this._config.snapshot;
    const timeout =
      req.timeout !== undefined ? validatePositiveInt(req.timeout, "timeout") : this._config.timeout;
    const waitTimeout =
      req.waitTimeout !== undefined
        ? validatePositiveInt(req.waitTimeout, "waitTimeout")
        : this._config.waitTimeout;

    const env = { ...this._config.env, ...(req.envs ?? {}) };
    const labels = {
      ...this._config.labels,
      ...(req.labels ?? {}),
      [PROVIDER_LABEL_KEY]: PROVIDER_LABEL_VALUE,
    };
    if (agent) {
      labels["vibekit.agent"] = String(agent);
    }

    const createOpts = {
      ...this._clientOptions(),
      workingDirectory: workdir,
      labels,
    };
    if (image !== undefined) createOpts.image = image;
    if (preset !== undefined) createOpts.preset = preset;
    if (presetId !== undefined) createOpts.presetId = presetId;
    if (snapshot !== undefined) createOpts.snapshot = snapshot;
    if (Object.keys(env).length > 0) createOpts.env = env;
    if (timeout !== undefined) createOpts.timeout = timeout;
    if (waitTimeout !== undefined) createOpts.waitTimeout = waitTimeout;

    const resources = req.resources ?? this._config.resources;
    if (resources !== undefined) createOpts.resources = resources;

    const networkPolicy = req.networkPolicy ?? this._config.networkPolicy;
    if (networkPolicy !== undefined) createOpts.networkPolicy = networkPolicy;
    if (this._config.isolationTier !== undefined) createOpts.isolationTier = this._config.isolationTier;
    if (this._config.visibility !== undefined) createOpts.visibility = this._config.visibility;
    if (this._config.profile !== undefined) createOpts.profile = this._config.profile;
    if (this._config.network !== undefined) createOpts.network = this._config.network;

    const SandboxClass = await loadCodewireSandboxClass(this._config.sandboxClass);
    const sandbox = await SandboxClass.create(createOpts);

    try {
      if (workdir !== "/workspace" && typeof sandbox.files?.makeDir === "function") {
        await sandbox.files.makeDir(workdir, { parents: true });
      }
      if (req.setupFiles && typeof req.setupFiles === "object") {
        const entries = Object.entries(req.setupFiles).map(([path, data]) => {
          const resolved = resolveSandboxPath(
            workdir,
            path,
            this._config.restrictToWorkingDirectory,
          );
          const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
          if (!(bytes instanceof Uint8Array)) {
            throw new TypeError(`setupFiles[${JSON.stringify(path)}] must be string or Uint8Array`);
          }
          if (bytes.byteLength > this._config.maxFileBytes) {
            throw new RangeError(
              `setupFiles[${JSON.stringify(path)}] exceeds maxFileBytes (${this._config.maxFileBytes})`,
            );
          }
          return [resolved, bytes];
        });
        if (entries.length > 0) {
          await sandbox.files.writeMany(entries);
        }
      }
    } catch (setupErr) {
      // Partial-init cleanup: destroy the newly created sandbox so no VM leaks.
      try {
        await sandbox.delete();
      } catch (cleanupErr) {
        if (!isNotFoundError(cleanupErr)) {
          // Preserve original setup failure as primary error.
        }
      } finally {
        closeSandboxHandle(sandbox);
      }
      throw setupErr;
    }

    return new CodewireSandboxInstance(sandbox, {
      workingDirectory: workdir,
      maxOutputBytes: this._config.maxOutputBytes,
      maxFileBytes: this._config.maxFileBytes,
      portAccess: this._config.portAccess,
      restrictToWorkingDirectory: this._config.restrictToWorkingDirectory,
      waitTimeout: this._config.waitTimeout,
    });
  }

  /** Reattach to an existing Codewire sandbox by ID, starting it if currently stopped. */
  async resume(sandboxId) {
    if (typeof sandboxId !== "string" || sandboxId.trim() === "" || sandboxId.includes("\0")) {
      throw new RangeError(`Invalid sandboxId: ${JSON.stringify(sandboxId)}`);
    }
    const SandboxClass = await loadCodewireSandboxClass(this._config.sandboxClass);
    const sandbox = await SandboxClass.get(sandboxId.trim(), this._clientOptions());
    try {
      await ensureSandboxRunning(sandbox, this._config.waitTimeout);
    } catch (err) {
      closeSandboxHandle(sandbox);
      throw err;
    }

    return new CodewireSandboxInstance(sandbox, {
      workingDirectory: this._config.workingDirectory,
      maxOutputBytes: this._config.maxOutputBytes,
      maxFileBytes: this._config.maxFileBytes,
      portAccess: this._config.portAccess,
      restrictToWorkingDirectory: this._config.restrictToWorkingDirectory,
      waitTimeout: this._config.waitTimeout,
    });
  }
}

/**
 * Create a VibeKit-compatible Codewire sandbox provider for use with `.withSandbox(...)`.
 */
export function createCodewireProvider(config = {}, env = process.env) {
  return new CodewireSandboxProvider(config, env);
}
