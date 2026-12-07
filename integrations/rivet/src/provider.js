import posixPath from "node:path/posix";
import {
  resolveRivetConfig,
  validatePort,
  validatePositiveNumber,
} from "./config.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

const PROVIDER_LABEL_KEY = "rivet.provider";
const PROVIDER_LABEL_VALUE = "codewire";
const ACTIVE_SESSION_STATES = new Set(["starting", "running"]);
const TERMINAL_GONE_STATES = new Set(["destroying", "destroyed", "deleting", "deleted", "terminated"]);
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

function isGoneState(state) {
  return typeof state === "string" && TERMINAL_GONE_STATES.has(state.toLowerCase());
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

async function ensureSandboxRunning(sandbox, waitTimeoutMs) {
  const timeoutMs = waitTimeoutMs ?? DEFAULT_STATE_WAIT_TIMEOUT_MS;
  const waitOpts = waitTimeoutMs !== undefined ? { timeout: waitTimeoutMs } : undefined;
  const deadline = Date.now() + timeoutMs;

  if (isStopping(sandbox) && typeof sandbox.refresh === "function") {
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

function isTimeoutError(err) {
  if (!err || typeof err !== "object") return false;
  return err.status === 504 || err.name === "TimeoutError" || err.reason === "TIMEOUT";
}

function isPermissionError(err) {
  if (!err || typeof err !== "object") return false;
  return err.status === 403 || err.name === "PermissionDeniedError";
}

function closeSandboxHandle(sandbox) {
  if (sandbox && typeof sandbox.close === "function") {
    sandbox.close();
  }
}

function validateSandboxId(sandboxId) {
  if (typeof sandboxId !== "string" || sandboxId.trim() === "" || sandboxId.includes("\0")) {
    throw new RangeError(`Invalid sandboxId: ${JSON.stringify(sandboxId)}`);
  }
  return sandboxId.trim();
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
    if (command.trim() === "" || command.includes("\0")) {
      throw new RangeError("command must be a non-empty string without NUL bytes");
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

function joinHealthUrl(baseUrl, healthPath) {
  const cleanBase = baseUrl.endsWith("/") ? baseUrl.slice(0, -1) : baseUrl;
  return `${cleanBase}${healthPath}`;
}

async function waitForHealthEndpoint(baseUrl, config) {
  if (!config.waitForHealth) return;
  const fetchImpl = config.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("globalThis.fetch is unavailable; provide options.fetch or set waitForHealth: false");
  }
  const healthUrl = joinHealthUrl(baseUrl, config.healthPath);
  const deadline = Date.now() + config.healthCheckTimeoutMs;
  let lastReason = "no response";

  while (Date.now() <= deadline) {
    try {
      const response = await fetchImpl(healthUrl, { method: "GET" });
      if (response && response.ok) {
        return;
      }
      lastReason = `HTTP ${response?.status ?? "unknown"}`;
    } catch (err) {
      lastReason = err instanceof Error ? err.message : String(err);
    }
    if (Date.now() + config.healthCheckIntervalMs > deadline) {
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, config.healthCheckIntervalMs));
  }

  const timeoutErr = new Error(
    `sandbox-agent server at ${healthUrl} did not become healthy within ${config.healthCheckTimeoutMs}ms (${lastReason})`,
  );
  timeoutErr.name = "TimeoutError";
  throw timeoutErr;
}

function matchesAgentSession(session, agentCommand) {
  if (!session || !ACTIVE_SESSION_STATES.has(String(session.state ?? "").toLowerCase())) {
    return false;
  }
  const cmd = Array.isArray(session.command) ? session.command : [];
  if (cmd.length === 0) return false;
  return cmd[0] === agentCommand[0];
}

async function loadCodewireSandboxClass(explicitClass) {
  if (explicitClass) return explicitClass;
  const sdk = await import("@codewire/sdk");
  return sdk.Sandbox;
}

/**
 * Connected sandbox handle returned by `CodewireRivetSandboxProvider.connect(context, id)`.
 */
export class CodewireRivetSandbox {
  constructor(sandbox, url, provider) {
    this._sandbox = sandbox;
    this._provider = provider;
    this._config = provider.config;
    this._closed = false;

    this.id = String(sandbox.id);
    this.sandboxId = this.id;
    this.url = url;
  }

  /** Underlying `@codewire/sdk` `Sandbox` handle. */
  get sandbox() {
    return this._sandbox;
  }

  /** Execute a command inside the sandbox with bounded output and safe user handling. */
  async exec(command, options = {}) {
    if (this._closed) {
      throw new Error(`Codewire sandbox handle ${this.id} is closed`);
    }
    const effectiveCmd = normalizeCommand(command, options.user);
    const cwd =
      options.cwd !== undefined
        ? resolveSandboxPath(
            this._config.workingDirectory,
            options.cwd,
            this._config.restrictToWorkingDirectory,
          )
        : this._config.workingDirectory;

    let timeoutSeconds;
    if (options.timeoutMs !== undefined) {
      timeoutSeconds = validatePositiveNumber(options.timeoutMs, "timeoutMs") / 1000;
    } else if (options.timeout !== undefined) {
      timeoutSeconds = validatePositiveNumber(options.timeout, "timeout");
    }

    try {
      const result = await this._sandbox.commands.run(effectiveCmd, {
        cwd,
        env: options.env ? { ...options.env } : undefined,
        timeout: timeoutSeconds,
        stdin: options.stdin,
      });
      const capped = capOutputPair(result.stdout ?? "", result.stderr ?? "", this._config.maxOutputBytes);
      return {
        exitCode: result.exitCode,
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

  /** Read a UTF-8 file from the sandbox, refusing remote symlinks, directories, and oversized files. */
  async readFile(filePath) {
    if (this._closed) {
      throw new Error(`Codewire sandbox handle ${this.id} is closed`);
    }
    const resolved = resolveSandboxPath(
      this._config.workingDirectory,
      filePath,
      this._config.restrictToWorkingDirectory,
    );
    const entry = await this._sandbox.files.stat(resolved);
    if (entry?.is_symlink) {
      throw new Error(`Refusing to read remote symlink: ${resolved}`);
    }
    if (entry?.is_dir) {
      throw new Error(`Cannot read directory as file: ${resolved}`);
    }
    if (typeof entry?.size === "number" && entry.size > this._config.maxFileBytes) {
      throw new RangeError(
        `Remote file ${resolved} (${entry.size} bytes) exceeds maxFileBytes (${this._config.maxFileBytes})`,
      );
    }
    const bytes = await this._sandbox.files.readBytes(resolved);
    if (bytes.byteLength > this._config.maxFileBytes) {
      throw new RangeError(
        `Remote file ${resolved} (${bytes.byteLength} bytes) exceeds maxFileBytes (${this._config.maxFileBytes})`,
      );
    }
    return textDecoder.decode(bytes);
  }

  /** Write UTF-8 text or bytes to the sandbox, refusing directory overwrites and oversized writes. */
  async writeFile(filePath, content) {
    if (this._closed) {
      throw new Error(`Codewire sandbox handle ${this.id} is closed`);
    }
    const resolved = resolveSandboxPath(
      this._config.workingDirectory,
      filePath,
      this._config.restrictToWorkingDirectory,
    );
    const payload = typeof content === "string" ? textEncoder.encode(content) : content;
    if (!(payload instanceof Uint8Array)) {
      throw new TypeError("content must be a string or Uint8Array");
    }
    if (payload.byteLength > this._config.maxFileBytes) {
      throw new RangeError(
        `File ${resolved} (${payload.byteLength} bytes) exceeds maxFileBytes (${this._config.maxFileBytes})`,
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

  /** List entries inside a directory in the sandbox. */
  async listFiles(dirPath = this._config.workingDirectory) {
    if (this._closed) {
      throw new Error(`Codewire sandbox handle ${this.id} is closed`);
    }
    const resolved = resolveSandboxPath(
      this._config.workingDirectory,
      dirPath,
      this._config.restrictToWorkingDirectory,
    );
    return this._sandbox.files.list(resolved);
  }

  /** Remove a file or directory inside the sandbox. */
  async removeFile(targetPath, opts) {
    if (this._closed) {
      throw new Error(`Codewire sandbox handle ${this.id} is closed`);
    }
    const resolved = resolveSandboxPath(
      this._config.workingDirectory,
      targetPath,
      this._config.restrictToWorkingDirectory,
    );
    await this._sandbox.files.remove(resolved, opts);
  }

  /** Resolve a preview URL for `port` (defaults to `agentPort`). */
  async getUrl(port = this._config.agentPort) {
    if (this._closed) {
      throw new Error(`Codewire sandbox handle ${this.id} is closed`);
    }
    const validPort = validatePort(port);
    const opts = this._config.portAccess ? { access: this._config.portAccess } : undefined;
    return this._sandbox.ports.url(validPort, opts);
  }

  /** Ensure the `sandbox-agent` HTTP daemon is running inside this sandbox. */
  async ensureServer() {
    if (this._closed) {
      throw new Error(`Codewire sandbox handle ${this.id} is closed`);
    }
    await this._provider._ensureServerOnSandbox(this._sandbox);
  }

  /** Capture a Codewire hosted disk snapshot of this sandbox. */
  async snapshot(name) {
    if (this._closed) {
      throw new Error(`Codewire sandbox handle ${this.id} is closed`);
    }
    return this._sandbox.snapshot(name);
  }

  /** Delete the sandbox idempotently and close its transport handle. */
  async destroy() {
    if (this._closed) return;
    this._closed = true;
    try {
      try {
        await this._sandbox.delete();
      } catch (err) {
        if (!isNotFoundError(err)) throw err;
      }
    } finally {
      closeSandboxHandle(this._sandbox);
    }
  }

  /** Close the local SDK transport handle without deleting the remote sandbox. */
  close() {
    if (this._closed) return;
    this._closed = true;
    closeSandboxHandle(this._sandbox);
  }
}

/**
 * Stateless Rivet `SandboxProvider` implementation backed by `@codewire/sdk`.
 *
 * Designed to be shared safely across all Rivet Actors: each Actor stores its
 * returned `sandboxId` in its own state, while every provider call cleans up
 * temporary SDK transport handles automatically.
 */
export class CodewireRivetSandboxProvider {
  constructor(options = {}, env = process.env) {
    this.name = "codewire";
    this._config = resolveRivetConfig(options, env);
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

  async _launchAndVerifyAgentServer(sandbox) {
    const portOpts = this._config.portAccess ? { access: this._config.portAccess } : undefined;
    const url = await sandbox.ports.url(this._config.agentPort, portOpts);
    await sandbox.commands.run([...this._config.agentCommand], {
      cwd: this._config.workingDirectory,
      env: Object.keys(this._config.env).length > 0 ? { ...this._config.env } : undefined,
      background: true,
    });
    await waitForHealthEndpoint(url, this._config);
    return url;
  }

  async _ensureServerOnSandbox(sandbox) {
    await ensureSandboxRunning(sandbox, this._config.waitTimeout);

    const sessions =
      typeof sandbox.commands?.list === "function" ? await sandbox.commands.list() : [];
    const running = sessions.some((session) =>
      matchesAgentSession(session, this._config.agentCommand),
    );
    if (running) {
      const portOpts = this._config.portAccess ? { access: this._config.portAccess } : undefined;
      const url = await sandbox.ports.url(this._config.agentPort, portOpts);
      await waitForHealthEndpoint(url, this._config);
      return;
    }

    await this._launchAndVerifyAgentServer(sandbox);
  }

  /**
   * Provision a new Codewire sandbox, start `sandbox-agent`, verify health,
   * and return the sandbox ID. Cleans up the sandbox if any setup step fails.
   */
  async create(context) {
    const labels = {
      ...this._config.labels,
      [PROVIDER_LABEL_KEY]: PROVIDER_LABEL_VALUE,
    };
    if (context?.actorId !== undefined && String(context.actorId).trim() !== "") {
      labels["rivet.actor_id"] = String(context.actorId).trim();
    }
    if (context?.labels && typeof context.labels === "object") {
      Object.assign(labels, context.labels);
    }

    const env = { ...this._config.env, ...(context?.env ?? {}) };
    const createOpts = {
      ...this._clientOptions(),
      workingDirectory: this._config.workingDirectory,
      labels,
    };
    if (this._config.image !== undefined) createOpts.image = this._config.image;
    if (this._config.preset !== undefined) createOpts.preset = this._config.preset;
    if (this._config.presetId !== undefined) createOpts.presetId = this._config.presetId;
    if (this._config.snapshot !== undefined) createOpts.snapshot = this._config.snapshot;
    if (Object.keys(env).length > 0) createOpts.env = env;
    if (this._config.timeout !== undefined) createOpts.timeout = this._config.timeout;
    if (this._config.waitTimeout !== undefined) createOpts.waitTimeout = this._config.waitTimeout;
    if (this._config.resources !== undefined) createOpts.resources = this._config.resources;
    if (this._config.networkPolicy !== undefined) createOpts.networkPolicy = this._config.networkPolicy;
    if (this._config.isolationTier !== undefined) createOpts.isolationTier = this._config.isolationTier;
    if (this._config.visibility !== undefined) createOpts.visibility = this._config.visibility;
    if (this._config.profile !== undefined) createOpts.profile = this._config.profile;
    if (this._config.network !== undefined) createOpts.network = this._config.network;

    const SandboxClass = await loadCodewireSandboxClass(this._config.sandboxClass);
    const sandbox = await SandboxClass.create(createOpts);
    const sandboxId = String(sandbox.id);

    try {
      await this._launchAndVerifyAgentServer(sandbox);
    } catch (setupErr) {
      // Partial-init cleanup: never leak a sandbox whose agent server failed to boot.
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

    closeSandboxHandle(sandbox);
    return sandboxId;
  }

  /** Resolve the preview URL for `sandboxId` (defaults to `agentPort`). */
  async getUrl(sandboxId, port = this._config.agentPort) {
    const sid = validateSandboxId(sandboxId);
    const validPort = validatePort(port);
    const SandboxClass = await loadCodewireSandboxClass(this._config.sandboxClass);
    const sandbox = await SandboxClass.get(sid, this._clientOptions());
    try {
      const portOpts = this._config.portAccess ? { access: this._config.portAccess } : undefined;
      return await sandbox.ports.url(validPort, portOpts);
    } finally {
      closeSandboxHandle(sandbox);
    }
  }

  /** Ensure the `sandbox-agent` daemon is running and healthy inside `sandboxId`. */
  async ensureServer(sandboxId) {
    const sid = validateSandboxId(sandboxId);
    const SandboxClass = await loadCodewireSandboxClass(this._config.sandboxClass);
    const sandbox = await SandboxClass.get(sid, this._clientOptions());
    try {
      await this._ensureServerOnSandbox(sandbox);
    } finally {
      closeSandboxHandle(sandbox);
    }
  }

  /**
   * Connect to an existing sandbox by ID. Returns `undefined` when the sandbox
   * no longer exists (404), matching Rivet's `@rivet-dev/sandbox-adapter` contract.
   */
  async connect(_context, sandboxId) {
    const sid = validateSandboxId(sandboxId);
    const SandboxClass = await loadCodewireSandboxClass(this._config.sandboxClass);
    let sandbox;
    try {
      sandbox = await SandboxClass.get(sid, this._clientOptions());
    } catch (err) {
      if (isNotFoundError(err)) return undefined;
      throw err;
    }

    if (isGoneState(sandbox.state)) {
      closeSandboxHandle(sandbox);
      return undefined;
    }

    try {
      const portOpts = this._config.portAccess ? { access: this._config.portAccess } : undefined;
      const url = await sandbox.ports.url(this._config.agentPort, portOpts);
      return new CodewireRivetSandbox(sandbox, url, this);
    } catch (err) {
      closeSandboxHandle(sandbox);
      if (isNotFoundError(err) || isDestroyingError(err)) return undefined;
      throw err;
    }
  }

  /** Delete `sandboxId` idempotently (ignores 404 and already-destroying states). */
  async destroy(sandboxId) {
    const sid = validateSandboxId(sandboxId);
    const SandboxClass = await loadCodewireSandboxClass(this._config.sandboxClass);
    let sandbox;
    try {
      sandbox = await SandboxClass.get(sid, this._clientOptions());
    } catch (err) {
      if (isNotFoundError(err)) return;
      throw err;
    }
    try {
      if (isGoneState(sandbox.state)) return;
      try {
        await sandbox.delete();
      } catch (err) {
        if (!isNotFoundError(err) && !isDestroyingError(err)) throw err;
      }
    } finally {
      closeSandboxHandle(sandbox);
    }
  }
}

/**
 * Ergonomic Rivet-style factory (`codewire(...)`), matching `e2b()`, `daytona()`, and `docker()`.
 */
export function codewire(options = {}, env = process.env) {
  return new CodewireRivetSandboxProvider(options, env);
}

export function createCodewireRivetProvider(options = {}, env = process.env) {
  return new CodewireRivetSandboxProvider(options, env);
}
