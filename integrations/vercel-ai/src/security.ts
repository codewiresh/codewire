/**
 * Security guards for path confinement, symlink rejection, POSIX argument
 * quoting, output/file byte capping, and input validation.
 */
import * as path from "node:path";
import {
  CodewireSandboxError,
  OutputLimitExceededError,
  PathTraversalError,
  isNotFoundError,
} from "./errors.ts";
import type { CodewireSandboxFilesLike } from "./types.ts";

export const DEFAULT_WORKING_DIRECTORY = "/workspace";
export const DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024; // 16 MiB
export const DEFAULT_POLL_INTERVAL_MS = 100;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

const CONTROL_CHARS_RE = /[\x00\r\n]/;

/** Normalize a POSIX absolute root directory (e.g. `"/workspace/"` -> `"/workspace"`). */
export function normalizeAbsoluteRoot(rootPath: string, field = "workingDirectory"): string {
  if (typeof rootPath !== "string" || rootPath.trim() === "") {
    throw new CodewireSandboxError(`${field} must be a non-empty string`, "INVALID_ARGUMENT");
  }
  if (CONTROL_CHARS_RE.test(rootPath)) {
    throw new PathTraversalError(`${field} contains forbidden control characters`, rootPath);
  }
  if (!rootPath.startsWith("/")) {
    throw new CodewireSandboxError(`${field} must be an absolute POSIX path`, "INVALID_ARGUMENT");
  }
  const normalized = path.posix.normalize(rootPath);
  if (normalized.length > 1 && normalized.endsWith("/")) {
    return normalized.slice(0, -1);
  }
  return normalized;
}

/** Return true if `candidate` equals `root` or lies strictly beneath `root`. */
export function isPathWithinRoot(root: string, candidate: string): boolean {
  if (root === "/") return candidate.startsWith("/");
  return candidate === root || candidate.startsWith(`${root}/`);
}

/**
 * Resolve `inputPath` against `workingDirectory` and verify it remains within
 * one of `allowedRoots`. Rejects NUL/control bytes, Windows backslashes used
 * for smuggling, and `..` traversal escaping the allowed roots.
 */
export function resolveSandboxPath(
  inputPath: string,
  workingDirectory: string,
  allowedRoots: readonly string[],
): string {
  if (typeof inputPath !== "string" || inputPath.trim() === "") {
    throw new PathTraversalError("Sandbox path must be a non-empty string", String(inputPath));
  }
  if (CONTROL_CHARS_RE.test(inputPath)) {
    throw new PathTraversalError("Sandbox path contains forbidden control characters", inputPath);
  }
  if (inputPath.includes("\\")) {
    throw new PathTraversalError("Sandbox path must use POSIX forward slashes", inputPath);
  }

  const base = normalizeAbsoluteRoot(workingDirectory, "workingDirectory");
  const joined = inputPath.startsWith("/") ? inputPath : path.posix.join(base, inputPath);
  const resolved = path.posix.normalize(joined);
  const cleaned = resolved.length > 1 && resolved.endsWith("/") ? resolved.slice(0, -1) : resolved;

  if (allowedRoots.length === 0) {
    throw new CodewireSandboxError("allowedRoots must contain at least one root", "INVALID_CONFIG");
  }
  for (const root of allowedRoots) {
    if (isPathWithinRoot(root, cleaned)) {
      return cleaned;
    }
  }
  throw new PathTraversalError(
    `Path ${JSON.stringify(inputPath)} resolves to ${JSON.stringify(cleaned)}, outside allowed root(s) ${allowedRoots.join(", ")}`,
    inputPath,
  );
}

/**
 * Validate a single directory entry name returned from a remote sandbox so a
 * compromised VM cannot inject traversal segments into directory listings.
 */
export function validateSafeEntryName(name: string): string {
  if (
    typeof name !== "string" ||
    name.length === 0 ||
    name === "." ||
    name === ".." ||
    name.includes("/") ||
    name.includes("\\") ||
    CONTROL_CHARS_RE.test(name)
  ) {
    throw new PathTraversalError(
      `Unsafe remote directory entry name refused: ${JSON.stringify(name)}`,
      String(name),
    );
  }
  return name;
}

/**
 * Return the containment root matching `resolvedPath` (longest prefix wins).
 */
export function findOwningRoot(resolvedPath: string, allowedRoots: readonly string[]): string | null {
  let best: string | null = null;
  for (const root of allowedRoots) {
    if (isPathWithinRoot(root, resolvedPath)) {
      if (best === null || root.length > best.length) {
        best = root;
      }
    }
  }
  return best;
}

/**
 * Verify that neither `resolvedPath` nor any existing ancestor segment beneath
 * its confinement root is a symlink. Because `Sandbox.files.stat()` uses lstat
 * semantics (does not follow a final symlink), checking each path prefix from
 * the confinement root downwards blocks symlink-based root escapes on reads,
 * writes, and deletions.
 */
export async function assertNoSymlinkEscape(
  files: CodewireSandboxFilesLike,
  resolvedPath: string,
  allowedRoots: readonly string[],
  options: { readonly allowMissingTarget?: boolean } = {},
): Promise<void> {
  const owningRoot = findOwningRoot(resolvedPath, allowedRoots);
  if (owningRoot === null) {
    throw new PathTraversalError(
      `Path ${JSON.stringify(resolvedPath)} is outside allowed roots`,
      resolvedPath,
    );
  }
  if (resolvedPath === owningRoot) {
    return;
  }

  const rel = path.posix.relative(owningRoot, resolvedPath);
  if (rel === "" || rel === ".") return;
  const segments = rel.split("/").filter((s) => s.length > 0);
  let current = owningRoot;

  for (let i = 0; i < segments.length; i++) {
    current = current === "/" ? `/${segments[i]}` : `${current}/${segments[i]}`;
    const isTarget = i === segments.length - 1;
    try {
      const entry = await files.stat(current);
      if (entry.is_symlink) {
        throw new PathTraversalError(
          `Refusing symlink path component ${JSON.stringify(current)} while accessing ${JSON.stringify(resolvedPath)}`,
          resolvedPath,
        );
      }
      if (!isTarget && !entry.is_dir) {
        throw new CodewireSandboxError(
          `Parent path ${JSON.stringify(current)} is not a directory`,
          "ENOTDIR",
        );
      }
    } catch (error) {
      if (isNotFoundError(error)) {
        if (options.allowMissingTarget) {
          // For writes / makeDirectory, missing intermediate parents will be
          // created cleanly as real directories.
          return;
        }
        return;
      }
      throw error;
    }
  }
}

/**
 * Safely single-quote one argument for POSIX `/bin/sh` execution.
 * Refuses NUL bytes, which cannot be represented in POSIX argv.
 */
export function shellQuote(arg: string): string {
  if (typeof arg !== "string") {
    throw new CodewireSandboxError("shellQuote argument must be a string", "INVALID_ARGUMENT");
  }
  if (arg.includes("\x00")) {
    throw new CodewireSandboxError("Command argument contains forbidden NUL byte", "INVALID_ARGUMENT");
  }
  if (arg.length === 0) {
    return "''";
  }
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(arg)) {
    return arg;
  }
  return `'${arg.replaceAll("'", "'\\''")}'`;
}

/** Join an argv array into a safely POSIX-quoted shell command string. */
export function shellJoin(argv: readonly string[]): string {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new CodewireSandboxError("argv must be a non-empty string array", "INVALID_ARGUMENT");
  }
  return argv.map(shellQuote).join(" ");
}

/** Validate and normalize a command specification for Codewire `commands.run`. */
export function normalizeCommandInput(
  command: string | readonly string[],
  args?: readonly string[],
): string | string[] {
  if (typeof command === "string") {
    if (command.trim() === "") {
      throw new CodewireSandboxError("command must be a non-empty string", "INVALID_ARGUMENT");
    }
    if (command.includes("\x00")) {
      throw new CodewireSandboxError("command contains forbidden NUL byte", "INVALID_ARGUMENT");
    }
    if (args !== undefined) {
      if (!Array.isArray(args)) {
        throw new CodewireSandboxError("args must be an array of strings", "INVALID_ARGUMENT");
      }
      for (const arg of args) {
        if (typeof arg !== "string" || arg.includes("\x00")) {
          throw new CodewireSandboxError(
            "command arguments must be strings without NUL bytes",
            "INVALID_ARGUMENT",
          );
        }
      }
      return [command, ...args];
    }
    return command;
  }

  if (!Array.isArray(command) || command.length === 0) {
    throw new CodewireSandboxError(
      "command must be a non-empty string or string array",
      "INVALID_ARGUMENT",
    );
  }
  if (args !== undefined && args.length > 0) {
    throw new CodewireSandboxError(
      "pass either a command array or command string + args, not both",
      "INVALID_ARGUMENT",
    );
  }
  const out: string[] = [];
  for (let i = 0; i < command.length; i++) {
    const part = command[i];
    if (typeof part !== "string" || (i === 0 && part.trim() === "") || part.includes("\x00")) {
      throw new CodewireSandboxError(
        "command argv elements must be valid strings without NUL bytes",
        "INVALID_ARGUMENT",
      );
    }
    out.push(part);
  }
  return out;
}

/** Validate an environment variable map before forwarding it to a sandbox. */
export function validateEnvMap(
  env?: Readonly<Record<string, string>>,
): Record<string, string> | undefined {
  if (env === undefined) return undefined;
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (
      key.length === 0 ||
      key.includes("=") ||
      CONTROL_CHARS_RE.test(key)
    ) {
      throw new CodewireSandboxError(
        `Invalid environment variable name: ${JSON.stringify(key)}`,
        "INVALID_ARGUMENT",
      );
    }
    if (typeof value !== "string" || value.includes("\x00")) {
      throw new CodewireSandboxError(
        `Invalid environment variable value for ${JSON.stringify(key)}`,
        "INVALID_ARGUMENT",
      );
    }
    out[key] = value;
  }
  return out;
}

/** Validate a TCP port number (integer in 1..65535). */
export function validatePort(port: number): number {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new CodewireSandboxError(
      `Port must be an integer between 1 and 65535, got ${String(port)}`,
      "INVALID_PORT",
    );
  }
  return port;
}

/** Validate and deduplicate a list of TCP ports while preserving order. */
export function validatePorts(ports: readonly number[]): number[] {
  const seen = new Set<number>();
  const out: number[] = [];
  for (const port of ports) {
    const valid = validatePort(port);
    if (!seen.has(valid)) {
      seen.add(valid);
      out.push(valid);
    }
  }
  return out;
}

/** Validate a positive integer byte/time limit. */
export function validatePositiveInt(value: number, field: string): number {
  if (!Number.isInteger(value) || value <= 0) {
    throw new CodewireSandboxError(
      `${field} must be a positive integer, got ${String(value)}`,
      "INVALID_ARGUMENT",
    );
  }
  return value;
}

/** Validate HTTP header names and values for port endpoints. */
export function validateHeaders(
  headers?: Readonly<Record<string, string>>,
): Record<string, string> {
  if (!headers) return {};
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(key)) {
      throw new CodewireSandboxError(
        `Invalid HTTP header name: ${JSON.stringify(key)}`,
        "INVALID_ARGUMENT",
      );
    }
    if (typeof value !== "string" || CONTROL_CHARS_RE.test(value)) {
      throw new CodewireSandboxError(
        `Invalid HTTP header value for ${JSON.stringify(key)}`,
        "INVALID_ARGUMENT",
      );
    }
    out[key] = value;
  }
  return out;
}

/** Truncate a string to at most `maxBytes` UTF-8 bytes without splitting code points. */
export function truncateUtf8(text: string, maxBytes: number): string {
  const encoded = textEncoder.encode(text);
  if (encoded.byteLength <= maxBytes) {
    return text;
  }
  let end = maxBytes;
  // Back up past any incomplete multi-byte UTF-8 continuation sequence.
  while (end > 0 && (encoded[end]! & 0xc0) === 0x80) {
    end -= 1;
  }
  // If we landed on a multi-byte lead byte whose sequence extends past maxBytes, drop it too.
  if (end > 0) {
    const lead = encoded[end - 1]!;
    let seqLen = 1;
    if ((lead & 0xe0) === 0xc0) seqLen = 2;
    else if ((lead & 0xf0) === 0xe0) seqLen = 3;
    else if ((lead & 0xf8) === 0xf0) seqLen = 4;
    if (end - 1 + seqLen > maxBytes) {
      end -= 1;
    }
  }
  return textDecoder.decode(encoded.subarray(0, end));
}

/**
 * Enforce `maxOutputBytes` across stdout and stderr combined.
 * Returns either original or truncated outputs, or throws `OutputLimitExceededError`.
 */
export function enforceOutputCap(
  stdout: string,
  stderr: string,
  maxOutputBytes: number,
  policy: "throw" | "truncate",
): { readonly stdout: string; readonly stderr: string } {
  const stdoutBytes = textEncoder.encode(stdout).byteLength;
  const stderrBytes = textEncoder.encode(stderr).byteLength;
  const totalBytes = stdoutBytes + stderrBytes;
  if (totalBytes <= maxOutputBytes) {
    return { stdout, stderr };
  }

  const cappedStdout = truncateUtf8(stdout, maxOutputBytes);
  const usedBytes = textEncoder.encode(cappedStdout).byteLength;
  const remaining = Math.max(0, maxOutputBytes - usedBytes);
  const cappedStderr = truncateUtf8(stderr, remaining);

  if (policy === "truncate") {
    return { stdout: cappedStdout, stderr: cappedStderr };
  }

  throw new OutputLimitExceededError(
    `Command output (${totalBytes} bytes) exceeded limit of ${maxOutputBytes} bytes`,
    {
      limitBytes: maxOutputBytes,
      actualBytes: totalBytes,
      truncatedStdout: cappedStdout,
      truncatedStderr: cappedStderr,
    },
  );
}

/**
 * Drain a Web `ReadableStream<Uint8Array>` into a single `Uint8Array`, aborting
 * immediately if the cumulative size exceeds `maxBytes` or `abortSignal` fires.
 */
export async function readStreamWithLimit(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
  abortSignal?: AbortSignal,
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  const onAbort = (): void => {
    void reader.cancel().catch(() => {});
  };
  abortSignal?.addEventListener("abort", onAbort, { once: true });

  try {
    while (true) {
      if (abortSignal?.aborted) {
        const err = new Error("Stream read aborted");
        err.name = "AbortError";
        throw err;
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) {
        throw new CodewireSandboxError(
          "ReadableStream yielded a non-Uint8Array chunk",
          "INVALID_STREAM_CHUNK",
        );
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new OutputLimitExceededError(
          `File content (${total} bytes) exceeded maximum allowed size of ${maxBytes} bytes`,
          { limitBytes: maxBytes, actualBytes: total },
        );
      }
      chunks.push(value);
    }
  } finally {
    abortSignal?.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

/** Apply 1-based inclusive `startLine` / `endLine` slicing to UTF-8 text. */
export function sliceTextLines(
  text: string,
  startLine?: number,
  endLine?: number,
): string {
  if (startLine === undefined && endLine === undefined) {
    return text;
  }
  const start = startLine ?? 1;
  if (!Number.isInteger(start) || start < 1) {
    throw new CodewireSandboxError(
      `startLine must be an integer >= 1, got ${String(startLine)}`,
      "INVALID_ARGUMENT",
    );
  }
  if (endLine !== undefined && (!Number.isInteger(endLine) || endLine < start)) {
    throw new CodewireSandboxError(
      `endLine must be an integer >= startLine (${start}), got ${String(endLine)}`,
      "INVALID_ARGUMENT",
    );
  }
  const lines = text.split("\n");
  const fromIdx = start - 1;
  const toIdx = endLine !== undefined ? endLine : lines.length;
  return lines.slice(fromIdx, toIdx).join("\n");
}
