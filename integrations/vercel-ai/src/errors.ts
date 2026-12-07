/** Typed errors and Codewire SDK error classification helpers. */

export class CodewireSandboxError extends Error {
  readonly code: string;

  constructor(message: string, code = "CODEWIRE_SANDBOX_ERROR", options?: { cause?: unknown }) {
    super(message, options);
    this.name = "CodewireSandboxError";
    this.code = code;
  }
}

export class PathTraversalError extends CodewireSandboxError {
  readonly requestedPath: string;

  constructor(message: string, requestedPath: string) {
    super(message, "PATH_TRAVERSAL");
    this.name = "PathTraversalError";
    this.requestedPath = requestedPath;
  }
}

export class OutputLimitExceededError extends CodewireSandboxError {
  readonly limitBytes: number;
  readonly actualBytes: number;
  readonly truncatedStdout: string;
  readonly truncatedStderr: string;

  constructor(
    message: string,
    details: {
      readonly limitBytes: number;
      readonly actualBytes: number;
      readonly truncatedStdout?: string;
      readonly truncatedStderr?: string;
    },
  ) {
    super(message, "OUTPUT_LIMIT_EXCEEDED");
    this.name = "OutputLimitExceededError";
    this.limitBytes = details.limitBytes;
    this.actualBytes = details.actualBytes;
    this.truncatedStdout = details.truncatedStdout ?? "";
    this.truncatedStderr = details.truncatedStderr ?? "";
  }
}

export class SandboxDestroyedError extends CodewireSandboxError {
  readonly sandboxId: string;

  constructor(sandboxId: string) {
    super(`Codewire sandbox session ${sandboxId} has been destroyed`, "SANDBOX_DESTROYED");
    this.name = "SandboxDestroyedError";
    this.sandboxId = sandboxId;
  }
}

export class SandboxInitRollbackError extends CodewireSandboxError {
  readonly rollbackError?: unknown;

  constructor(message: string, options: { cause: unknown; rollbackError?: unknown }) {
    super(message, "SANDBOX_INIT_FAILED", { cause: options.cause });
    this.name = "SandboxInitRollbackError";
    this.rollbackError = options.rollbackError;
  }
}

function asErrorRecord(error: unknown): Record<string, unknown> | null {
  if (typeof error === "object" && error !== null) {
    return error as Record<string, unknown>;
  }
  return null;
}

export function isNotFoundError(error: unknown): boolean {
  const rec = asErrorRecord(error);
  if (!rec) return false;
  if (rec.status === 404) return true;
  if (rec.reason === "FILE_NOT_FOUND" || rec.code === "ENOENT") return true;
  return rec.name === "NotFoundError";
}

export function isTimeoutError(error: unknown): boolean {
  const rec = asErrorRecord(error);
  if (!rec) return false;
  if (rec.status === 504 || rec.reason === "TIMEOUT") return true;
  return rec.name === "TimeoutError";
}

export function isPermissionDeniedError(error: unknown): boolean {
  const rec = asErrorRecord(error);
  if (!rec) return false;
  if (rec.status === 403 || rec.code === "EACCES" || rec.code === "EPERM") return true;
  return rec.name === "PermissionDeniedError";
}

export function createAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) {
    return reason;
  }
  const message = typeof reason === "string" && reason.length > 0 ? reason : "Operation aborted";
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw createAbortError(signal);
  }
}
