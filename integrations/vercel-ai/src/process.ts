/**
 * `Experimental_SandboxProcess` implementation backed by a durable Codewire
 * `CommandHandle` (background session).
 */
import {
  CodewireSandboxError,
  OutputLimitExceededError,
  createAbortError,
  isNotFoundError,
} from "./errors.ts";
import { DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_POLL_INTERVAL_MS } from "./security.ts";
import type {
  CodewireCommandHandleLike,
  Experimental_SandboxProcess,
  OutputOverflowPolicy,
  SandboxRunResult,
} from "./types.ts";

const textDecoder = new TextDecoder("utf-8", { fatal: false });

function isTerminalState(state: string): boolean {
  return (
    state === "exited" ||
    state === "stopped" ||
    state === "failed" ||
    state === "interrupted"
  );
}

export interface CodewireSandboxProcessOptions {
  readonly enableStdin?: boolean;
  readonly pollIntervalMs?: number;
  readonly maxOutputBytes?: number;
  readonly outputOverflow?: OutputOverflowPolicy;
  readonly abortSignal?: AbortSignal;
  readonly onExit?: () => void;
}

export class CodewireSandboxProcess implements Experimental_SandboxProcess {
  readonly id: string;
  readonly stdout: ReadableStream<Uint8Array>;
  readonly stderr: ReadableStream<Uint8Array>;
  readonly stdin: WritableStream<Uint8Array> | null;
  readonly exited: Promise<number>;
  readonly exitCode: Promise<number>;

  private readonly handle: CodewireCommandHandleLike;
  private readonly pollIntervalMs: number;
  private readonly maxOutputBytes: number;
  private readonly outputOverflow: OutputOverflowPolicy;
  private readonly onExit?: () => void;
  private readonly abortSignal?: AbortSignal;
  private readonly onAbortListener?: () => void;

  private stdoutController: ReadableStreamDefaultController<Uint8Array> | null = null;
  private stderrController: ReadableStreamDefaultController<Uint8Array> | null = null;
  private stdoutClosed = false;
  private stderrClosed = false;
  private stdoutChunks: Uint8Array[] = [];
  private stderrChunks: Uint8Array[] = [];
  private totalBytes = 0;
  private cursor = 0n;
  private terminated = false;
  private killRequested = false;
  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private resolveExited!: (code: number) => void;
  private rejectExited!: (error: unknown) => void;

  constructor(handle: CodewireCommandHandleLike, options: CodewireSandboxProcessOptions = {}) {
    this.handle = handle;
    this.id = handle.sessionId;
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.maxOutputBytes = options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    this.outputOverflow = options.outputOverflow ?? "throw";
    this.onExit = options.onExit;
    this.abortSignal = options.abortSignal;

    this.exited = new Promise<number>((resolve, reject) => {
      this.resolveExited = resolve;
      this.rejectExited = reject;
    });
    // Prevent Node from treating an unobserved rejection as fatal if a caller
    // only consumes stdout/stderr streams and never awaits `exited` directly.
    this.exited.catch(() => {});
    this.exitCode = this.exited;

    this.stdout = new ReadableStream<Uint8Array>({
      start: (controller) => {
        this.stdoutController = controller;
      },
      cancel: () => {
        this.stdoutClosed = true;
      },
    });

    this.stderr = new ReadableStream<Uint8Array>({
      start: (controller) => {
        this.stderrController = controller;
      },
      cancel: () => {
        this.stderrClosed = true;
      },
    });

    if (options.enableStdin) {
      this.stdin = new WritableStream<Uint8Array>({
        write: async (chunk) => {
          if (this.terminated) {
            throw new CodewireSandboxError(
              `Cannot write to stdin of exited process ${this.id}`,
              "PROCESS_EXITED",
            );
          }
          if (!(chunk instanceof Uint8Array)) {
            throw new CodewireSandboxError(
              "stdin chunk must be a Uint8Array",
              "INVALID_ARGUMENT",
            );
          }
          if (chunk.byteLength === 0) {
            return;
          }
          await this.handle.sendStdin(chunk);
        },
      });
    } else {
      this.stdin = null;
    }

    if (this.abortSignal) {
      this.onAbortListener = () => {
        void this.kill().catch(() => {});
      };
      if (this.abortSignal.aborted) {
        this.onAbortListener();
      } else {
        this.abortSignal.addEventListener("abort", this.onAbortListener, { once: true });
      }
    }

    void this.pollLoop();
  }

  async wait(options?: {
    timeoutMs?: number;
    abortSignal?: AbortSignal;
  }): Promise<SandboxRunResult> {
    const waiters: Array<Promise<number>> = [this.exited];
    let timeoutHandle: ReturnType<typeof setTimeout> | null = null;
    let onAbort: (() => void) | null = null;

    if (options?.timeoutMs !== undefined) {
      if (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0) {
        throw new CodewireSandboxError(
          "wait timeoutMs must be a positive number",
          "INVALID_ARGUMENT",
        );
      }
      waiters.push(
        new Promise<never>((_, reject) => {
          timeoutHandle = setTimeout(() => {
            reject(
              new CodewireSandboxError(
                `Process ${this.id} did not finish within ${options.timeoutMs}ms`,
                "TIMEOUT",
              ),
            );
          }, options.timeoutMs);
        }),
      );
    }

    if (options?.abortSignal) {
      if (options.abortSignal.aborted) {
        throw createAbortError(options.abortSignal);
      }
      waiters.push(
        new Promise<never>((_, reject) => {
          onAbort = () => reject(createAbortError(options.abortSignal));
          options.abortSignal!.addEventListener("abort", onAbort, { once: true });
        }),
      );
    }

    try {
      const exitCode = await Promise.race(waiters);
      return {
        exitCode,
        stdout: concatDecoded(this.stdoutChunks),
        stderr: concatDecoded(this.stderrChunks),
      };
    } finally {
      if (timeoutHandle !== null) {
        clearTimeout(timeoutHandle);
      }
      if (onAbort !== null && options?.abortSignal) {
        options.abortSignal.removeEventListener("abort", onAbort);
      }
    }
  }

  async kill(_signal?: string): Promise<void> {
    if (this.terminated || this.killRequested) {
      return;
    }
    this.killRequested = true;
    try {
      await this.handle.kill();
    } catch (error) {
      if (!isNotFoundError(error)) {
        throw error;
      }
    }
  }

  private async pollLoop(): Promise<void> {
    try {
      while (!this.terminated) {
        await this.drainOutput();
        if (this.terminated) return;

        const status = await this.handle.status();
        if (isTerminalState(status.state)) {
          await this.drainOutput();
          if (this.terminated) return;
          const exitCode = status.exitCode ?? (status.state === "exited" ? 0 : 1);
          this.finishSuccess(exitCode);
          return;
        }

        await new Promise<void>((resolve) => {
          this.pollTimer = setTimeout(() => {
            this.pollTimer = null;
            resolve();
          }, this.pollIntervalMs);
        });
      }
    } catch (error) {
      this.finishError(error);
    }
  }

  private async drainOutput(): Promise<void> {
    while (!this.terminated) {
      const page = await this.handle.readOutput({
        offset: this.cursor,
        allowHistoryGap: true,
      });

      for (const chunk of page.chunks) {
        const bytes =
          chunk.data instanceof Uint8Array
            ? chunk.data
            : new TextEncoder().encode(chunk.text);
        if (bytes.byteLength === 0) continue;

        const remaining = this.maxOutputBytes - this.totalBytes;
        if (bytes.byteLength > remaining) {
          if (this.outputOverflow === "truncate") {
            if (remaining > 0) {
              this.emitChunk(chunk.stream, bytes.subarray(0, remaining));
              this.totalBytes = this.maxOutputBytes;
            }
            continue;
          }

          const actualBytes = this.totalBytes + bytes.byteLength;
          if (remaining > 0) {
            this.emitChunk(chunk.stream, bytes.subarray(0, remaining));
          }
          const overflowError = new OutputLimitExceededError(
            `Spawned process ${this.id} output (${actualBytes} bytes) exceeded limit of ${this.maxOutputBytes} bytes`,
            {
              limitBytes: this.maxOutputBytes,
              actualBytes,
              truncatedStdout: concatDecoded(this.stdoutChunks),
              truncatedStderr: concatDecoded(this.stderrChunks),
            },
          );
          await this.kill().catch(() => {});
          this.finishError(overflowError);
          return;
        }

        this.totalBytes += bytes.byteLength;
        this.emitChunk(chunk.stream, bytes);
      }

      const advanced = page.nextOffset > this.cursor;
      this.cursor = page.nextOffset;
      if (!advanced || page.chunks.length === 0 || page.eof) {
        return;
      }
    }
  }

  private emitChunk(stream: string, bytes: Uint8Array): void {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    if (stream === "stderr") {
      this.stderrChunks.push(copy);
      if (!this.stderrClosed && this.stderrController) {
        try {
          this.stderrController.enqueue(copy);
        } catch {
          this.stderrClosed = true;
        }
      }
    } else {
      this.stdoutChunks.push(copy);
      if (!this.stdoutClosed && this.stdoutController) {
        try {
          this.stdoutController.enqueue(copy);
        } catch {
          this.stdoutClosed = true;
        }
      }
    }
  }

  private cleanup(): void {
    if (this.pollTimer !== null) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.abortSignal && this.onAbortListener) {
      this.abortSignal.removeEventListener("abort", this.onAbortListener);
    }
    this.onExit?.();
  }

  private finishSuccess(exitCode: number): void {
    if (this.terminated) return;
    this.terminated = true;
    this.cleanup();
    if (!this.stdoutClosed && this.stdoutController) {
      try {
        this.stdoutController.close();
      } catch {
        // Already closed or cancelled.
      }
      this.stdoutClosed = true;
    }
    if (!this.stderrClosed && this.stderrController) {
      try {
        this.stderrController.close();
      } catch {
        // Already closed or cancelled.
      }
      this.stderrClosed = true;
    }
    this.resolveExited(exitCode);
  }

  private finishError(error: unknown): void {
    if (this.terminated) return;
    this.terminated = true;
    this.cleanup();
    if (!this.stdoutClosed && this.stdoutController) {
      try {
        this.stdoutController.error(error);
      } catch {
        // Already closed or cancelled.
      }
      this.stdoutClosed = true;
    }
    if (!this.stderrClosed && this.stderrController) {
      try {
        this.stderrController.error(error);
      } catch {
        // Already closed or cancelled.
      }
      this.stderrClosed = true;
    }
    this.rejectExited(error);
  }
}

function concatDecoded(chunks: readonly Uint8Array[]): string {
  let length = 0;
  for (const chunk of chunks) {
    length += chunk.byteLength;
  }
  const merged = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return textDecoder.decode(merged);
}
