import { fromProtoExecResult, toProtoExecRequest } from "./convert.js";
import type { ExecClient } from "./transport.js";
import { mapConnectError, type ExecRequest, type ExecResult } from "./types.js";

/**
 * Cloudflare's origin proxy aborts silent unary HTTP responses after 100s with
 * HTTP 524. Route exec calls whose timeout exceeds 60s over `StreamExec` (where
 * the server flushes headers immediately and emits silence keepalives) so
 * long-running commands never hit the unary proxy timeout.
 */
export const UNARY_EXEC_MAX_TIMEOUT_SECONDS = 60;

/**
 * Give server-enforced unary Exec timeouts a 5s transport buffer so the
 * server's structured DEADLINE_EXCEEDED arrives before the client cancels the
 * HTTP call.
 */
export const SERVER_TIMEOUT_BUFFER_MS = 5_000;

/** Default server-side Exec timeout (600s) when the caller omits timeout. */
export const DEFAULT_EXEC_TIMEOUT_MS = 600_000;

const textDecoder = new TextDecoder();

export function shouldStreamExec(timeoutSeconds: number | undefined): boolean {
  return (
    timeoutSeconds !== undefined &&
    timeoutSeconds > UNARY_EXEC_MAX_TIMEOUT_SECONDS
  );
}

export function concatUtf8Chunks(chunks: readonly Uint8Array[]): string {
  if (chunks.length === 0) return "";
  if (chunks.length === 1) return textDecoder.decode(chunks[0]);
  let total = 0;
  for (const chunk of chunks) total += chunk.byteLength;
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return textDecoder.decode(merged);
}

export interface StreamExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutSeconds?: number;
  onStdout?: (chunk: string) => void;
  onStderr?: (chunk: string) => void;
  user?: string;
}

export async function runStreamExec(
  client: ExecClient,
  orgId: string,
  environmentId: string,
  command: readonly string[],
  options: StreamExecOptions = {},
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const stdoutChunks: Uint8Array[] = [];
  const stderrChunks: Uint8Array[] = [];
  let exitCode = 0;
  const timeout =
    options.timeoutSeconds !== undefined && options.timeoutSeconds > 0
      ? {
          seconds: BigInt(Math.trunc(options.timeoutSeconds)),
          nanos: Math.round(
            (options.timeoutSeconds - Math.trunc(options.timeoutSeconds)) * 1e9,
          ),
        }
      : undefined;
  const callOptions =
    options.timeoutSeconds !== undefined
      ? {
          timeoutMs:
            Math.ceil(options.timeoutSeconds * 1000) + SERVER_TIMEOUT_BUFFER_MS,
        }
      : undefined;

  for await (const response of client.streamExec(
    {
      orgId,
      environmentId,
      command: [...command],
      workingDir: options.cwd ?? "",
      env: options.env ? { ...options.env } : {},
      user: options.user ?? "",
      timeout,
    },
    callOptions,
  )) {
    if (response.event.case === "stdout") {
      if (response.event.value.byteLength > 0) {
        stdoutChunks.push(response.event.value);
        options.onStdout?.(textDecoder.decode(response.event.value));
      }
    } else if (response.event.case === "stderr") {
      if (response.event.value.byteLength > 0) {
        stderrChunks.push(response.event.value);
        options.onStderr?.(textDecoder.decode(response.event.value));
      }
    } else if (response.event.case === "exitCode") {
      exitCode = response.event.value;
    }
    // Empty events (`event.case === undefined`) are server silence keepalives.
  }

  return {
    exitCode,
    stdout: concatUtf8Chunks(stdoutChunks),
    stderr: concatUtf8Chunks(stderrChunks),
  };
}

/**
 * Execute a command on an environment, automatically using `StreamExec` when
 * the requested timeout exceeds the unary proxy safety ceiling.
 */
export async function execEnvironment(
  client: ExecClient,
  orgId: string,
  environmentId: string,
  request: ExecRequest,
): Promise<ExecResult> {
  try {
    if (shouldStreamExec(request.timeout)) {
      const streamed = await runStreamExec(
        client,
        orgId,
        environmentId,
        request.command ?? [],
        {
          cwd: request.working_dir,
          env: request.env,
          timeoutSeconds: request.timeout,
          user: request.user,
        },
      );
      return {
        exit_code: streamed.exitCode,
        stdout: streamed.stdout,
        stderr: streamed.stderr,
      };
    }

    const callOptions =
      request.timeout !== undefined && request.timeout > 0
        ? { timeoutMs: Math.ceil(request.timeout * 1000) + SERVER_TIMEOUT_BUFFER_MS }
        : { timeoutMs: DEFAULT_EXEC_TIMEOUT_MS + SERVER_TIMEOUT_BUFFER_MS };
    return fromProtoExecResult(
      await client.exec(
        toProtoExecRequest(orgId, environmentId, request),
        callOptions,
      ),
    );
  } catch (error) {
    throw mapConnectError(error);
  }
}
