/**
 * Factory functions for creating, wrapping, and reconnecting Codewire network
 * sandbox sessions for Vercel AI SDK `HarnessAgent` and sandbox tools.
 */
import {
  CodewireSandboxError,
  SandboxInitRollbackError,
  throwIfAborted,
} from "./errors.ts";
import { loadDefaultSandboxFactory } from "./sdk-loader.ts";
import {
  DEFAULT_WORKING_DIRECTORY,
  normalizeAbsoluteRoot,
  validateEnvMap,
  validatePorts,
  validatePositiveInt,
} from "./security.ts";
import { CodewireNetworkSandboxSession } from "./session.ts";
import type {
  CodewireConnectSandboxSessionOptions,
  CodewireNetworkSandboxSessionOptions,
  CodewireSandboxCreateOptionsLike,
  CodewireSandboxLike,
  CodewireSandboxSessionWrapOptions,
  HarnessV1SandboxTemplate,
} from "./types.ts";

const RUNTIME_IMAGE_MAP: Readonly<Record<string, string>> = Object.freeze({
  node24: "node:24-slim",
  node22: "node:22-slim",
  node20: "node:20-slim",
  "python3.13": "python:3.13-slim",
  "python3.12": "python:3.12-slim",
  "python3.11": "python:3.11-slim",
  python: "python:3.12-slim",
  ubuntu: "ubuntu:24.04",
});

/** Resolve a shorthand runtime alias (such as `"node24"`) to a container image. */
export function resolveRuntimeImage(runtime: string): string {
  const trimmed = runtime.trim();
  if (trimmed === "") {
    throw new CodewireSandboxError("runtime must be a non-empty string", "INVALID_ARGUMENT");
  }
  return RUNTIME_IMAGE_MAP[trimmed.toLowerCase()] ?? trimmed;
}

/**
 * Wrap an existing `@codewire/sdk` `Sandbox` instance in a
 * `CodewireNetworkSandboxSession` (mirrors `@ai-sdk/sandbox-vercel`'s
 * `createVercelNetworkSandboxSessionFromNativeSandbox`).
 */
export function createCodewireNetworkSandboxSessionFromSandbox(
  sandbox: CodewireSandboxLike,
  options: CodewireSandboxSessionWrapOptions = {},
): CodewireNetworkSandboxSession {
  return new CodewireNetworkSandboxSession(sandbox, options);
}

/**
 * Create a new Codewire sandbox and return a `HarnessV1NetworkSandboxSession`
 * ready for `HarnessAgent.createSession({ sandboxSession })` or
 * `generateText({ experimental_sandbox: sandboxSession.restricted() })`.
 *
 * If port exposure, template provisioning, or `onBootstrap` fails after the
 * remote Codewire VM has been created, the sandbox is automatically destroyed
 * and its SDK transport closed before rethrowing the initialization error.
 */
export async function createCodewireNetworkSandboxSession(
  options: CodewireNetworkSandboxSessionOptions = {},
): Promise<CodewireNetworkSandboxSession> {
  throwIfAborted(options.abortSignal);

  const template = options.template;
  const workingDirectory = normalizeAbsoluteRoot(
    options.workingDirectory ?? template?.workingDirectory ?? DEFAULT_WORKING_DIRECTORY,
    "workingDirectory",
  );
  const initialPorts = validatePorts([
    ...(template?.ports ?? []),
    ...(options.ports ?? []),
  ]);
  const mergedEnv = validateEnvMap({
    ...(template?.env ?? {}),
    ...(options.env ?? {}),
  });

  if (options.timeout !== undefined) {
    validatePositiveInt(options.timeout, "timeout");
  }
  if (options.waitTimeout !== undefined) {
    validatePositiveInt(options.waitTimeout, "waitTimeout");
  }

  const image =
    options.image ??
    template?.image ??
    (options.runtime !== undefined ? resolveRuntimeImage(options.runtime) : undefined);
  const snapshot = options.snapshot ?? template?.snapshot;

  const labels: Record<string, string> = {
    "codewire.integration": "vercel-ai-sdk",
    ...(template?.id ? { "ai-sdk.template": template.id } : {}),
    ...(options.labels ?? {}),
  };

  const createOpts: CodewireSandboxCreateOptionsLike = {
    workingDirectory,
    labels,
    wait: options.wait ?? true,
  };
  if (image !== undefined) createOpts.image = image;
  if (options.preset !== undefined) createOpts.preset = options.preset;
  if (options.presetId !== undefined) createOpts.presetId = options.presetId;
  if (snapshot !== undefined) createOpts.snapshot = snapshot;
  if (options.name !== undefined) createOpts.name = options.name;
  if (mergedEnv !== undefined && Object.keys(mergedEnv).length > 0) {
    createOpts.env = mergedEnv;
  }
  if (options.timeout !== undefined) createOpts.timeout = options.timeout;
  if (options.resources !== undefined) createOpts.resources = options.resources;
  if (options.networkPolicy !== undefined) createOpts.networkPolicy = options.networkPolicy;
  if (options.isolationTier !== undefined) createOpts.isolationTier = options.isolationTier;
  if (options.visibility !== undefined) createOpts.visibility = options.visibility;
  if (options.network !== undefined) createOpts.network = options.network;
  if (options.profile !== undefined) createOpts.profile = options.profile;
  if (options.confirmPersonalCredentials !== undefined) {
    createOpts.confirmPersonalCredentials = options.confirmPersonalCredentials;
  }
  if (options.waitTimeout !== undefined) createOpts.waitTimeout = options.waitTimeout;
  if (options.apiKey !== undefined) createOpts.apiKey = options.apiKey;
  if (options.jwtToken !== undefined) createOpts.jwtToken = options.jwtToken;
  if (options.organizationId !== undefined) createOpts.organizationId = options.organizationId;
  if (options.apiUrl !== undefined) createOpts.apiUrl = options.apiUrl;
  if (options.requestTimeout !== undefined) createOpts.requestTimeout = options.requestTimeout;
  if (options.client !== undefined) createOpts.client = options.client;

  const factory = options.sandboxFactory ?? (await loadDefaultSandboxFactory());
  throwIfAborted(options.abortSignal);

  const sandbox = await factory.create(createOpts);
  const session = new CodewireNetworkSandboxSession(sandbox, {
    workingDirectory,
    allowedRoots: options.allowedRoots,
    rejectSymlinks: options.rejectSymlinks,
    maxOutputBytes: options.maxOutputBytes,
    outputOverflow: options.outputOverflow,
    maxFileBytes: options.maxFileBytes,
    pollIntervalMs: options.pollIntervalMs,
    portAccess: options.portAccess,
    portHeaders: options.portHeaders,
    description: options.description,
    ownsSandbox: options.ownsSandbox ?? true,
  });

  try {
    throwIfAborted(options.abortSignal);

    if (initialPorts.length > 0) {
      await session.setPorts(initialPorts, {
        access: options.portAccess,
        abortSignal: options.abortSignal,
      });
    }

    if (template) {
      await applySandboxTemplate(session, template, options.abortSignal);
    }

    if (options.onBootstrap) {
      throwIfAborted(options.abortSignal);
      await options.onBootstrap(session);
    }

    throwIfAborted(options.abortSignal);
    return session;
  } catch (initError) {
    let rollbackError: unknown;
    try {
      await session.destroy();
    } catch (cleanupErr) {
      rollbackError = cleanupErr;
    }
    if (rollbackError !== undefined) {
      throw new SandboxInitRollbackError(
        `Codewire sandbox initialization failed and rollback cleanup also failed: ${formatErrorMessage(initError)}`,
        { cause: initError, rollbackError },
      );
    }
    throw initError;
  }
}

/**
 * Reconnect to an existing Codewire sandbox by ID and wrap it as a
 * `CodewireNetworkSandboxSession`.
 */
export async function connectCodewireNetworkSandboxSession(
  sandboxId: string,
  options: CodewireConnectSandboxSessionOptions = {},
): Promise<CodewireNetworkSandboxSession> {
  if (typeof sandboxId !== "string" || sandboxId.trim() === "") {
    throw new CodewireSandboxError("sandboxId must be a non-empty string", "INVALID_ARGUMENT");
  }
  throwIfAborted(options.abortSignal);

  const factory = options.sandboxFactory ?? (await loadDefaultSandboxFactory());
  if (typeof factory.get !== "function") {
    throw new CodewireSandboxError(
      "Configured sandboxFactory does not implement get(id, opts)",
      "UNSUPPORTED_OPERATION",
    );
  }

  const getOpts: Record<string, unknown> = {};
  if (options.apiKey !== undefined) getOpts.apiKey = options.apiKey;
  if (options.jwtToken !== undefined) getOpts.jwtToken = options.jwtToken;
  if (options.organizationId !== undefined) getOpts.organizationId = options.organizationId;
  if (options.apiUrl !== undefined) getOpts.apiUrl = options.apiUrl;
  if (options.requestTimeout !== undefined) getOpts.requestTimeout = options.requestTimeout;
  if (options.client !== undefined) getOpts.client = options.client;

  const sandbox = await factory.get(sandboxId, getOpts);
  try {
    const existingPorts = await sandbox.ports.list();
    const discoveredPorts = existingPorts.map((p) => p.port);

    const session = new CodewireNetworkSandboxSession(sandbox, {
      ...options,
      initialPorts: options.initialPorts ?? discoveredPorts,
    });

    if (options.ports && options.ports.length > 0) {
      await session.setPorts(options.ports, {
        access: options.portAccess,
        abortSignal: options.abortSignal,
      });
    }

    return session;
  } catch (error) {
    sandbox.close?.();
    throw error;
  }
}

async function applySandboxTemplate(
  session: CodewireNetworkSandboxSession,
  template: HarnessV1SandboxTemplate,
  abortSignal?: AbortSignal,
): Promise<void> {
  if (template.files) {
    const entries: Array<readonly [string, string | Uint8Array]> = Array.isArray(template.files)
      ? template.files.map((item) => [item.path, item.content] as const)
      : Object.entries(template.files);

    for (const [filePath, content] of entries) {
      throwIfAborted(abortSignal);
      if (typeof content === "string") {
        await session.writeTextFile({ path: filePath, content, abortSignal });
      } else {
        await session.writeBinaryFile({ path: filePath, content, abortSignal });
      }
    }
  }

  const commands = [
    ...(template.setupCommands ?? []),
    ...(template.commands ?? []),
  ];
  for (const command of commands) {
    throwIfAborted(abortSignal);
    const result = await session.run({ command, abortSignal });
    if (result.exitCode !== 0) {
      throw new CodewireSandboxError(
        `Sandbox template bootstrap command failed with exit code ${result.exitCode}: ${result.stderr || result.stdout}`,
        "TEMPLATE_BOOTSTRAP_FAILED",
      );
    }
  }

  if (template.prepare) {
    throwIfAborted(abortSignal);
    await template.prepare(session);
  }
  if (template.onBootstrap) {
    throwIfAborted(abortSignal);
    await template.onBootstrap(session);
  }
}

function formatErrorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}
