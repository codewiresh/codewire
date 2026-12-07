import posixPath from "node:path/posix";

export const DEFAULT_AGENT_PORT = 2468;
export const DEFAULT_HEALTH_PATH = "/v1/health";
export const DEFAULT_WORKING_DIRECTORY = "/workspace";
export const DEFAULT_HEALTH_CHECK_TIMEOUT_MS = 30_000;
export const DEFAULT_HEALTH_CHECK_INTERVAL_MS = 250;
export const DEFAULT_MAX_OUTPUT_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024; // 64 MiB

function envStr(env, name) {
  const value = env?.[name];
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function envPositiveInt(env, name) {
  const raw = envStr(env, name);
  if (raw === undefined) return undefined;
  if (!/^\d+$/.test(raw)) {
    throw new RangeError(`${name} must be a positive integer, got ${JSON.stringify(raw)}`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new RangeError(`${name} must be a positive integer, got ${JSON.stringify(raw)}`);
  }
  return parsed;
}

export function validatePositiveInt(value, fieldName) {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0) {
    throw new RangeError(`${fieldName} must be a positive integer, got ${String(value)}`);
  }
  return value;
}

export function validatePositiveNumber(value, fieldName) {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new RangeError(`${fieldName} must be a positive number, got ${String(value)}`);
  }
  return value;
}

export function validatePort(port) {
  if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError(`port must be an integer between 1 and 65535, got ${String(port)}`);
  }
  return port;
}

export function validateWorkingDirectory(dir) {
  if (typeof dir !== "string" || dir.trim() === "") {
    throw new TypeError("workingDirectory must be a non-empty string");
  }
  if (dir.includes("\0")) {
    throw new RangeError("workingDirectory must not contain NUL bytes");
  }
  if (!posixPath.isAbsolute(dir)) {
    throw new RangeError(`workingDirectory must be an absolute POSIX path, got ${JSON.stringify(dir)}`);
  }
  const normalized = posixPath.normalize(dir);
  return normalized.length > 1 && normalized.endsWith("/") ? normalized.slice(0, -1) : normalized;
}

export function validateAgentCommand(command) {
  if (!Array.isArray(command) || command.length === 0) {
    throw new RangeError("agentCommand must be a non-empty array of strings");
  }
  if (typeof command[0] !== "string" || command[0].trim() === "") {
    throw new RangeError("agentCommand[0] must be a non-empty executable name");
  }
  for (const part of command) {
    if (typeof part !== "string" || part.includes("\0")) {
      throw new RangeError("agentCommand arguments must be strings without NUL bytes");
    }
  }
  return Object.freeze([...command]);
}

export function validateHealthPath(healthPath) {
  if (typeof healthPath !== "string" || !healthPath.startsWith("/") || healthPath.includes("\0")) {
    throw new RangeError(`healthPath must start with '/', got ${JSON.stringify(healthPath)}`);
  }
  return healthPath;
}

export function buildDefaultAgentCommand(port) {
  const validPort = validatePort(port);
  return Object.freeze([
    "sandbox-agent",
    "server",
    "--no-token",
    "--host",
    "0.0.0.0",
    "--port",
    String(validPort),
  ]);
}

/**
 * Resolve and validate Codewire provider configuration for Rivet sandbox-agent.
 */
export function resolveRivetConfig(options = {}, env = process.env) {
  const image = options.image ?? envStr(env, "CODEWIRE_RIVET_IMAGE");
  const preset = options.preset ?? envStr(env, "CODEWIRE_RIVET_PRESET");
  const presetId = options.presetId ?? envStr(env, "CODEWIRE_RIVET_PRESET_ID");
  if (preset !== undefined && presetId !== undefined) {
    throw new RangeError("Set either preset or presetId, not both");
  }

  const snapshot = options.snapshot ?? envStr(env, "CODEWIRE_RIVET_SNAPSHOT");
  const workingDirectory = validateWorkingDirectory(
    options.workingDirectory ?? envStr(env, "CODEWIRE_RIVET_WORKDIR") ?? DEFAULT_WORKING_DIRECTORY,
  );
  const agentPort = validatePort(
    options.agentPort ?? envPositiveInt(env, "CODEWIRE_RIVET_AGENT_PORT") ?? DEFAULT_AGENT_PORT,
  );
  const agentCommand =
    options.agentCommand !== undefined
      ? validateAgentCommand(options.agentCommand)
      : buildDefaultAgentCommand(agentPort);
  const healthPath = validateHealthPath(
    options.healthPath ?? envStr(env, "CODEWIRE_RIVET_HEALTH_PATH") ?? DEFAULT_HEALTH_PATH,
  );

  const timeout =
    options.timeout !== undefined
      ? validatePositiveInt(options.timeout, "timeout")
      : envPositiveInt(env, "CODEWIRE_RIVET_TIMEOUT");
  const waitTimeout =
    options.waitTimeout !== undefined
      ? validatePositiveInt(options.waitTimeout, "waitTimeout")
      : envPositiveInt(env, "CODEWIRE_RIVET_WAIT_TIMEOUT");
  const healthCheckTimeoutMs =
    options.healthCheckTimeoutMs !== undefined
      ? validatePositiveInt(options.healthCheckTimeoutMs, "healthCheckTimeoutMs")
      : (envPositiveInt(env, "CODEWIRE_RIVET_HEALTH_TIMEOUT_MS") ??
          DEFAULT_HEALTH_CHECK_TIMEOUT_MS);
  const healthCheckIntervalMs =
    options.healthCheckIntervalMs !== undefined
      ? validatePositiveInt(options.healthCheckIntervalMs, "healthCheckIntervalMs")
      : DEFAULT_HEALTH_CHECK_INTERVAL_MS;
  const maxOutputBytes =
    options.maxOutputBytes !== undefined
      ? validatePositiveInt(options.maxOutputBytes, "maxOutputBytes")
      : (envPositiveInt(env, "CODEWIRE_RIVET_MAX_OUTPUT_BYTES") ?? DEFAULT_MAX_OUTPUT_BYTES);
  const maxFileBytes =
    options.maxFileBytes !== undefined
      ? validatePositiveInt(options.maxFileBytes, "maxFileBytes")
      : (envPositiveInt(env, "CODEWIRE_RIVET_MAX_FILE_BYTES") ?? DEFAULT_MAX_FILE_BYTES);

  return Object.freeze({
    image,
    preset,
    presetId,
    snapshot,
    workingDirectory,
    agentPort,
    agentCommand,
    healthPath,
    waitForHealth: options.waitForHealth !== false,
    healthCheckTimeoutMs,
    healthCheckIntervalMs,
    timeout,
    waitTimeout,
    networkPolicy: options.networkPolicy ?? envStr(env, "CODEWIRE_RIVET_NETWORK_POLICY"),
    isolationTier: options.isolationTier ?? envStr(env, "CODEWIRE_RIVET_ISOLATION_TIER"),
    visibility: options.visibility ?? envStr(env, "CODEWIRE_RIVET_VISIBILITY"),
    profile: options.profile ?? envStr(env, "CODEWIRE_RIVET_PROFILE"),
    network: options.network ?? envStr(env, "CODEWIRE_RIVET_NETWORK"),
    portAccess: options.portAccess ?? envStr(env, "CODEWIRE_RIVET_PORT_ACCESS"),
    env: options.env ? { ...options.env } : {},
    labels: options.labels ? { ...options.labels } : {},
    resources: options.resources ? { ...options.resources } : undefined,
    apiKey: options.apiKey,
    organizationId: options.organizationId,
    apiUrl: options.apiUrl,
    client: options.client,
    sandboxClass: options.sandboxClass,
    fetch: options.fetch,
    maxOutputBytes,
    maxFileBytes,
    restrictToWorkingDirectory: Boolean(options.restrictToWorkingDirectory),
  });
}
