import posixPath from "node:path/posix";

export const DEFAULT_WORKING_DIRECTORY = "/workspace";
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

/**
 * Resolve and validate Codewire provider configuration for VibeKit.
 */
export function resolveVibeKitConfig(config = {}, env = process.env) {
  const image = config.image ?? envStr(env, "CODEWIRE_VIBEKIT_IMAGE");
  const preset = config.preset ?? envStr(env, "CODEWIRE_VIBEKIT_PRESET");
  const presetId = config.presetId ?? envStr(env, "CODEWIRE_VIBEKIT_PRESET_ID");
  if (preset !== undefined && presetId !== undefined) {
    throw new RangeError("Set either preset or presetId, not both");
  }

  const snapshot = config.snapshot ?? envStr(env, "CODEWIRE_VIBEKIT_SNAPSHOT");
  const workingDirectory = validateWorkingDirectory(
    config.workingDirectory ?? envStr(env, "CODEWIRE_VIBEKIT_WORKDIR") ?? DEFAULT_WORKING_DIRECTORY,
  );
  const timeout =
    config.timeout !== undefined
      ? validatePositiveInt(config.timeout, "timeout")
      : envPositiveInt(env, "CODEWIRE_VIBEKIT_TIMEOUT");
  const waitTimeout =
    config.waitTimeout !== undefined
      ? validatePositiveInt(config.waitTimeout, "waitTimeout")
      : envPositiveInt(env, "CODEWIRE_VIBEKIT_WAIT_TIMEOUT");
  const maxOutputBytes =
    config.maxOutputBytes !== undefined
      ? validatePositiveInt(config.maxOutputBytes, "maxOutputBytes")
      : (envPositiveInt(env, "CODEWIRE_VIBEKIT_MAX_OUTPUT_BYTES") ?? DEFAULT_MAX_OUTPUT_BYTES);
  const maxFileBytes =
    config.maxFileBytes !== undefined
      ? validatePositiveInt(config.maxFileBytes, "maxFileBytes")
      : (envPositiveInt(env, "CODEWIRE_VIBEKIT_MAX_FILE_BYTES") ?? DEFAULT_MAX_FILE_BYTES);

  const agentImages = config.agentImages ? { ...config.agentImages } : {};
  const agentPresets = config.agentPresets ? { ...config.agentPresets } : {};

  return Object.freeze({
    image,
    preset,
    presetId,
    snapshot,
    agentImages,
    agentPresets,
    workingDirectory,
    timeout,
    waitTimeout,
    networkPolicy: config.networkPolicy ?? envStr(env, "CODEWIRE_VIBEKIT_NETWORK_POLICY"),
    isolationTier: config.isolationTier ?? envStr(env, "CODEWIRE_VIBEKIT_ISOLATION_TIER"),
    visibility: config.visibility ?? envStr(env, "CODEWIRE_VIBEKIT_VISIBILITY"),
    profile: config.profile ?? envStr(env, "CODEWIRE_VIBEKIT_PROFILE"),
    network: config.network ?? envStr(env, "CODEWIRE_VIBEKIT_NETWORK"),
    portAccess: config.portAccess ?? envStr(env, "CODEWIRE_VIBEKIT_PORT_ACCESS"),
    env: config.env ? { ...config.env } : {},
    labels: config.labels ? { ...config.labels } : {},
    resources: config.resources ? { ...config.resources } : undefined,
    apiKey: config.apiKey,
    organizationId: config.organizationId,
    apiUrl: config.apiUrl,
    client: config.client,
    sandboxClass: config.sandboxClass,
    maxOutputBytes,
    maxFileBytes,
    restrictToWorkingDirectory: Boolean(config.restrictToWorkingDirectory),
  });
}
