import type { SandboxClientLike, SandboxResources } from "@codewire/sdk";

export interface CodewireRivetProviderOptions {
  /** Container image reference (e.g. `"registry.example.com/team/workspace:1.0"`). */
  image?: string;
  /** Codewire preset slug (mutually exclusive with `presetId`). */
  preset?: string;
  /** Codewire preset ID (mutually exclusive with `preset`). */
  presetId?: string;
  /** Hosted Codewire disk snapshot ID to boot from. */
  snapshot?: string;
  /** Initial working directory inside the sandbox (defaults to `"/workspace"`). */
  workingDirectory?: string;
  /** Port where `sandbox-agent` listens inside the VM (defaults to `2468`). */
  agentPort?: number;
  /** Explicit argv array used to launch `sandbox-agent` (never shell-interpolated). */
  agentCommand?: readonly string[];
  /** HTTP health endpoint path checked when `waitForHealth` is enabled (defaults to `"/v1/health"`). */
  healthPath?: string;
  /** Poll the exposed `sandbox-agent` health endpoint after starting it (defaults to `true`). */
  waitForHealth?: boolean;
  /** Maximum milliseconds to wait for `healthPath` to return HTTP 2xx (defaults to `30000`). */
  healthCheckTimeoutMs?: number;
  /** Polling interval in milliseconds between health checks (defaults to `250`). */
  healthCheckIntervalMs?: number;
  /** Sandbox lifetime TTL in seconds. */
  timeout?: number;
  /** Maximum readiness wait time in milliseconds. */
  waitTimeout?: number;
  /** Organization network policy name. */
  networkPolicy?: string;
  isolationTier?: string;
  visibility?: string;
  profile?: string;
  network?: string;
  /** Port access level passed to `sandbox.ports.url()` (e.g. `"private"` or `"public"`). */
  portAccess?: string;
  /** Default environment variables merged into every created sandbox. */
  env?: Record<string, string>;
  /** Default labels merged into every created sandbox. */
  labels?: Record<string, string>;
  /** Compute and disk sizing passed to Codewire `Sandbox.create`. */
  resources?: SandboxResources;
  /** Codewire API key override (defaults to `CODEWIRE_API_KEY`). */
  apiKey?: string;
  /** Codewire organization ID override. */
  organizationId?: string;
  /** Codewire API base URL override. */
  apiUrl?: string;
  /** Shared `Codewire` client instance. */
  client?: SandboxClientLike;
  /** Test hook: inject a mock `@codewire/sdk` `Sandbox` class for offline tests. */
  sandboxClass?: unknown;
  /** Custom `fetch` implementation used for health checks (and injected in offline tests). */
  fetch?: typeof globalThis.fetch;
  /** Maximum combined UTF-8 bytes returned by `exec()` (defaults to 10 MiB). */
  maxOutputBytes?: number;
  /** Maximum bytes permitted for `readFile()` and `writeFile()` (defaults to 64 MiB). */
  maxFileBytes?: number;
  /** When true, refuse `readFile()` / `writeFile()` / `listFiles()` / `removeFile()` paths outside `workingDirectory`. */
  restrictToWorkingDirectory?: boolean;
}

export interface ResolvedRivetConfig extends Readonly<CodewireRivetProviderOptions> {
  readonly workingDirectory: string;
  readonly agentPort: number;
  readonly agentCommand: readonly string[];
  readonly healthPath: string;
  readonly waitForHealth: boolean;
  readonly healthCheckTimeoutMs: number;
  readonly healthCheckIntervalMs: number;
  readonly env: Readonly<Record<string, string>>;
  readonly labels: Readonly<Record<string, string>>;
  readonly maxOutputBytes: number;
  readonly maxFileBytes: number;
  readonly restrictToWorkingDirectory: boolean;
}

export const DEFAULT_AGENT_PORT: 2468;
export const DEFAULT_HEALTH_PATH: "/v1/health";
export const DEFAULT_WORKING_DIRECTORY: "/workspace";
export const DEFAULT_HEALTH_CHECK_TIMEOUT_MS: number;
export const DEFAULT_HEALTH_CHECK_INTERVAL_MS: number;
export const DEFAULT_MAX_OUTPUT_BYTES: number;
export const DEFAULT_MAX_FILE_BYTES: number;

export function buildDefaultAgentCommand(port: number): readonly string[];
export function resolveRivetConfig(
  options?: CodewireRivetProviderOptions,
  env?: Record<string, string | undefined>,
): ResolvedRivetConfig;
