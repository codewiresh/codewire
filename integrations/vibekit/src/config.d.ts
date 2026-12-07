import type { SandboxClientLike, SandboxResources } from "@codewire/sdk";

export type VibeKitAgentType = "claude" | "codex" | "gemini" | "opencode" | (string & {});

export interface CodewireVibeKitConfig {
  /** Default container image reference (overridable per agentType via `agentImages`). */
  image?: string;
  /** Default Codewire preset slug (mutually exclusive with `presetId`). */
  preset?: string;
  /** Default Codewire preset ID (mutually exclusive with `preset`). */
  presetId?: string;
  /** Hosted Codewire disk snapshot ID to boot from. */
  snapshot?: string;
  /** Per-agent container image overrides (e.g. `{ claude: "...", codex: "..." }`). */
  agentImages?: Partial<Record<VibeKitAgentType, string>>;
  /** Per-agent Codewire preset slug overrides. */
  agentPresets?: Partial<Record<VibeKitAgentType, string>>;
  /** Default working directory inside the sandbox (defaults to `"/workspace"`). */
  workingDirectory?: string;
  /** Sandbox lifetime TTL in seconds. */
  timeout?: number;
  /** Maximum readiness wait time in milliseconds. */
  waitTimeout?: number;
  /** Organization network policy name (e.g. `"open"` or `"locked"`). */
  networkPolicy?: string;
  isolationTier?: string;
  visibility?: string;
  profile?: string;
  network?: string;
  /** Default port access level passed to `sandbox.ports.url(port)` (e.g. `"public"` or `"private"`). */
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
  /** Maximum combined UTF-8 bytes returned by `commands.run()` (defaults to 10 MiB). */
  maxOutputBytes?: number;
  /** Maximum bytes permitted for `readFile()` and `writeFile()` (defaults to 64 MiB). */
  maxFileBytes?: number;
  /** When true, refuse `readFile()` / `writeFile()` paths outside `workingDirectory`. */
  restrictToWorkingDirectory?: boolean;
}

export interface ResolvedVibeKitConfig extends Readonly<CodewireVibeKitConfig> {
  readonly workingDirectory: string;
  readonly agentImages: Readonly<Partial<Record<VibeKitAgentType, string>>>;
  readonly agentPresets: Readonly<Partial<Record<VibeKitAgentType, string>>>;
  readonly env: Readonly<Record<string, string>>;
  readonly labels: Readonly<Record<string, string>>;
  readonly maxOutputBytes: number;
  readonly maxFileBytes: number;
  readonly restrictToWorkingDirectory: boolean;
}

export const DEFAULT_WORKING_DIRECTORY: "/workspace";
export const DEFAULT_MAX_OUTPUT_BYTES: number;
export const DEFAULT_MAX_FILE_BYTES: number;

export function resolveVibeKitConfig(
  config?: CodewireVibeKitConfig,
  env?: Record<string, string | undefined>,
): ResolvedVibeKitConfig;
