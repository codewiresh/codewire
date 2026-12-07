import type { CommandHandle, Sandbox, SandboxResources, SandboxSnapshot } from "@codewire/sdk";
import type {
  CodewireVibeKitConfig,
  ResolvedVibeKitConfig,
  VibeKitAgentType,
} from "./config.js";

export interface SandboxCommandOptions {
  /** Command timeout in milliseconds (VibeKit convention). */
  timeoutMs?: number;
  /** Command timeout in seconds (alternative to `timeoutMs`). */
  timeout?: number;
  /** Run as a durable background session and return immediately. */
  background?: boolean;
  /** Working directory inside the sandbox. */
  cwd?: string;
  /** Extra environment variables for this command. */
  env?: Record<string, string>;
  /** Optional username to execute as (`su -s /bin/sh <user> -c ...`). */
  user?: string;
  /** Optional standard input delivered to the command. */
  stdin?: string | Uint8Array;
  /** Streaming stdout callback. */
  onStdout?: (data: string) => void;
  /** Streaming stderr callback. */
  onStderr?: (data: string) => void;
}

export interface SandboxCommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  truncated?: boolean;
  sessionId?: string;
  handle?: CommandHandle;
}

export interface SandboxCommands {
  run(
    command: string | readonly string[],
    options?: SandboxCommandOptions,
  ): Promise<SandboxCommandResult>;
}

export interface SandboxInstance {
  readonly sandboxId: string;
  readonly id: string;
  readonly commands: SandboxCommands;
  exec(
    command: string | readonly string[],
    options?: SandboxCommandOptions,
  ): Promise<SandboxCommandResult>;
  readFile(filePath: string): Promise<string>;
  writeFile(filePath: string, content: string | Uint8Array): Promise<void>;
  getHost(port: number): Promise<string>;
  pause(): Promise<void>;
  kill(): Promise<void>;
  destroy(): Promise<void>;
}

export interface SandboxCreateOptions {
  envs?: Record<string, string>;
  agentType?: VibeKitAgentType;
  workingDirectory?: string;
  image?: string;
  preset?: string;
  presetId?: string;
  snapshot?: string;
  timeout?: number;
  waitTimeout?: number;
  labels?: Record<string, string>;
  resources?: SandboxResources;
  networkPolicy?: string;
  setupFiles?: Record<string, string | Uint8Array>;
}

export interface SandboxProvider {
  readonly type: string;
  create(
    envs?: Record<string, string>,
    agentType?: VibeKitAgentType,
    workingDirectory?: string,
  ): Promise<SandboxInstance>;
  create(options: SandboxCreateOptions): Promise<SandboxInstance>;
  resume(sandboxId: string): Promise<SandboxInstance>;
}

export class CodewireSandboxInstance implements SandboxInstance {
  readonly sandboxId: string;
  readonly id: string;
  readonly commands: SandboxCommands;
  get sandbox(): Sandbox;
  get workingDirectory(): string;
  exec(
    command: string | readonly string[],
    options?: SandboxCommandOptions,
  ): Promise<SandboxCommandResult>;
  readFile(filePath: string): Promise<string>;
  writeFile(filePath: string, content: string | Uint8Array): Promise<void>;
  getHost(port: number): Promise<string>;
  pause(): Promise<void>;
  kill(): Promise<void>;
  destroy(): Promise<void>;
  snapshot(name?: string): Promise<SandboxSnapshot>;
}

export class CodewireSandboxProvider implements SandboxProvider {
  readonly type: "codewire";
  constructor(
    config?: CodewireVibeKitConfig,
    env?: Record<string, string | undefined>,
  );
  get config(): ResolvedVibeKitConfig;
  create(
    envs?: Record<string, string>,
    agentType?: VibeKitAgentType,
    workingDirectory?: string,
  ): Promise<CodewireSandboxInstance>;
  create(options: SandboxCreateOptions): Promise<CodewireSandboxInstance>;
  resume(sandboxId: string): Promise<CodewireSandboxInstance>;
}

export function createCodewireProvider(
  config?: CodewireVibeKitConfig,
  env?: Record<string, string | undefined>,
): CodewireSandboxProvider;
