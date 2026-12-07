import type { FileEntry, FileRemoveOptions, Sandbox, SandboxSnapshot } from "@codewire/sdk";
import type { CodewireRivetProviderOptions, ResolvedRivetConfig } from "./config.js";

export interface RivetSandboxContext {
  actorId?: string;
  labels?: Record<string, string>;
  env?: Record<string, string>;
  [key: string]: unknown;
}

export interface RivetExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  timeout?: number;
  user?: string;
  stdin?: string | Uint8Array;
}

export interface RivetExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

export interface RivetSandboxHandle {
  readonly id: string;
  readonly sandboxId: string;
  readonly url: string;
  exec(command: string | readonly string[], options?: RivetExecOptions): Promise<RivetExecResult>;
  readFile(filePath: string): Promise<string>;
  writeFile(filePath: string, content: string | Uint8Array): Promise<void>;
  listFiles(dirPath?: string): Promise<FileEntry[]>;
  removeFile(targetPath: string, opts?: FileRemoveOptions): Promise<void>;
  getUrl(port?: number): Promise<string>;
  ensureServer(): Promise<void>;
  snapshot(name?: string): Promise<SandboxSnapshot>;
  destroy(): Promise<void>;
  close(): void;
}

export interface SandboxProvider {
  readonly name: string;
  create(context?: RivetSandboxContext): Promise<string>;
  connect(
    context: RivetSandboxContext | undefined,
    sandboxId: string,
  ): Promise<RivetSandboxHandle | undefined>;
  getUrl(sandboxId: string, port?: number): Promise<string>;
  ensureServer(sandboxId: string): Promise<void>;
  destroy(sandboxId: string): Promise<void>;
}

export class CodewireRivetSandbox implements RivetSandboxHandle {
  readonly id: string;
  readonly sandboxId: string;
  readonly url: string;
  get sandbox(): Sandbox;
  exec(command: string | readonly string[], options?: RivetExecOptions): Promise<RivetExecResult>;
  readFile(filePath: string): Promise<string>;
  writeFile(filePath: string, content: string | Uint8Array): Promise<void>;
  listFiles(dirPath?: string): Promise<FileEntry[]>;
  removeFile(targetPath: string, opts?: FileRemoveOptions): Promise<void>;
  getUrl(port?: number): Promise<string>;
  ensureServer(): Promise<void>;
  snapshot(name?: string): Promise<SandboxSnapshot>;
  destroy(): Promise<void>;
  close(): void;
}

export class CodewireRivetSandboxProvider implements SandboxProvider {
  readonly name: "codewire";
  constructor(
    options?: CodewireRivetProviderOptions,
    env?: Record<string, string | undefined>,
  );
  get config(): ResolvedRivetConfig;
  create(context?: RivetSandboxContext): Promise<string>;
  connect(
    context: RivetSandboxContext | undefined,
    sandboxId: string,
  ): Promise<CodewireRivetSandbox | undefined>;
  getUrl(sandboxId: string, port?: number): Promise<string>;
  ensureServer(sandboxId: string): Promise<void>;
  destroy(sandboxId: string): Promise<void>;
}

export function codewire(
  options?: CodewireRivetProviderOptions,
  env?: Record<string, string | undefined>,
): CodewireRivetSandboxProvider;

export function createCodewireRivetProvider(
  options?: CodewireRivetProviderOptions,
  env?: Record<string, string | undefined>,
): CodewireRivetSandboxProvider;
