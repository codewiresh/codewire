/**
 * Deterministic in-memory fake Codewire Sandbox transport for offline unit and
 * contract tests (zero network egress).
 */
import * as path from "node:path";
import type {
  CodewireCommandHandleLike,
  CodewireCommandResultLike,
  CodewireCommandRunOptionsLike,
  CodewireFileEntryLike,
  CodewirePortLike,
  CodewireSandboxCreateOptionsLike,
  CodewireSandboxFactoryLike,
  CodewireSandboxLike,
  CodewireSessionOutputChunkLike,
  CodewireSessionOutputPageLike,
  CodewireSessionStatusLike,
  CodewireSnapshotLike,
} from "../src/types.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

export class FakeCodewireError extends Error {
  readonly status: number;
  readonly reason: string;

  constructor(status: number, message: string, reason = "") {
    super(message);
    this.name = status === 404 ? "NotFoundError" : "CodewireError";
    this.status = status;
    this.reason = reason;
  }
}

interface FakeFsNode {
  kind: "file" | "dir" | "symlink";
  data?: Uint8Array;
  target?: string;
  reportedSize?: number;
}

export interface RecordedCommandCall {
  readonly cmd: string | readonly string[];
  readonly opts: CodewireCommandRunOptionsLike;
}

export class FakeCommandHandle implements CodewireCommandHandleLike {
  readonly sessionId: string;
  readonly command: readonly string[];
  readonly stdinReceived: Uint8Array[] = [];
  killed = false;

  private chunks: Array<{ stream: "stdout" | "stderr"; data: Uint8Array }> = [];
  private state: CodewireSessionStatusLike["state"] = "running";
  private exitCodeValue?: number;

  constructor(sessionId: string, command: readonly string[]) {
    this.sessionId = sessionId;
    this.command = command;
  }

  pushOutput(stream: "stdout" | "stderr", data: string | Uint8Array): void {
    const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
    this.chunks.push({ stream, data: bytes });
  }

  finish(exitCode = 0, state: CodewireSessionStatusLike["state"] = "exited"): void {
    this.exitCodeValue = exitCode;
    this.state = state;
  }

  async status(): Promise<CodewireSessionStatusLike> {
    return {
      sessionId: this.sessionId,
      state: this.state,
      exitCode: this.exitCodeValue,
    };
  }

  async sendStdin(data: string | Uint8Array): Promise<void> {
    const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
    this.stdinReceived.push(bytes);
  }

  async readOutput(opts?: {
    offset?: bigint | number;
    limit?: bigint | number;
    allowHistoryGap?: boolean;
  }): Promise<CodewireSessionOutputPageLike> {
    const startIdx = Number(opts?.offset ?? 0n);
    const slice = this.chunks.slice(startIdx);
    const out: CodewireSessionOutputChunkLike[] = slice.map((item, idx) => ({
      offset: BigInt(startIdx + idx),
      nextOffset: BigInt(startIdx + idx + 1),
      stream: item.stream,
      data: item.data,
      text: textDecoder.decode(item.data),
    }));
    const nextOffset = BigInt(this.chunks.length);
    return {
      chunks: out,
      nextOffset,
      eof: this.state !== "running" && this.state !== "starting",
      retainedStartOffset: 0n,
      historyGap: false,
    };
  }

  async kill(): Promise<void> {
    this.killed = true;
    if (this.state === "running" || this.state === "starting") {
      this.state = "stopped";
      this.exitCodeValue = 137;
    }
  }

  async wait(): Promise<CodewireCommandResultLike> {
    const stdout = this.chunks
      .filter((c) => c.stream === "stdout")
      .map((c) => textDecoder.decode(c.data))
      .join("");
    const stderr = this.chunks
      .filter((c) => c.stream === "stderr")
      .map((c) => textDecoder.decode(c.data))
      .join("");
    return {
      exitCode: this.exitCodeValue ?? 0,
      stdout,
      stderr,
    };
  }
}

export interface FakeSandboxBehavior {
  onRun?: (
    cmd: string | readonly string[],
    opts: CodewireCommandRunOptionsLike,
    sandbox: FakeCodewireSandbox,
  ) => Promise<CodewireCommandResultLike> | CodewireCommandResultLike;
  onSpawn?: (
    cmd: string | readonly string[],
    opts: CodewireCommandRunOptionsLike,
    handle: FakeCommandHandle,
  ) => void;
  failExposePort?: number;
  failDelete?: Error;
  deleteNotFound?: boolean;
}

export class FakeCodewireSandbox implements CodewireSandboxLike {
  readonly id: string;
  readonly commandCalls: RecordedCommandCall[] = [];
  readonly spawnedHandles: FakeCommandHandle[] = [];
  readonly snapshots: CodewireSnapshotLike[] = [];
  readonly extendedTimeouts: number[] = [];
  stopped = false;
  deleted = false;
  closed = false;

  private readonly nodes = new Map<string, FakeFsNode>();
  private readonly injectedListings = new Map<string, CodewireFileEntryLike[]>();
  private readonly portRecords = new Map<number, CodewirePortLike>();
  private readonly behavior: FakeSandboxBehavior;
  private nextPortId = 1;
  private nextSessionId = 1;

  readonly commands: CodewireSandboxLike["commands"];
  readonly files: CodewireSandboxLike["files"];
  readonly ports: CodewireSandboxLike["ports"];

  constructor(id = "sbx_test_001", behavior: FakeSandboxBehavior = {}) {
    this.id = id;
    this.behavior = behavior;
    this.nodes.set("/", { kind: "dir" });
    this.nodes.set("/workspace", { kind: "dir" });

    this.commands = {
      run: (async (
        cmd: string | readonly string[],
        opts: CodewireCommandRunOptionsLike = {},
      ): Promise<CodewireCommandResultLike | CodewireCommandHandleLike> => {
        this.commandCalls.push({ cmd, opts });
        if (opts.background) {
          const argv = typeof cmd === "string" ? ["/bin/sh", "-c", cmd] : [...cmd];
          const handle = new FakeCommandHandle(`sess_${this.nextSessionId++}`, argv);
          this.spawnedHandles.push(handle);
          if (this.behavior.onSpawn) {
            this.behavior.onSpawn(cmd, opts, handle);
          } else {
            queueMicrotask(() => {
              handle.pushOutput("stdout", `spawned:${argv.join(" ")}\n`);
              handle.finish(0);
            });
          }
          return handle;
        }
        if (this.behavior.onRun) {
          return this.behavior.onRun(cmd, opts, this);
        }
        const rendered = typeof cmd === "string" ? cmd : cmd.join(" ");
        return { exitCode: 0, stdout: `${rendered}\n`, stderr: "" };
      }) as CodewireSandboxLike["commands"]["run"],
    };

    this.files = {
      read: (async (
        filePath: string,
        opts?: { format?: "text" | "bytes" },
      ): Promise<string | Uint8Array> => {
        const bytes = await this.files.readBytes(filePath);
        if (opts?.format === "bytes") return bytes;
        return textDecoder.decode(bytes);
      }) as CodewireSandboxLike["files"]["read"],
      readBytes: async (filePath: string): Promise<Uint8Array> => {
        const norm = normalizeFakePath(filePath);
        const node = this.nodes.get(norm);
        if (!node) {
          throw new FakeCodewireError(404, `not found: ${norm}`, "FILE_NOT_FOUND");
        }
        if (node.kind === "dir") {
          throw new FakeCodewireError(400, `is a directory: ${norm}`, "EISDIR");
        }
        return new Uint8Array(node.data ?? new Uint8Array());
      },
      write: async (filePath: string, data: string | Uint8Array): Promise<void> => {
        const norm = normalizeFakePath(filePath);
        const bytes = typeof data === "string" ? textEncoder.encode(data) : new Uint8Array(data);
        this.ensureParentDirs(norm);
        this.nodes.set(norm, { kind: "file", data: bytes });
      },
      list: async (dirPath = "/workspace"): Promise<CodewireFileEntryLike[]> => {
        const norm = normalizeFakePath(dirPath);
        const injected = this.injectedListings.get(norm);
        if (injected) {
          return injected;
        }
        const node = this.nodes.get(norm);
        if (!node) {
          throw new FakeCodewireError(404, `not found: ${norm}`, "FILE_NOT_FOUND");
        }
        if (node.kind !== "dir") {
          throw new FakeCodewireError(400, `not a directory: ${norm}`, "ENOTDIR");
        }
        const out: CodewireFileEntryLike[] = [];
        for (const [candidate, entry] of this.nodes.entries()) {
          if (candidate === norm) continue;
          if (path.posix.dirname(candidate) !== norm) continue;
          out.push({
            name: path.posix.basename(candidate),
            path: candidate,
            is_dir: entry.kind === "dir",
            is_symlink: entry.kind === "symlink",
            size: entry.reportedSize ?? entry.data?.byteLength ?? 0,
          });
        }
        return out.sort((a, b) => a.name.localeCompare(b.name));
      },
      stat: async (filePath: string): Promise<CodewireFileEntryLike> => {
        const norm = normalizeFakePath(filePath);
        const node = this.nodes.get(norm);
        if (!node) {
          throw new FakeCodewireError(404, `not found: ${norm}`, "FILE_NOT_FOUND");
        }
        return {
          name: path.posix.basename(norm) || "/",
          path: norm,
          is_dir: node.kind === "dir",
          is_symlink: node.kind === "symlink",
          size: node.reportedSize ?? node.data?.byteLength ?? 0,
        };
      },
      exists: async (filePath: string): Promise<boolean> => {
        return this.nodes.has(normalizeFakePath(filePath));
      },
      remove: async (
        filePath: string,
        opts?: { recursive?: boolean; force?: boolean },
      ): Promise<void> => {
        const norm = normalizeFakePath(filePath);
        const node = this.nodes.get(norm);
        if (!node) {
          if (opts?.force) return;
          throw new FakeCodewireError(404, `not found: ${norm}`, "FILE_NOT_FOUND");
        }
        if (node.kind === "dir") {
          const children = [...this.nodes.keys()].filter(
            (k) => k !== norm && k.startsWith(`${norm}/`),
          );
          if (children.length > 0 && !opts?.recursive) {
            throw new FakeCodewireError(400, `directory not empty: ${norm}`, "ENOTEMPTY");
          }
          for (const child of children) {
            this.nodes.delete(child);
          }
        }
        this.nodes.delete(norm);
      },
      makeDir: async (
        dirPath: string,
        opts?: { parents?: boolean },
      ): Promise<void> => {
        const norm = normalizeFakePath(dirPath);
        if (opts?.parents !== false) {
          this.ensureParentDirs(norm);
        } else {
          const parent = path.posix.dirname(norm);
          if (!this.nodes.has(parent)) {
            throw new FakeCodewireError(404, `parent missing: ${parent}`, "FILE_NOT_FOUND");
          }
        }
        this.nodes.set(norm, { kind: "dir" });
      },
    };

    this.ports = {
      list: async (): Promise<CodewirePortLike[]> => {
        return [...this.portRecords.values()];
      },
      expose: async (
        port: number,
        opts?: { access?: string; label?: string },
      ): Promise<CodewirePortLike> => {
        if (this.behavior.failExposePort === port) {
          throw new FakeCodewireError(500, `failed to expose port ${port}`, "INTERNAL");
        }
        const existing = this.portRecords.get(port);
        if (existing) {
          return existing;
        }
        const record: CodewirePortLike = {
          id: `port_${this.nextPortId++}`,
          port,
          label: opts?.label ?? `port-${port}`,
          access: opts?.access ?? "private",
          preview_url: `https://${port}-${this.id}.preview.codewire.example`,
        };
        this.portRecords.set(port, record);
        return record;
      },
      delete: async (portId: string): Promise<void> => {
        for (const [port, rec] of this.portRecords.entries()) {
          if (rec.id === portId) {
            this.portRecords.delete(port);
            return;
          }
        }
        throw new FakeCodewireError(404, `port not found: ${portId}`, "NOT_FOUND");
      },
      url: async (
        port: number,
        opts?: { access?: string; label?: string },
      ): Promise<string> => {
        const existing = this.portRecords.get(port);
        if (existing) {
          if (
            opts?.access !== undefined &&
            existing.access.toLowerCase() !== opts.access.toLowerCase()
          ) {
            throw new FakeCodewireError(
              409,
              `port ${port} already exposed with access ${existing.access}`,
              "CONFLICT",
            );
          }
          return existing.preview_url!;
        }
        const created = await this.ports.expose(port, opts);
        return created.preview_url!;
      },
    };
  }

  addFile(filePath: string, data: string | Uint8Array, reportedSize?: number): void {
    const norm = normalizeFakePath(filePath);
    this.ensureParentDirs(norm);
    const bytes = typeof data === "string" ? textEncoder.encode(data) : new Uint8Array(data);
    this.nodes.set(norm, { kind: "file", data: bytes, reportedSize });
  }

  addDir(dirPath: string): void {
    const norm = normalizeFakePath(dirPath);
    this.ensureParentDirs(norm);
    this.nodes.set(norm, { kind: "dir" });
  }

  addSymlink(linkPath: string, target: string): void {
    const norm = normalizeFakePath(linkPath);
    this.ensureParentDirs(norm);
    this.nodes.set(norm, { kind: "symlink", target });
  }

  injectListing(dirPath: string, entries: CodewireFileEntryLike[]): void {
    this.injectedListings.set(normalizeFakePath(dirPath), entries);
  }

  async stop(): Promise<void> {
    this.stopped = true;
  }

  async delete(): Promise<void> {
    if (this.behavior.deleteNotFound) {
      throw new FakeCodewireError(404, "sandbox already gone", "NOT_FOUND");
    }
    if (this.behavior.failDelete) {
      throw this.behavior.failDelete;
    }
    this.deleted = true;
  }

  async setTimeout(seconds: number): Promise<void> {
    this.extendedTimeouts.push(seconds);
  }

  async snapshot(name?: string): Promise<CodewireSnapshotLike> {
    const snap: CodewireSnapshotLike = {
      id: `snap_${this.snapshots.length + 1}`,
      name: name ?? `snap-${this.snapshots.length + 1}`,
      state: "ready",
    };
    this.snapshots.push(snap);
    return snap;
  }

  close(): void {
    this.closed = true;
  }

  private ensureParentDirs(targetPath: string): void {
    const parts = targetPath.split("/").filter((p) => p.length > 0);
    let current = "";
    for (let i = 0; i < parts.length - 1; i++) {
      current += `/${parts[i]}`;
      if (!this.nodes.has(current)) {
        this.nodes.set(current, { kind: "dir" });
      }
    }
  }
}

export class FakeSandboxFactory implements CodewireSandboxFactoryLike {
  readonly createdCalls: CodewireSandboxCreateOptionsLike[] = [];
  readonly createdSandboxes: FakeCodewireSandbox[] = [];
  readonly getCalls: Array<{ readonly id: string; readonly opts?: Record<string, unknown> }> = [];

  private readonly byId = new Map<string, FakeCodewireSandbox>();
  private readonly behaviorFactory: (index: number) => FakeSandboxBehavior;

  constructor(
    behaviorFactory: (index: number) => FakeSandboxBehavior = () => ({}),
  ) {
    this.behaviorFactory = behaviorFactory;
  }

  registerExisting(sandbox: FakeCodewireSandbox): void {
    this.byId.set(sandbox.id, sandbox);
  }

  async create(opts: CodewireSandboxCreateOptionsLike = {}): Promise<CodewireSandboxLike> {
    this.createdCalls.push(opts);
    const index = this.createdSandboxes.length;
    const sandbox = new FakeCodewireSandbox(
      `sbx_fake_${index + 1}`,
      this.behaviorFactory(index),
    );
    if (opts.workingDirectory) {
      sandbox.addDir(opts.workingDirectory);
    }
    this.createdSandboxes.push(sandbox);
    this.byId.set(sandbox.id, sandbox);
    return sandbox;
  }

  async get(id: string, opts?: Record<string, unknown>): Promise<CodewireSandboxLike> {
    this.getCalls.push({ id, opts });
    const found = this.byId.get(id);
    if (!found) {
      throw new FakeCodewireError(404, `sandbox ${id} not found`, "NOT_FOUND");
    }
    return found;
  }
}

function normalizeFakePath(raw: string): string {
  const norm = path.posix.normalize(raw);
  if (norm.length > 1 && norm.endsWith("/")) {
    return norm.slice(0, -1);
  }
  return norm;
}
