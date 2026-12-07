import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import posixPath from "node:path/posix";
import { beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { createCodewireProvider, resolveVibeKitConfig } from "../src/index.js";

const textEncoder = new TextEncoder();

class FakeError extends Error {
  constructor(message, status, reason = "") {
    super(message);
    this.status = status;
    this.reason = reason;
  }
}

class FakeSandbox {
  static registry = new Map();
  static createCalls = [];
  static nextFailWriteMany = null;
  static counter = 0;

  static reset() {
    FakeSandbox.registry.clear();
    FakeSandbox.createCalls = [];
    FakeSandbox.nextFailWriteMany = null;
    FakeSandbox.counter = 0;
  }

  static async create(opts) {
    FakeSandbox.counter += 1;
    FakeSandbox.createCalls.push(opts);
    const id = `sbx-vk-${FakeSandbox.counter}`;
    const failWriteMany = FakeSandbox.nextFailWriteMany;
    FakeSandbox.nextFailWriteMany = null;
    const sbx = new FakeSandbox(id, opts, failWriteMany);
    FakeSandbox.registry.set(id, sbx);
    return sbx;
  }

  static async get(id) {
    const sbx = FakeSandbox.registry.get(id);
    if (!sbx || sbx.deleted) {
      throw new FakeError(`not found: ${id}`, 404, "NOT_FOUND");
    }
    return sbx;
  }

  constructor(id, opts, failWriteMany) {
    this.id = id;
    this.state = "running";
    this.labels = { ...(opts.labels ?? {}) };
    this.deleted = false;
    this.closed = false;
    this.startedCount = 0;
    this.stoppedCount = 0;
    this.waitReadyCount = 0;
    this.refreshCount = 0;
    this.resumedCount = 0;
    this._refreshStates = [];
    this._nextDeleteError = null;
    this.environment = {
      resume: async () => {
        this.resumedCount += 1;
        this.state = "running";
      },
    };
    this.snapshots = [];
    this._files = new Map();
    this._dirs = new Set(["/", "/workspace"]);
    this._symlinks = new Set();
    this._commandCalls = [];
    this._nextResult = { exitCode: 0, stdout: "ok\n", stderr: "" };
    this._nextError = null;
    this._bgHandles = [];
    this._portCalls = [];

    this.files = {
      makeDir: async (dir) => {
        this._dirs.add(posixPath.normalize(dir));
      },
      write: async (path, bytes) => {
        const norm = posixPath.normalize(path);
        this._files.set(norm, bytes instanceof Uint8Array ? bytes : textEncoder.encode(String(bytes)));
      },
      writeMany: async (entries) => {
        if (failWriteMany) throw failWriteMany;
        for (const [path, bytes] of entries) {
          this._files.set(posixPath.normalize(path), bytes);
        }
        return [];
      },
      readBytes: async (path) => {
        const norm = posixPath.normalize(path);
        const data = this._files.get(norm);
        if (!data) throw new FakeError(`missing: ${norm}`, 404, "FILE_NOT_FOUND");
        return data;
      },
      stat: async (path) => {
        const norm = posixPath.normalize(path);
        if (this._symlinks.has(norm)) {
          return { name: posixPath.basename(norm), is_dir: false, is_symlink: true, size: 0 };
        }
        if (this._dirs.has(norm)) {
          return { name: posixPath.basename(norm) || "/", is_dir: true, is_symlink: false, size: 0 };
        }
        const data = this._files.get(norm);
        if (data) {
          return { name: posixPath.basename(norm), is_dir: false, is_symlink: false, size: data.byteLength };
        }
        throw new FakeError(`missing: ${norm}`, 404, "FILE_NOT_FOUND");
      },
    };

    this.commands = {
      run: async (cmd, runOpts) => {
        this._commandCalls.push({ cmd, opts: runOpts });
        if (this._nextError) {
          const err = this._nextError;
          this._nextError = null;
          throw err;
        }
        if (runOpts?.background) {
          const handle = {
            sessionId: `sess-${this._bgHandles.length + 1}`,
            killed: false,
            kill: async () => {
              handle.killed = true;
            },
          };
          this._bgHandles.push(handle);
          return handle;
        }
        if (runOpts?.onStdout && this._nextResult.stdout) {
          runOpts.onStdout(this._nextResult.stdout);
        }
        if (runOpts?.onStderr && this._nextResult.stderr) {
          runOpts.onStderr(this._nextResult.stderr);
        }
        return this._nextResult;
      },
    };

    this.ports = {
      url: async (port, portOpts) => {
        this._portCalls.push({ port, opts: portOpts });
        return `https://${port}-${this.id}.preview.codewire.sh`;
      },
    };
  }

  async start() {
    this.startedCount += 1;
    this.state = "running";
  }

  async waitReady() {
    this.waitReadyCount += 1;
    this.state = "running";
  }

  async refresh() {
    this.refreshCount += 1;
    if (this._refreshStates.length > 0) {
      this.state = this._refreshStates.shift();
    }
    return this;
  }

  async stop() {
    this.stoppedCount += 1;
    this.state = "stopped";
  }

  async delete() {
    if (this._nextDeleteError) {
      const err = this._nextDeleteError;
      this._nextDeleteError = null;
      throw err;
    }
    if (this.deleted) {
      throw new FakeError(`already deleted: ${this.id}`, 404, "NOT_FOUND");
    }
    this.deleted = true;
    this.state = "terminated";
  }

  async snapshot(name) {
    this.snapshots.push(name);
    return { id: `snap-${this.snapshots.length}`, name: name ?? "auto", state: "ready" };
  }

  close() {
    this.closed = true;
  }
}

describe("resolveVibeKitConfig", () => {
  it("resolves env defaults and validates constraints", () => {
    const cfg = resolveVibeKitConfig(
      {},
      {
        CODEWIRE_VIBEKIT_IMAGE: "registry.example.com/team/workspace:1.0",
        CODEWIRE_VIBEKIT_WORKDIR: "/repo/",
        CODEWIRE_VIBEKIT_TIMEOUT: "1200",
        CODEWIRE_VIBEKIT_MAX_OUTPUT_BYTES: "4096",
        CODEWIRE_VIBEKIT_MAX_FILE_BYTES: "8192",
      },
    );
    assert.equal(cfg.image, "registry.example.com/team/workspace:1.0");
    assert.equal(cfg.workingDirectory, "/repo");
    assert.equal(cfg.timeout, 1200);
    assert.equal(cfg.maxOutputBytes, 4096);
    assert.equal(cfg.maxFileBytes, 8192);
  });

  it("rejects both preset and presetId and relative workingDirectory", () => {
    assert.throws(
      () => resolveVibeKitConfig({ preset: "default", presetId: "pre_1" }),
      /preset or presetId/,
    );
    assert.throws(
      () => resolveVibeKitConfig({ workingDirectory: "relative/path" }),
      /absolute POSIX path/,
    );
  });
});

describe("CodewireSandboxProvider (VibeKit)", () => {
  beforeEach(() => {
    FakeSandbox.reset();
  });

  it("supports positional VibeKit create(), commands, preview host, pause/resume, and kill()", async () => {
    const provider = createCodewireProvider({
      agentImages: { claude: "ghcr.io/codewiresh/claude:latest" },
      labels: { project: "demo" },
      portAccess: "private",
      sandboxClass: FakeSandbox,
    });

    const instance = await provider.create(
      { ANTHROPIC_MODEL: "claude-sonnet" },
      "claude",
      "/workspace/app",
    );
    assert.equal(instance.sandboxId, "sbx-vk-1");
    assert.equal(instance.id, "sbx-vk-1");

    const createCall = FakeSandbox.createCalls[0];
    assert.equal(createCall.image, "ghcr.io/codewiresh/claude:latest");
    assert.equal(createCall.workingDirectory, "/workspace/app");
    assert.equal(createCall.env.ANTHROPIC_MODEL, "claude-sonnet");
    assert.equal(createCall.labels["vibekit.provider"], "codewire");
    assert.equal(createCall.labels["vibekit.agent"], "claude");
    assert.equal(createCall.labels.project, "demo");

    const fake = FakeSandbox.registry.get("sbx-vk-1");
    const streamed = [];
    const res = await instance.commands.run(["echo", "hello"], {
      timeoutMs: 15000,
      onStdout: (chunk) => streamed.push(chunk),
    });
    assert.equal(res.exitCode, 0);
    assert.equal(res.stdout, "ok\n");
    assert.equal(res.truncated, false);
    assert.deepEqual(streamed, ["ok\n"]);
    assert.equal(fake._commandCalls[0].opts.timeout, 15);
    assert.equal(fake._commandCalls[0].opts.cwd, "/workspace/app");

    const bg = await instance.commands.run("npm run dev", { background: true });
    assert.equal(bg.sessionId, "sess-1");

    const hostUrl = await instance.getHost(3000);
    assert.equal(hostUrl, "https://3000-sbx-vk-1.preview.codewire.sh");
    assert.deepEqual(fake._portCalls[0], { port: 3000, opts: { access: "private" } });
    await assert.rejects(() => instance.getHost(70000), /between 1 and 65535/);

    await instance.pause();
    assert.equal(fake.state, "stopped");

    const resumed = await provider.resume("sbx-vk-1");
    assert.equal(resumed.sandboxId, "sbx-vk-1");
    assert.equal(fake.startedCount, 1);
    assert.equal(fake.waitReadyCount, 1);

    const snap = await resumed.snapshot("before-kill");
    assert.equal(snap.name, "before-kill");

    await instance.kill();
    assert.equal(fake.deleted, true);
    assert.equal(fake.closed, true);
    assert.equal(fake._bgHandles[0].killed, true);
    // Second kill is idempotent
    await instance.kill();
  });

  it("cleans up newly created sandbox when post-create setup fails", async () => {
    FakeSandbox.nextFailWriteMany = new Error("quota exceeded");
    const provider = createCodewireProvider({
      preset: "default",
      sandboxClass: FakeSandbox,
    });

    await assert.rejects(
      () =>
        provider.create({
          agentType: "codex",
          setupFiles: { "README.md": "# hello" },
        }),
      /quota exceeded/,
    );

    const leaked = FakeSandbox.registry.get("sbx-vk-1");
    assert.equal(leaked.deleted, true);
    assert.equal(leaked.closed, true);
  });

  it("enforces output caps, safe user quoting, and file/path security guards", async () => {
    const provider = createCodewireProvider({
      preset: "default",
      maxOutputBytes: 10,
      maxFileBytes: 16,
      restrictToWorkingDirectory: true,
      sandboxClass: FakeSandbox,
    });
    const instance = await provider.create();
    const fake = FakeSandbox.registry.get(instance.sandboxId);

    // Output cap & safe user quoting
    fake._nextResult = { exitCode: 0, stdout: "0123456789abcdef", stderr: "ignored" };
    const res = await instance.exec(["echo", "a'b; rm -rf /"], { user: "agent" });
    assert.equal(res.stdout, "0123456789");
    assert.equal(res.stderr, "");
    assert.equal(res.truncated, true);
    assert.deepEqual(fake._commandCalls[0].cmd, [
      "su",
      "-s",
      "/bin/sh",
      "agent",
      "-c",
      "'echo' 'a'\\''b; rm -rf /'",
    ]);

    await assert.rejects(() => instance.exec(["id"], { user: "-root" }), /Invalid sandbox execution user/);
    await assert.rejects(() => instance.exec(["id"], { user: "bob\nsh" }), /Invalid sandbox execution user/);

    // Timeout error mapping
    fake._nextError = new FakeError("timed out", 504, "TIMEOUT");
    await assert.rejects(() => instance.exec(["sleep", "99"]), { name: "TimeoutError" });

    // File read/write & guards
    await instance.writeFile("hello.txt", "hello world");
    assert.equal(await instance.readFile("hello.txt"), "hello world");

    await assert.rejects(() => instance.writeFile("big.txt", "01234567890123456789"), /maxFileBytes/);
    await assert.rejects(() => instance.readFile("../etc/passwd"), /outside workingDirectory/);
    await assert.rejects(() => instance.writeFile("/etc/hosts", "x"), /outside workingDirectory/);

    fake._symlinks.add("/workspace/link");
    await assert.rejects(() => instance.readFile("link"), /remote symlink/);

    fake._dirs.add("/workspace/subdir");
    await assert.rejects(() => instance.writeFile("subdir", "x"), /Cannot overwrite directory/);

    await instance.kill();
  });

  it("handles stopping, suspended, and starting transitions on resume() and 409 on kill()", async () => {
    const provider = createCodewireProvider({
      preset: "default",
      waitTimeout: 5000,
      sandboxClass: FakeSandbox,
    });
    const instance = await provider.create();
    const fake = FakeSandbox.registry.get(instance.sandboxId);

    // Async stop: sandbox still reports running with desired_state=stopped, then stopping -> stopped.
    fake.state = "running";
    fake.environment.desired_state = "stopped";
    fake._refreshStates = ["stopping", "stopped"];
    await provider.resume(instance.sandboxId);
    assert.equal(fake.refreshCount, 2);
    assert.equal(fake.startedCount, 1);
    assert.equal(fake.waitReadyCount, 1);
    assert.equal(fake.state, "running");
    fake.environment.desired_state = "running";

    // Suspended sandbox resumes via environment.resume() and waits for readiness.
    fake.state = "suspended";
    await provider.resume(instance.sandboxId);
    assert.equal(fake.resumedCount, 1);
    assert.equal(fake.waitReadyCount, 2);

    // Starting sandbox waits for readiness without issuing a duplicate start().
    fake.state = "starting";
    await provider.resume(instance.sandboxId);
    assert.equal(fake.startedCount, 1);
    assert.equal(fake.waitReadyCount, 3);

    // Destruction already in progress (409) is treated as idempotent cleanup.
    fake._nextDeleteError = new FakeError("environment destruction is in progress", 409, "");
    await instance.kill();
    assert.equal(fake.closed, true);
  });

  it("emits Sandbox.create option keys accepted by @codewire/sdk", async () => {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
    const sdkSandboxTs = path.join(repoRoot, "libs/sdk-ts/src/sandbox.ts");
    const sdkTypesTs = path.join(repoRoot, "libs/sdk-ts/src/types.ts");
    if (!fs.existsSync(sdkSandboxTs) || !fs.existsSync(sdkTypesTs)) {
      return;
    }
    const extractInterfaceProps = (source, ifaceName) => {
      const match = source.match(
        new RegExp(`export interface ${ifaceName}[^{]*\\{([\\s\\S]*?)\\n\\}`),
      );
      assert.ok(match, `expected interface ${ifaceName}`);
      return [...match[1].matchAll(/^\s+(?:readonly\s+)?([a-zA-Z0-9_]+)\??:/gm)].map((m) => m[1]);
    };
    const sandboxSrc = fs.readFileSync(sdkSandboxTs, "utf8");
    const typesSrc = fs.readFileSync(sdkTypesTs, "utf8");
    const allowed = new Set([
      ...extractInterfaceProps(sandboxSrc, "SandboxCreateOptions"),
      ...extractInterfaceProps(sandboxSrc, "SandboxClientOptions"),
      ...extractInterfaceProps(typesSrc, "ClientOptions"),
    ]);

    const provider = createCodewireProvider({
      image: "registry.example.com/team/workspace:1.0",
      snapshot: "snap_1",
      workingDirectory: "/workspace",
      timeout: 600,
      waitTimeout: 120000,
      networkPolicy: "locked",
      isolationTier: "standard",
      visibility: "private",
      profile: "dev",
      network: "default",
      env: { A: "1" },
      labels: { suite: "vk" },
      resources: { cpu: 2, memoryMib: 2048 },
      apiKey: "cw_test",
      organizationId: "org_test",
      apiUrl: "https://api.codewire.sh",
      sandboxClass: FakeSandbox,
    });
    const inst = await provider.create();
    const sentKeys = Object.keys(FakeSandbox.createCalls[0]);
    const unknown = sentKeys.filter((k) => !allowed.has(k));
    assert.deepEqual(unknown, []);
    await inst.kill();
  });
});
