import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import posixPath from "node:path/posix";
import { beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { codewire, resolveRivetConfig } from "../src/index.js";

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
  static nextFailPortUrl = null;
  static nextFailBackgroundRun = null;
  static counter = 0;

  static reset() {
    FakeSandbox.registry.clear();
    FakeSandbox.createCalls = [];
    FakeSandbox.nextFailPortUrl = null;
    FakeSandbox.nextFailBackgroundRun = null;
    FakeSandbox.counter = 0;
  }

  static async create(opts) {
    FakeSandbox.counter += 1;
    FakeSandbox.createCalls.push(opts);
    const id = `sbx-rv-${FakeSandbox.counter}`;
    const failPortUrl = FakeSandbox.nextFailPortUrl;
    const failBg = FakeSandbox.nextFailBackgroundRun;
    FakeSandbox.nextFailPortUrl = null;
    FakeSandbox.nextFailBackgroundRun = null;
    const sbx = new FakeSandbox(id, opts, { failPortUrl, failBg });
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

  constructor(id, opts, faults) {
    this.id = id;
    this.state = "running";
    this.labels = { ...(opts.labels ?? {}) };
    this.deleted = false;
    this.closeCount = 0;
    this.startedCount = 0;
    this.waitReadyCount = 0;
    this.refreshCount = 0;
    this.resumedCount = 0;
    this._refreshStates = [];
    this._nextDeleteError = null;
    this._nextPortUrlError = null;
    this.environment = {
      resume: async () => {
        this.resumedCount += 1;
        this.state = "running";
      },
    };
    this.sessions = [];
    this.snapshots = [];
    this._files = new Map();
    this._dirs = new Set(["/", "/workspace"]);
    this._symlinks = new Set();
    this._commandCalls = [];
    this._nextResult = { exitCode: 0, stdout: "hello\n", stderr: "" };
    this._nextError = null;

    this.files = {
      write: async (path, bytes) => {
        this._files.set(
          posixPath.normalize(path),
          bytes instanceof Uint8Array ? bytes : textEncoder.encode(String(bytes)),
        );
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
      list: async (dir) => {
        const norm = posixPath.normalize(dir);
        const prefix = norm === "/" ? "/" : `${norm}/`;
        const entries = [];
        for (const [filePath, data] of this._files.entries()) {
          if (filePath.startsWith(prefix)) {
            const rel = filePath.slice(prefix.length);
            if (!rel.includes("/")) {
              entries.push({ name: rel, is_dir: false, is_symlink: false, size: data.byteLength });
            }
          }
        }
        return entries;
      },
      remove: async (path) => {
        this._files.delete(posixPath.normalize(path));
      },
    };

    this.commands = {
      list: async () => this.sessions.map((s) => ({ ...s })),
      run: async (cmd, runOpts) => {
        this._commandCalls.push({ cmd, opts: runOpts });
        if (runOpts?.background) {
          if (faults.failBg) throw faults.failBg;
          const session = {
            sessionId: `sess-${this.sessions.length + 1}`,
            state: "running",
            command: Array.isArray(cmd) ? [...cmd] : ["/bin/sh", "-c", cmd],
          };
          this.sessions.push(session);
          return { sessionId: session.sessionId };
        }
        if (this._nextError) {
          const err = this._nextError;
          this._nextError = null;
          throw err;
        }
        return this._nextResult;
      },
    };

    this.ports = {
      url: async (port) => {
        if (this._nextPortUrlError) {
          const err = this._nextPortUrlError;
          this._nextPortUrlError = null;
          throw err;
        }
        if (faults.failPortUrl) throw faults.failPortUrl;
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
    this.closeCount += 1;
  }
}

describe("resolveRivetConfig", () => {
  it("resolves env defaults and builds safe default argv", () => {
    const cfg = resolveRivetConfig(
      {},
      {
        CODEWIRE_RIVET_IMAGE: "registry.example.com/team/workspace:1.0",
        CODEWIRE_RIVET_AGENT_PORT: "3100",
        CODEWIRE_RIVET_WORKDIR: "/srv/app/",
        CODEWIRE_RIVET_HEALTH_PATH: "/healthz",
      },
    );
    assert.equal(cfg.image, "registry.example.com/team/workspace:1.0");
    assert.equal(cfg.agentPort, 3100);
    assert.equal(cfg.workingDirectory, "/srv/app");
    assert.equal(cfg.healthPath, "/healthz");
    assert.deepEqual(cfg.agentCommand, [
      "sandbox-agent",
      "server",
      "--no-token",
      "--host",
      "0.0.0.0",
      "--port",
      "3100",
    ]);
  });

  it("rejects conflicting preset/presetId, invalid ports, and bad health paths", () => {
    assert.throws(() => resolveRivetConfig({ preset: "a", presetId: "b" }), /preset or presetId/);
    assert.throws(() => resolveRivetConfig({ agentPort: 70000 }), /between 1 and 65535/);
    assert.throws(() => resolveRivetConfig({ healthPath: "no-slash" }), /must start with/);
    assert.throws(() => resolveRivetConfig({ agentCommand: [] }), /non-empty array/);
  });
});

describe("CodewireRivetSandboxProvider", () => {
  beforeEach(() => {
    FakeSandbox.reset();
  });

  it("provisions sandbox, launches sandbox-agent, checks health, recovers server, and destroys idempotently", async () => {
    const healthUrls = [];
    const fakeFetch = async (url) => {
      healthUrls.push(url);
      return { ok: true, status: 200 };
    };

    const provider = codewire({
      preset: "default",
      agentPort: 2468,
      portAccess: "private",
      fetch: fakeFetch,
      sandboxClass: FakeSandbox,
    });
    assert.equal(provider.name, "codewire");

    const sandboxId = await provider.create({ actorId: "actor-7" });
    assert.equal(sandboxId, "sbx-rv-1");
    assert.deepEqual(healthUrls, ["https://2468-sbx-rv-1.preview.codewire.sh/v1/health"]);

    const fake = FakeSandbox.registry.get(sandboxId);
    assert.equal(fake.labels["rivet.provider"], "codewire");
    assert.equal(fake.labels["rivet.actor_id"], "actor-7");
    assert.equal(fake.closeCount, 1);
    assert.equal(fake.sessions.length, 1);
    assert.deepEqual(fake.sessions[0].command, [
      "sandbox-agent",
      "server",
      "--no-token",
      "--host",
      "0.0.0.0",
      "--port",
      "2468",
    ]);

    const url = await provider.getUrl(sandboxId);
    assert.equal(url, "https://2468-sbx-rv-1.preview.codewire.sh");
    assert.equal(fake.closeCount, 2);

    // Healthy running session -> ensureServer does not relaunch
    await provider.ensureServer(sandboxId);
    assert.equal(fake.sessions.length, 1);

    // Stopped sandbox + exited session -> ensureServer starts VM and relaunches daemon
    fake.state = "stopped";
    fake.sessions[0].state = "exited";
    await provider.ensureServer(sandboxId);
    assert.equal(fake.startedCount, 1);
    assert.equal(fake.waitReadyCount, 1);
    assert.equal(fake.sessions.length, 2);

    // Destroy is idempotent
    await provider.destroy(sandboxId);
    assert.equal(fake.deleted, true);
    await provider.destroy(sandboxId);
  });

  it("cleans up newly created sandbox when server launch or health check fails", async () => {
    FakeSandbox.nextFailBackgroundRun = new Error("sandbox-agent binary missing");
    const provider = codewire({
      preset: "default",
      waitForHealth: false,
      sandboxClass: FakeSandbox,
    });

    await assert.rejects(() => provider.create(), /sandbox-agent binary missing/);
    const leaked = FakeSandbox.registry.get("sbx-rv-1");
    assert.equal(leaked.deleted, true);
    assert.equal(leaked.closeCount, 1);

    // Health check timeout also cleans up the newly created sandbox
    const failingFetch = async () => ({ ok: false, status: 503 });
    const provider2 = codewire({
      preset: "default",
      healthCheckTimeoutMs: 20,
      healthCheckIntervalMs: 5,
      fetch: failingFetch,
      sandboxClass: FakeSandbox,
    });
    await assert.rejects(() => provider2.create(), { name: "TimeoutError" });
    const leaked2 = FakeSandbox.registry.get("sbx-rv-2");
    assert.equal(leaked2.deleted, true);
    assert.equal(leaked2.closeCount, 1);
  });

  it("connect() returns undefined on 404 and enforces exec/file security guards", async () => {
    const provider = codewire({
      preset: "default",
      waitForHealth: false,
      maxOutputBytes: 10,
      maxFileBytes: 16,
      restrictToWorkingDirectory: true,
      sandboxClass: FakeSandbox,
    });

    assert.equal(await provider.connect(undefined, "sbx-missing"), undefined);

    const sandboxId = await provider.create();
    const handle = await provider.connect({ actorId: "actor-1" }, sandboxId);
    assert.ok(handle);
    assert.equal(handle.id, sandboxId);
    assert.equal(handle.url, `https://2468-${sandboxId}.preview.codewire.sh`);

    const fake = FakeSandbox.registry.get(sandboxId);
    fake._nextResult = { exitCode: 0, stdout: "0123456789extra", stderr: "err" };
    const execRes = await handle.exec(["echo", "a'b"], { user: "sandbox", timeoutMs: 5000 });
    assert.equal(execRes.stdout, "0123456789");
    assert.equal(execRes.stderr, "");
    assert.equal(execRes.truncated, true);
    assert.deepEqual(fake._commandCalls.at(-1).cmd, [
      "su",
      "-s",
      "/bin/sh",
      "sandbox",
      "-c",
      "'echo' 'a'\\''b'",
    ]);
    assert.equal(fake._commandCalls.at(-1).opts.timeout, 5);

    await assert.rejects(() => handle.exec(["id"], { user: "-root" }), /Invalid sandbox execution user/);

    await handle.writeFile("note.txt", "hello rivet");
    assert.equal(await handle.readFile("note.txt"), "hello rivet");
    assert.equal((await handle.listFiles()).length, 1);

    await assert.rejects(() => handle.writeFile("huge.txt", "01234567890123456789"), /maxFileBytes/);
    await assert.rejects(() => handle.readFile("../etc/passwd"), /outside workingDirectory/);
    fake._symlinks.add("/workspace/link");
    await assert.rejects(() => handle.readFile("link"), /remote symlink/);
    fake._dirs.add("/workspace/dir");
    await assert.rejects(() => handle.writeFile("dir", "x"), /Cannot overwrite directory/);

    const snap = await handle.snapshot("checkpoint");
    assert.equal(snap.name, "checkpoint");

    await handle.removeFile("note.txt");
    assert.equal((await handle.listFiles()).length, 0);

    await handle.destroy();
    assert.equal(fake.deleted, true);
  });

  it("returns undefined from connect() while destroying, handles stopping in ensureServer(), and ignores 409 on destroy()", async () => {
    const provider = codewire({
      preset: "default",
      waitForHealth: false,
      waitTimeout: 5000,
      sandboxClass: FakeSandbox,
    });

    const sandboxId = await provider.create();
    const fake = FakeSandbox.registry.get(sandboxId);

    // Async stop: sandbox still reports running with desired_state=stopped, then stopping -> stopped.
    fake.state = "running";
    fake.environment.desired_state = "stopped";
    fake._refreshStates = ["stopping", "stopped"];
    fake.sessions[0].state = "exited";
    await provider.ensureServer(sandboxId);
    assert.equal(fake.refreshCount, 2);
    assert.equal(fake.startedCount, 1);
    assert.equal(fake.waitReadyCount, 1);
    assert.equal(fake.sessions.length, 2);
    fake.environment.desired_state = "running";

    // Destroying state causes connect() to close handle and return undefined.
    const closesBefore = fake.closeCount;
    fake.state = "destroying";
    assert.equal(await provider.connect({ actorId: "actor-1" }, sandboxId), undefined);
    assert.equal(fake.closeCount, closesBefore + 1);

    // Race where sandbox enters destroying between get() and ports.url() -> 409 returns undefined.
    fake.state = "running";
    fake._nextPortUrlError = new FakeError("environment destruction is in progress", 409, "");
    assert.equal(await provider.connect({ actorId: "actor-1" }, sandboxId), undefined);
    assert.equal(fake.closeCount, closesBefore + 2);

    // Concurrent destroy() getting 409 destruction-in-progress is idempotent.
    fake._nextDeleteError = new FakeError("environment destruction is in progress", 409, "");
    await provider.destroy(sandboxId);
    assert.equal(fake.closeCount, closesBefore + 3);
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

    const provider = codewire({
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
      labels: { suite: "rv" },
      resources: { cpu: 2, memoryMib: 2048 },
      apiKey: "cw_test",
      organizationId: "org_test",
      apiUrl: "https://api.codewire.sh",
      waitForHealth: false,
      sandboxClass: FakeSandbox,
    });
    await provider.create({ actorId: "actor-9" });
    const sentKeys = Object.keys(FakeSandbox.createCalls[0]);
    const unknown = sentKeys.filter((k) => !allowed.has(k));
    assert.deepEqual(unknown, []);
  });
});
