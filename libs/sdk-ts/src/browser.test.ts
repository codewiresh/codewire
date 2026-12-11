import assert from "node:assert/strict";
import { create } from "@bufbuild/protobuf";
import { timestampFromDate } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError } from "@connectrpc/connect";
import {
  BrowserSessionSchema,
  BrowserSessionStatus,
  EnvironmentBrowserSchema,
  EnvironmentBrowserState,
} from "@codewire/proto-ts/gen/codewire/v1/environment_browser_pb";
import {
  Browser,
  BrowserSessions,
  fromProtoBrowserSession,
  fromProtoEnvironmentBrowser,
} from "./browser.js";
import type {
  BrowserSessionClient,
  EnvironmentBrowserClient,
} from "./transport.js";
import { CodewireError } from "./types.js";

let count = 0;
async function test(name: string, run: () => Promise<void>) {
  await run();
  count++;
  console.log(`ok ${count} - ${name}`);
}

const CDP_URL = "wss://cdp.example.test/connect?token=cwb_test";

const runningBrowser = () =>
  create(EnvironmentBrowserSchema, {
    state: EnvironmentBrowserState.RUNNING,
    running: {
      port: 9222,
      headless: true,
      viewportWidth: 1440,
      viewportHeight: 900,
      startedAt: timestampFromDate(new Date("2026-12-11T10:00:00Z")),
    },
  });

const runningSession = () =>
  create(BrowserSessionSchema, {
    sessionId: "env_123",
    orgId: "org_123",
    status: BrowserSessionStatus.RUNNING,
    headless: true,
    viewportWidth: 1440,
    viewportHeight: 900,
    createdAt: timestampFromDate(new Date("2026-12-11T10:00:00Z")),
    expiresAt: timestampFromDate(new Date("2026-12-11T10:15:00Z")),
    labels: { team: "qa" },
  });

await test("Browser wraps start, get, mintConnectUrl, and stop with expected timeouts", async () => {
  const seen: string[] = [];
  let startTimeout: number | undefined;
  const client = {
    async startBrowser(request: Record<string, unknown>, options?: { timeoutMs?: number }) {
      seen.push("start");
      startTimeout = options?.timeoutMs;
      assert.deepEqual(request, {
        orgId: "org_123",
        environmentId: "env_123",
        headless: false,
        viewportWidth: 1440,
        viewportHeight: 900,
        proxyServer: "http://proxy.internal:8080",
      });
      return {
        browser: runningBrowser(),
        connectUrl: CDP_URL,
        connectUrlExpiresAt: timestampFromDate(new Date("2026-12-11T10:15:00Z")),
      };
    },
    async getBrowser(request: Record<string, unknown>) {
      seen.push("get");
      assert.deepEqual(request, { orgId: "org_123", environmentId: "env_123" });
      return { browser: runningBrowser() };
    },
    async mintBrowserConnectUrl(request: Record<string, unknown>) {
      seen.push("mint");
      assert.deepEqual(request, { orgId: "org_123", environmentId: "env_123" });
      return {
        connectUrl: CDP_URL,
        expiresAt: timestampFromDate(new Date("2026-12-11T10:15:00Z")),
      };
    },
    async stopBrowser(request: Record<string, unknown>) {
      seen.push("stop");
      assert.deepEqual(request, { orgId: "org_123", environmentId: "env_123" });
      return {
        browser: create(EnvironmentBrowserSchema, {
          state: EnvironmentBrowserState.STOPPED,
        }),
      };
    },
  } as unknown as EnvironmentBrowserClient;

  const browser = new Browser(client, "org_123", "env_123");
  const started = await browser.start({
    headless: false,
    viewportWidth: 1440,
    viewportHeight: 900,
    proxyServer: "http://proxy.internal:8080",
  });
  assert.equal(startTimeout, 45_000);
  assert.equal(started.connectUrl, CDP_URL);
  assert.equal(started.connectUrlExpiresAt, "2026-12-11T10:15:00Z");
  assert.equal(started.browser.state, "running");
  assert.equal(started.browser.running?.port, 9222);

  const fetched = await browser.get();
  assert.equal(fetched.running?.viewportWidth, 1440);

  const minted = await browser.mintConnectUrl();
  assert.equal(minted.connectUrl, CDP_URL);
  assert.equal(minted.expiresAt, "2026-12-11T10:15:00Z");

  const stopped = await browser.stop();
  assert.equal(stopped.state, "stopped");
  assert.deepEqual(seen, ["start", "get", "mint", "stop"]);
});

await test("BrowserSessions wraps create, get, list, getConnectUrl, and destroy", async () => {
  let createTimeout: number | undefined;
  const client = {
    async createBrowserSession(
      request: Record<string, unknown>,
      options?: { timeoutMs?: number },
    ) {
      createTimeout = options?.timeoutMs;
      assert.deepEqual(request, {
        orgId: "org_123",
        headless: true,
        viewportWidth: 1440,
        viewportHeight: 900,
        timeoutSeconds: 600,
        proxyServer: "",
        labels: { team: "qa" },
        idempotencyKey: "req-1",
      });
      return {
        session: runningSession(),
        connectUrl: CDP_URL,
        connectUrlExpiresAt: timestampFromDate(new Date("2026-12-11T10:15:00Z")),
      };
    },
    async getBrowserSession(request: Record<string, unknown>) {
      assert.deepEqual(request, {
        orgId: "org_123",
        sessionId: "env_123",
        includeConnectUrl: true,
      });
      return {
        session: runningSession(),
        connectUrl: CDP_URL,
        connectUrlExpiresAt: timestampFromDate(new Date("2026-12-11T10:15:00Z")),
      };
    },
    async listBrowserSessions(request: Record<string, unknown>) {
      assert.deepEqual(request, { orgId: "org_123", includeEnded: true });
      return { sessions: [runningSession()] };
    },
    async getBrowserSessionConnectUrl(request: Record<string, unknown>) {
      assert.deepEqual(request, { orgId: "org_123", sessionId: "env_123" });
      return {
        connectUrl: CDP_URL,
        expiresAt: timestampFromDate(new Date("2026-12-11T10:15:00Z")),
      };
    },
    async destroyBrowserSession(request: Record<string, unknown>) {
      assert.deepEqual(request, { orgId: "org_123", sessionId: "env_123" });
      return {
        session: create(BrowserSessionSchema, {
          sessionId: "env_123",
          orgId: "org_123",
          status: BrowserSessionStatus.COMPLETED,
        }),
      };
    },
  } as unknown as BrowserSessionClient;

  const sessions = new BrowserSessions(client, "org_123");
  const created = await sessions.create({
    headless: true,
    viewportWidth: 1440,
    viewportHeight: 900,
    timeoutSeconds: 600,
    labels: { team: "qa" },
    idempotencyKey: "req-1",
  });
  assert.equal(createTimeout, 75_000);
  assert.equal(created.session.sessionId, "env_123");
  assert.equal(created.session.status, "running");
  assert.deepEqual(created.session.labels, { team: "qa" });
  assert.equal(created.connectUrl, CDP_URL);

  const got = await sessions.get("env_123", { includeConnectUrl: true });
  assert.equal(got.connectUrl, CDP_URL);

  const listed = await sessions.list({ includeEnded: true });
  assert.equal(listed.length, 1);

  const url = await sessions.getConnectUrl("env_123");
  assert.equal(url.connectUrl, CDP_URL);

  const destroyed = await sessions.destroy("env_123");
  assert.equal(destroyed.status, "completed");
});

await test("browser state and status converters map every enum and surface Connect errors", async () => {
  for (const [state, name] of [
    [EnvironmentBrowserState.UNAVAILABLE, "unavailable"],
    [EnvironmentBrowserState.STOPPED, "stopped"],
    [EnvironmentBrowserState.STARTING, "starting"],
    [EnvironmentBrowserState.RUNNING, "running"],
    [EnvironmentBrowserState.UNSPECIFIED, "unknown"],
  ] as const) {
    assert.equal(
      fromProtoEnvironmentBrowser(create(EnvironmentBrowserSchema, { state })).state,
      name,
    );
  }
  for (const [status, name] of [
    [BrowserSessionStatus.CREATED, "created"],
    [BrowserSessionStatus.RUNNING, "running"],
    [BrowserSessionStatus.COMPLETED, "completed"],
    [BrowserSessionStatus.FAILED, "failed"],
    [BrowserSessionStatus.TIMED_OUT, "timed_out"],
    [BrowserSessionStatus.UNSPECIFIED, "unknown"],
  ] as const) {
    assert.equal(
      fromProtoBrowserSession(create(BrowserSessionSchema, { status })).status,
      name,
    );
  }
  assert.throws(() => fromProtoEnvironmentBrowser(undefined), /omitted browser/);
  assert.throws(() => fromProtoBrowserSession(undefined), /omitted session/);

  const client = {
    async startBrowser() {
      throw new ConnectError("image has no Chromium browser", Code.FailedPrecondition);
    },
  } as unknown as EnvironmentBrowserClient;
  await assert.rejects(
    new Browser(client, "org_123", "env_123").start(),
    (error: unknown) =>
      error instanceof CodewireError && error.message.includes("no Chromium"),
  );
});
