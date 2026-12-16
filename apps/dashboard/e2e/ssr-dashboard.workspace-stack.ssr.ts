import { expect, test, type Page, type WebSocketRoute } from "./helpers/fixture-test";

// Browser proof of the kept-alive SPA workspace stack (#8001) on the checked-in
// design server. Uses synthetic BFF/WS responses and rewritten fixture HTML to
// verify 0ms cross-sandbox switching, live terminal/WS preservation, popstate
// Back/Forward, modifier-key passthrough, and LRU/sign-out disposal.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });

const org = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const orgSlug = "fixture-org";
const actorId = "account-workspace-stack";

interface SandboxSpec {
  id: string;
  name: string;
  sessions: Array<{ sessionId: string; state: string; output: string }>;
}

const SANDBOXES: SandboxSpec[] = [
  {
    id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000001",
    name: "Sandbox Alpha",
    sessions: [
      { sessionId: "session-00000000-0000-4000-8000-000000000011", state: "running", output: "HELLO_FROM_ALPHA_1\r\n" },
    ],
  },
  {
    id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000002",
    name: "Sandbox Beta",
    sessions: [
      { sessionId: "session-00000000-0000-4000-8000-000000000021", state: "running", output: "HELLO_FROM_BETA_1\r\n" },
      { sessionId: "session-00000000-0000-4000-8000-000000000022", state: "running", output: "HELLO_FROM_BETA_2\r\n" },
    ],
  },
  {
    id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000003",
    name: "Sandbox Gamma",
    sessions: [
      { sessionId: "session-00000000-0000-4000-8000-000000000031", state: "running", output: "HELLO_FROM_GAMMA_1\r\n" },
    ],
  },
  {
    id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000004",
    name: "Sandbox Delta",
    sessions: [
      { sessionId: "session-00000000-0000-4000-8000-000000000041", state: "running", output: "HELLO_FROM_DELTA_1\r\n" },
    ],
  },
  {
    id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000005",
    name: "Sandbox Epsilon",
    sessions: [
      { sessionId: "session-00000000-0000-4000-8000-000000000051", state: "running", output: "HELLO_FROM_EPSILON_1\r\n" },
    ],
  },
  {
    id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000006",
    name: "Sandbox Zeta",
    sessions: [
      { sessionId: "session-00000000-0000-4000-8000-000000000061", state: "running", output: "HELLO_FROM_ZETA_1\r\n" },
    ],
  },
  {
    id: "bbbbbbbb-bbbb-4bbb-8bbb-000000000007",
    name: "Sandbox Eta",
    sessions: [
      { sessionId: "session-00000000-0000-4000-8000-000000000071", state: "running", output: "HELLO_FROM_ETA_1\r\n" },
    ],
  },
];

type TrackedWs = {
  envId: string;
  sessionId: string;
  route: WebSocketRoute;
  closed: boolean;
};

function buildSandboxRailItems(activeId: string): string {
  return SANDBOXES.map((sb) => {
    const current = sb.id === activeId ? ' aria-current="page"' : "";
    const seed = JSON.stringify(sb.sessions.map((s, idx) => ({
      id: s.sessionId,
      kind: "terminal",
      title: `Shell ${idx + 1}`,
      state: "running",
    }))).replace(/'/g, "&#39;");
    return `<li class="cw-rail-item" data-rail-sandbox-id="${sb.id}" data-rail-sandbox-name="${sb.name}" data-rail-sandbox-state="running" data-rail-sandbox-state-label="running" data-rail-sessions-seed='${seed}'><div class="cw-rail-sandbox-head"><a class="cw-rail-row" href="/${orgSlug}/${sb.id}/" data-rail-sandbox-id="${sb.id}"${current}><span class="cw-rail-name">${sb.name}</span></a></div><ul class="cw-rail-sessions" data-rail-sessions></ul></li>`;
  }).join("");
}

function buildSandboxDocument(baseHtml: string, sandbox: SandboxSpec): string {
  let html = baseHtml;
  // Convert relative design-server asset paths (../../foo.js, ../foo.css) into
  // root-relative paths so they resolve identically from /fixture-org/<id>/.
  html = html.replace(/(href|src)="\.\.\/\.\.\//g, '$1="/');
  html = html.replace(/(href|src)="\.\.\//g, '$1="/reference/');

  // Set page title and authenticated actor ID.
  html = html.replace(/<title>[^<]*<\/title>/, `<title>${sandbox.name} · Sandboxes · Codewire</title>`);
  html = html.replace(
    /<nav class="cw-sidebar cw-console-sidebar"([^>]*)>/g,
    `<nav class="cw-sidebar cw-console-sidebar" data-account-id="${actorId}"$1>`,
  );

  // Rewrite environment IDs, org rail slug, visible heading name, and sidebar rail items.
  html = html.replace(/data-rail-slug="personal"/g, `data-rail-slug="${orgSlug}"`);
  html = html.replace(/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/g, sandbox.id);
  html = html.replace(
    /(data-sandbox-info-trigger><span>)[^<]*(<\/span>)/,
    `$1${sandbox.name}$2`,
  );

  // Replace the rail list contents with our test sandboxes.
  const railHtml = buildSandboxRailItems(sandbox.id);
  html = html.replace(
    /<ul class="cw-rail-list">[\s\S]*?<\/ul>\s*<\/div>/g,
    `<ul class="cw-rail-list">${railHtml}</ul></div>`,
  );

  return html;
}

async function setupWorkspaceHarness(page: Page, baseOrigin: string) {
  const baseResponse = await page.request.get(`${baseOrigin}/reference/fixtures/terminal-tabs.html`);
  expect(baseResponse.ok()).toBe(true);
  const baseHtml = await baseResponse.text();

  const htmlFetches = new Map<string, number>();
  const wsConnections: TrackedWs[] = [];
  const byId = new Map(SANDBOXES.map((s) => [s.id, s]));

  // Serve rewritten sandbox HTML for each /fixture-org/<id>/ route.
  await page.route(new RegExp(`^${baseOrigin.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/${orgSlug}/[0-9a-f-]+/?(?:\\?.*)?$`), async (route) => {
    const url = new URL(route.request().url());
    const match = url.pathname.match(new RegExp(`^/${orgSlug}/([0-9a-f-]+)/?$`));
    const envId = match?.[1] || "";
    const sandbox = byId.get(envId);
    if (!sandbox) {
      await route.fulfill({ status: 404, body: "Not found" });
      return;
    }
    htmlFetches.set(envId, (htmlFetches.get(envId) || 0) + 1);
    await route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: buildSandboxDocument(baseHtml, sandbox),
    });
  });

  // Serve readiness JSON per sandbox.
  await page.route(`**/${orgSlug}/*/_fragments/terminal-readiness*`, async (route) => {
    const url = new URL(route.request().url());
    const parts = url.pathname.split("/").filter(Boolean);
    const envId = parts[1] || "";
    await route.fulfill({
      status: 200,
      json: {
        environmentId: envId,
        running: true,
        setupComplete: true,
        setupRunning: false,
        setupFailed: false,
        lifecycle: {
          stateLabel: "running",
          suspended: false,
          hibernated: false,
          suspendEligible: true,
          resumeEligible: false,
          hibernateEligible: true,
          snapshotEligible: false,
          forkEligible: true,
        },
        detail: {
          state: "running",
          desiredState: "started",
          tone: "success",
          lastEvent: "just now",
          resources: "2 vCPU · 4 GiB · 20 GiB",
          cpuMillicores: 2000,
          memoryMib: 4096,
          diskGib: 20,
          startEligible: false,
          stopEligible: true,
          deleteEligible: true,
          deletionState: "unscheduled",
          shutdownAt: null,
          actionsAllowed: true,
          pending: false,
        },
      },
    });
  });

  // Serve terminal sessions list per sandbox.
  await page.route(`**/${orgSlug}/*/_fragments/terminal-sessions`, async (route) => {
    const url = new URL(route.request().url());
    const parts = url.pathname.split("/").filter(Boolean);
    const envId = parts[1] || "";
    const sandbox = byId.get(envId);
    await route.fulfill({
      status: 200,
      json: {
        accountId: actorId,
        sessions: (sandbox?.sessions || []).map((s) => ({ sessionId: s.sessionId, state: s.state })),
      },
    });
  });

  // Serve empty agent inventory & desktop state so panes settle quickly.
  await page.route(`**/${orgSlug}/*/_fragments/agents`, async (route) => {
    await route.fulfill({ status: 200, json: { accountId: actorId, supportedAgents: [], sessions: [] } });
  });
  await page.route(`**/${orgSlug}/*/_fragments/desktop`, async (route) => {
    await route.fulfill({ status: 200, json: { state: "stopped", available: false } });
  });
  await page.route(`**/${orgSlug}/*/_events/metrics*`, async (route) => {
    await route.fulfill({ status: 204, body: "" });
  });
  await page.route("**/_events/live", async (route) => {
    await route.fulfill({ status: 204, body: "" });
  });

  // Mock durable terminal WebSockets, tracking open/close state per sandbox.
  await page.routeWebSocket("**/terminal?**", (wsRoute) => {
    const url = new URL(wsRoute.url());
    const parts = url.pathname.split("/").filter(Boolean);
    const envIdx = parts.indexOf("environments");
    const envId = envIdx >= 0 ? (parts[envIdx + 1] || "") : (parts[1] || "");
    const sessionId = url.searchParams.get("session_id") || "";
    const tracked: TrackedWs = { envId, sessionId, route: wsRoute, closed: false };
    wsConnections.push(tracked);

    const sandbox = byId.get(envId);
    const sess = sandbox?.sessions.find((s) => s.sessionId === sessionId);
    const data = Buffer.from(sess?.output || `OUTPUT_${envId}\r\n`);
    let sent = false;

    wsRoute.onMessage(() => {
      if (sent) return;
      sent = true;
      wsRoute.send(JSON.stringify({
        type: "output",
        offset: "0",
        nextOffset: String(data.length),
        data: data.toString("base64"),
      }));
    });
    // Also send output right after open in case no initial client frame precedes output.
    setTimeout(() => {
      if (sent || tracked.closed) return;
      sent = true;
      wsRoute.send(JSON.stringify({
        type: "output",
        offset: "0",
        nextOffset: String(data.length),
        data: data.toString("base64"),
      }));
    }, 20);
    wsRoute.onClose(() => {
      tracked.closed = true;
    });
  });

  return { htmlFetches, wsConnections };
}

test.describe("kept-alive SPA workspace stack", () => {
  test("A -> B -> A switches in 0ms without reload, preserves xterm DOM/buffer/WS, syncs URL/title/sidebar, and supports popstate", async ({ page }) => {
    const origin = process.env.CODEWIRE_DESIGN_ORIGIN!;
    const { htmlFetches, wsConnections } = await setupWorkspaceHarness(page, origin);

    const alpha = SANDBOXES[0];
    const beta = SANDBOXES[1];

    // Load Sandbox A (initial SSR navigation).
    await page.goto(`${origin}/${orgSlug}/${alpha.id}/`);
    await expect(page).toHaveTitle(`${alpha.name} · Sandboxes · Codewire`);
    const alphaPane = page.locator(`.cw-workspace[data-sandbox-environment-id="${alpha.id}"]`);
    await expect(alphaPane).toBeVisible();
    await expect(alphaPane.locator(".xterm")).toBeVisible();
    await expect(alphaPane.locator(".xterm-rows")).toContainText("HELLO_FROM_ALPHA_1");

    // Stamp page instance and Sandbox A's xterm DOM node so any reload or
    // re-creation is immediately detected.
    await page.evaluate((envId) => {
      (window as unknown as Record<string, unknown>).__cwPageInstance = "alive-1";
      const xterm = document.querySelector(`.cw-workspace[data-sandbox-environment-id="${envId}"] .xterm`);
      if (xterm instanceof HTMLElement) xterm.dataset.cwIdentity = "xterm-alpha-live";
    }, alpha.id);

    const alphaWs = wsConnections.filter((c) => c.envId === alpha.id);
    expect(alphaWs.length).toBeGreaterThanOrEqual(1);
    expect(alphaWs.every((c) => !c.closed)).toBe(true);
    expect(htmlFetches.get(alpha.id)).toBe(1);

    // Click Sandbox B in the sidebar (first-time mount, zero full-page reload).
    await page.locator(`.cw-sidebar-slot .cw-rail-row[data-rail-sandbox-id="${beta.id}"]`).click();

    await expect(page).toHaveURL(`${origin}/${orgSlug}/${beta.id}/`);
    await expect(page).toHaveTitle(`${beta.name} · Sandboxes · Codewire`);
    const betaPane = page.locator(`.cw-workspace[data-sandbox-environment-id="${beta.id}"]`);
    await expect(betaPane).toBeVisible();
    await expect(alphaPane).toBeHidden();
    await expect(betaPane.locator("[data-terminal-tab-panel]:not([hidden]) .xterm-rows")).toContainText("HELLO_FROM_BETA_1");

    // Zero full-page reload occurred.
    expect(await page.evaluate(() => (window as unknown as Record<string, unknown>).__cwPageInstance)).toBe("alive-1");
    // Sidebar active highlight moved to Sandbox B.
    await expect(page.locator(`.cw-sidebar-slot .cw-rail-row[data-rail-sandbox-id="${beta.id}"]`)).toHaveAttribute("aria-current", "page");
    await expect(page.locator(`.cw-sidebar-slot .cw-rail-row[data-rail-sandbox-id="${alpha.id}"]`)).not.toHaveAttribute("aria-current", "page");
    // Zero duplicate element IDs across mounted panes.
    const duplicateIds = await page.evaluate(() => {
      const seen = new Set<string>();
      const dupes: string[] = [];
      for (const el of document.querySelectorAll("[id]")) {
        if (seen.has(el.id)) dupes.push(el.id);
        seen.add(el.id);
      }
      return dupes;
    });
    expect(duplicateIds).toEqual([]);
    // Sandbox A's WebSocket stayed connected while hidden.
    expect(alphaWs.every((c) => !c.closed)).toBe(true);

    // Click Sandbox A in the sidebar: 0ms switch back from kept-alive stack!
    const alphaWsCountBefore = wsConnections.filter((c) => c.envId === alpha.id).length;
    await page.locator(`.cw-sidebar-slot .cw-rail-row[data-rail-sandbox-id="${alpha.id}"]`).click();

    await expect(page).toHaveURL(`${origin}/${orgSlug}/${alpha.id}/`);
    await expect(page).toHaveTitle(`${alpha.name} · Sandboxes · Codewire`);
    await expect(alphaPane).toBeVisible();
    await expect(betaPane).toBeHidden();

    // Zero full-page reload, zero network fetch for Alpha, zero "Loading workspace…",
    // exact same xterm DOM element, preserved terminal buffer, exact same open WebSocket!
    expect(await page.evaluate(() => (window as unknown as Record<string, unknown>).__cwPageInstance)).toBe("alive-1");
    expect(htmlFetches.get(alpha.id)).toBe(1);
    await expect(alphaPane.locator("[data-terminal-empty-state]")).toBeHidden();
    expect(await alphaPane.locator(".xterm").getAttribute("data-cw-identity")).toBe("xterm-alpha-live");
    await expect(alphaPane.locator(".xterm-rows")).toContainText("HELLO_FROM_ALPHA_1");
    expect(wsConnections.filter((c) => c.envId === alpha.id).length).toBe(alphaWsCountBefore);
    expect(alphaWs.every((c) => !c.closed)).toBe(true);
    await expect(page.locator(`.cw-sidebar-slot .cw-rail-row[data-rail-sandbox-id="${alpha.id}"]`)).toHaveAttribute("aria-current", "page");

    // Browser Back (A -> B) via popstate: instant switch from stack, zero reload/fetch.
    const betaFetchesBefore = htmlFetches.get(beta.id) || 0;
    await page.goBack();
    await expect(page).toHaveURL(`${origin}/${orgSlug}/${beta.id}/`);
    await expect(page).toHaveTitle(`${beta.name} · Sandboxes · Codewire`);
    await expect(betaPane).toBeVisible();
    await expect(alphaPane).toBeHidden();
    expect(htmlFetches.get(beta.id)).toBe(betaFetchesBefore);
    expect(await page.evaluate(() => (window as unknown as Record<string, unknown>).__cwPageInstance)).toBe("alive-1");

    // Browser Forward (B -> A) via popstate: instant switch back to Alpha.
    await page.goForward();
    await expect(page).toHaveURL(`${origin}/${orgSlug}/${alpha.id}/`);
    await expect(page).toHaveTitle(`${alpha.name} · Sandboxes · Codewire`);
    await expect(alphaPane).toBeVisible();
    await expect(betaPane).toBeHidden();
    expect(await alphaPane.locator(".xterm").getAttribute("data-cw-identity")).toBe("xterm-alpha-live");

    // Cross-sandbox [data-rail-session-link] click switches to Beta and focuses session 2!
    const betaSession2 = beta.sessions[1].sessionId;
    await page.locator(`.cw-sidebar-slot [data-rail-session-link][data-env-id="${beta.id}"][data-session-id="${betaSession2}"]`).click();
    await expect(betaPane).toBeVisible();
    await expect(betaPane.locator("[data-terminal-tab-panel]:not([hidden]) .xterm-rows")).toContainText("HELLO_FROM_BETA_2");
    expect(await page.evaluate(() => (window as unknown as Record<string, unknown>).__cwPageInstance)).toBe("alive-1");

    // Modifier-key click (Meta/Ctrl) is NOT intercepted (preserves new-tab behavior).
    const preventedOnMeta = await page.evaluate((envId) => {
      const link = document.querySelector(`.cw-sidebar-slot .cw-rail-row[data-rail-sandbox-id="${envId}"]`);
      if (!(link instanceof HTMLAnchorElement)) return true;
      const ev = new MouseEvent("click", { bubbles: true, cancelable: true, button: 0, metaKey: true });
      // Prevent actual navigation in a capture-end listener only after dashboard.js runs.
      let defaultPreventedByApp = false;
      const check = (e: Event) => { defaultPreventedByApp = e.defaultPrevented; e.preventDefault(); };
      window.addEventListener("click", check, { once: true });
      link.dispatchEvent(ev);
      return defaultPreventedByApp;
    }, alpha.id);
    expect(preventedOnMeta).toBe(false);
  });

  test("evicts oldest pane beyond LRU cap (6) and cleanly disposes xterm, WebSocket, and DOM", async ({ page }) => {
    const origin = process.env.CODEWIRE_DESIGN_ORIGIN!;
    const { wsConnections } = await setupWorkspaceHarness(page, origin);

    await page.goto(`${origin}/${orgSlug}/${SANDBOXES[0].id}/`);
    await expect(page.locator(`.cw-workspace[data-sandbox-environment-id="${SANDBOXES[0].id}"] .xterm-rows`)).toContainText("HELLO_FROM_ALPHA_1");

    await page.evaluate(() => {
      (window as unknown as Record<string, unknown>).__cwDisposed = [];
      document.addEventListener("codewire:workspace:disposed", (event) => {
        const detail = (event as CustomEvent).detail;
        ((window as unknown as Record<string, unknown>).__cwDisposed as unknown[]).push(detail);
      });
    });

    // Visit sandboxes 2 through 7 sequentially (exceeding the default LRU cap of 6).
    for (let i = 1; i < SANDBOXES.length; i += 1) {
      const sb = SANDBOXES[i];
      await page.locator(`.cw-sidebar-slot .cw-rail-row[data-rail-sandbox-id="${sb.id}"]`).click();
      const pane = page.locator(`.cw-workspace[data-sandbox-environment-id="${sb.id}"]`);
      await expect(pane).toBeVisible();
      await expect(pane.locator("[data-terminal-tab-panel]:not([hidden]) .xterm")).toBeVisible();
    }

    // Stack stays capped at 6 mounted panes; Sandbox 1 (oldest) was evicted.
    const mountedIds = await page.evaluate(() =>
      (window as unknown as { CodewireWorkspaceStack: { getMountedIds: () => string[] } }).CodewireWorkspaceStack.getMountedIds(),
    );
    expect(mountedIds).toHaveLength(6);
    expect(mountedIds).not.toContain(SANDBOXES[0].id);
    expect(mountedIds[mountedIds.length - 1]).toBe(SANDBOXES[6].id);

    // Sandbox 1's DOM element was removed and its WebSocket was cleanly closed.
    await expect(page.locator(`.cw-workspace[data-sandbox-environment-id="${SANDBOXES[0].id}"]`)).toHaveCount(0);
    const evictedWs = wsConnections.filter((c) => c.envId === SANDBOXES[0].id);
    expect(evictedWs.length).toBeGreaterThanOrEqual(1);
    expect(evictedWs.every((c) => c.closed)).toBe(true);

    const disposedEvents = await page.evaluate(() => (window as unknown as Record<string, unknown>).__cwDisposed) as Array<{ environmentId: string; reason: string }>;
    expect(disposedEvents).toContainEqual({ environmentId: SANDBOXES[0].id, reason: "lru" });

    // Auth eviction (401/403) disposes all remaining panes, closes all WebSockets,
    // and clears codewire:terminal:v1:* sessionStorage references.
    const terminalKeysBeforeAuth = await page.evaluate(() =>
      Object.keys(sessionStorage).filter((k) => k.startsWith("codewire:terminal:v1:")),
    );
    expect(terminalKeysBeforeAuth.length).toBeGreaterThan(0);
    await page.evaluate(() => {
      document.dispatchEvent(new CustomEvent("codewire:workspace:evict", { detail: { reason: "auth" } }));
    });
    const afterAuthIds = await page.evaluate(() =>
      (window as unknown as { CodewireWorkspaceStack: { getMountedIds: () => string[] } }).CodewireWorkspaceStack.getMountedIds(),
    );
    expect(afterAuthIds).toHaveLength(0);
    expect(wsConnections.every((c) => c.closed)).toBe(true);
    const terminalKeysAfterAuth = await page.evaluate(() =>
      Object.keys(sessionStorage).filter((k) => k.startsWith("codewire:terminal:v1:")),
    );
    expect(terminalKeysAfterAuth).toEqual([]);
  });
});
