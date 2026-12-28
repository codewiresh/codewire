import { artifactScreenshot, checkReadinessNow, expect, pauseClock, test, type Locator, type Page, type WebSocketRoute } from "./helpers/fixture-test";
import { expectOnAnchorLines, type AnchorCheck } from "./helpers/anchor-lines";

// Browser controller proof on the checked-in design server. These explicitly
// synthetic BFF/WS responses do not qualify real daemon or authentication flows.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });
// Product organization IDs are opaque 32-hex strings, not UUIDs.
const org = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const environment = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const prefix = "codewire:terminal:v1:";
const sessionId = (index: number) => `session-00000000-0000-4000-8000-${String(index).padStart(12, "0")}`;
type Session = { sessionId: string; state: string };
type Connection = { route: WebSocketRoute; url: URL; frames: Array<Record<string, unknown>>; closed: boolean };
type Detail = { state: string; desiredState: string; tone: string; lastEvent: string; resources: string;
  cpuMillicores: number; memoryMib: number; diskGib: number; startEligible: boolean; stopEligible: boolean;
  deleteEligible: boolean; actionsAllowed: boolean; pending: boolean; deletionState: string; shutdownAt: string | null };

async function transport(page: Page) {
  const state = { accountId: "account-a", sessions: [] as Session[], connections: [] as Connection[],
    launches: 0, stops: 0, lists: 0, readinessReads: 0, launchFailure: "", stopFailure: "", listStatus: 200, listError: "sign-in-required", listGate: Promise.resolve(), launchGate: Promise.resolve(),
    statusGate: Promise.resolve(), statusAvailable: true, running: true, setupComplete: true, detail: null as Detail | null,
    setupFailed: false, notice: null as Record<string, unknown> | null,
    lifecycle: null as Record<string, unknown> | null,
    meshNetwork: undefined as string | null | undefined };
  // Only the opted-in readiness request is answered with setupRunning, lifecycle, and meshNetwork.
  await page.route("**/_fragments/terminal-readiness?fields=mesh", async (route) => {
    state.readinessReads += 1;
    await state.statusGate;
    await route.fulfill({ status: state.statusAvailable ? 200 : 503, json: {
      environmentId: environment, running: state.running, setupComplete: state.setupComplete,
      setupRunning: state.running && !state.setupComplete && !state.setupFailed, setupFailed: state.setupFailed,
      ...(state.notice ? { notice: state.notice } : {}),
      ...(state.meshNetwork !== undefined ? { meshNetwork: state.meshNetwork } : {}),
      lifecycle: state.lifecycle ?? {
        stateLabel: state.detail?.state === "destroying" ? "deleting…" : state.detail?.state === "destroyed" ? "deleted" : (state.detail?.state ?? (state.running ? "running" : "stopped")),
        suspended: false, hibernated: false,
        suspendEligible: state.running && state.detail?.pending !== true,
        resumeEligible: false,
        hibernateEligible: state.running && state.detail?.pending !== true,
        snapshotEligible: !state.running && state.detail?.state === "stopped" && state.detail?.pending !== true,
        forkEligible: !["destroying", "destroyed"].includes(state.detail?.state ?? ""),
      },
      detail: state.detail ?? { state: state.running ? "running" : "stopped", desiredState: state.running ? "started" : "stopped",
        tone: state.running ? "success" : "neutral", lastEvent: "just now", resources: "1 vCPU · 2 GiB · 10 GiB",
        cpuMillicores: 1000, memoryMib: 2048, diskGib: 10, startEligible: !state.running, stopEligible: state.running,
        deleteEligible: true, deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: false },
    } });
  });
  await page.route("**/_fragments/terminal-sessions", async (route) => {
    state.lists += 1;
    await state.listGate;
    await route.fulfill({ status: state.listStatus, json: state.listStatus === 200
      ? { accountId: state.accountId, sessions: state.sessions } : { error: state.listError } });
  });
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ status: 200, json: { accountId: state.accountId, supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/terminal-sessions/launch", async (route) => {
    state.launches += 1;
    const form = new URLSearchParams(route.request().postData() || "");
    expect([...form.keys()].sort()).toEqual(["_csrf", "account_id"]);
    expect(form.get("account_id")).toBe(state.accountId);
    await state.launchGate;
    if (state.launchFailure === "limit") {
      await route.fulfill({ status: 409, json: { error: "session-limit" } });
      return;
    }
    if (state.launchFailure === "csrf") {
      await route.fulfill({ status: 403, json: { error: "request-rejected" } });
      return;
    }
    const session = { sessionId: sessionId(state.launches), state: "running" };
    state.sessions.push(session);
    if (state.launchFailure === "lost") { await route.abort(); return; }
    await route.fulfill({ json: session });
  });
  await page.route("**/_actions/terminal-sessions/stop", async (route) => {
    state.stops += 1;
    const form = new URLSearchParams(route.request().postData() || "");
    expect([...form.keys()].sort()).toEqual(["_csrf", "account_id", "session_id"]);
    const id = form.get("session_id")!;
    state.sessions = state.sessions.filter((session) => session.sessionId !== id);
    if (state.stopFailure === "lost") { await route.abort(); return; }
    await route.fulfill({ json: { sessionId: id, state: "stopped" } });
  });
  await page.routeWebSocket("**/terminal?**", (route) => {
    const connection: Connection = { route, url: new URL(route.url()), frames: [], closed: false };
    expect(connection.url.searchParams.get("account_id")).toBe(state.accountId);
    state.connections.push(connection);
    route.onMessage((value) => connection.frames.push(JSON.parse(String(value))));
    route.onClose(() => { connection.closed = true; });
  });
  return state;
}

async function gotoFixture(page: Page) {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/terminal-tabs.html`);
}

async function gotoFixtureWithQuery(page: Page, suffix: string) {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/terminal-tabs.html${suffix}`);
}

// Start-up is the page's own asynchronous work. The first readiness read
// disables the readiness refresh until it settles, and its fetch aborts after
// 10 s (terminal-readiness.js). For a ready Sandbox it starts the session
// list in the same task, which disables the session refresh until it settles
// and aborts after 15 s (durable-terminal.js). Waits for start-up take those
// deadlines, not the 5 s default meant for a reaction in a settled page: on a
// loaded machine start-up can outlast 5 s and still be correct (#2991).
// A design token's colour in the theme the page shows: the pages follow the system theme, so tests name the
// token instead of one theme's value.
const tokenColor = (page: Page, token: string) => page.evaluate((name) => {
  const probe = document.createElement("span");
  probe.style.color = `var(${name})`;
  document.body.append(probe);
  const color = getComputedStyle(probe).color;
  probe.remove();
  return color;
}, token);

const readinessDeadline = { timeout: 12_000 };
const listDeadline = { timeout: 17_000 };

async function settleStartup(page: Page) {
  await expect(page.locator("[data-sandbox-observation-status]")).not.toHaveAttribute("aria-busy", "true", readinessDeadline);
  await expect(page.locator("[data-terminal-refresh]")).toBeEnabled(listDeadline);
}

async function openFixture(page: Page) {
  await gotoFixture(page);
  await settleStartup(page);
}

async function openFixtureWithQuery(page: Page, suffix: string) {
  await gotoFixtureWithQuery(page, suffix);
  await settleStartup(page);
}

async function reloadFixture(page: Page) {
  await page.reload();
  await settleStartup(page);
}

// With no live session to re-attach, opening a ready Sandbox opens the Tab
// Home Page; choose Terminal there to launch session 1.
async function automaticTerminal(page: Page, state: { launches: number; connections: Connection[] }) {
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toBeVisible();
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]').click();
  await expect(page.getByRole("tab")).toHaveCount(1);
  await expect.poll(() => state.connections.length).toBe(1);
  expect(state.launches).toBe(1);
}
async function newTerminalTab(page: Page) {
  await page.getByRole("button", { name: "New tab", exact: true }).click();
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]').click();
}

// The terminal menu (Terminal actions) holds Rename, the selected tab's Copy
// selection and Replay recent output, the existing-session picker and Refresh
// sessions. More actions holds the Sandbox's details and, below them, Open in
// VS Code, Resize and Delete as three equal buttons (#4542).
// Open a menu as a person does before using what it holds.
type Menu = "Terminal actions" | "More actions";
function menuOf(page: Page, menu: Menu) {
  return page.locator(menu === "Terminal actions" ? "[data-terminal-menu]" : "[data-sandbox-menu]");
}
async function openMenu(page: Page, menu: Menu) {
  const details = menuOf(page, menu);
  const summary = details.locator(":scope > summary");
  await expect(summary).toHaveAccessibleName(menu);
  if (!(await details.evaluate((node) => (node as HTMLDetailsElement).open))) await summary.click();
  await expect(details).toHaveJSProperty("open", true);
  return details;
}
async function terminalAction(page: Page, name: string) {
  return (await openMenu(page, "Terminal actions")).getByRole("button", { name, exact: true });
}
async function sandboxAction(page: Page, name: string) {
  return (await openMenu(page, "More actions")).getByRole("button", { name, exact: true });
}
// The selected tab's own close button (a live shell) or remove button (an
// ended one); each is named for its tab, as "Close Build".
function selectedTab(page: Page) {
  return page.locator("[data-terminal-tab-item]").filter({ has: page.locator('[role="tab"][aria-selected="true"]') });
}
const closeButton = (page: Page) => selectedTab(page).locator("[data-terminal-close-session]");
const removeButton = (page: Page) => selectedTab(page).locator("[data-terminal-remove-tab]");
async function closeSelected(page: Page) {
  await closeButton(page).click();
  await page.getByRole("dialog", { name: "Close terminal?", exact: true }).getByRole("button", { name: "Close terminal", exact: true }).click();
}

async function renameTerminal(page: Page, name: string) {
  await (await terminalAction(page, "Rename terminal")).click();
  const dialog = page.getByRole("dialog", { name: "Rename terminal", exact: true });
  await dialog.getByLabel("Terminal name", { exact: true }).fill(name);
  await dialog.getByRole("button", { name: "Save name", exact: true }).click();
  await expect(dialog).toBeHidden();
}

function output(connection: Connection, text: string, offset = 0n) {
  const data = Buffer.from(text);
  connection.route.send(JSON.stringify({ type: "output", offset: String(offset), nextOffset: String(offset + BigInt(data.length)), data: data.toString("base64") }));
  return offset + BigInt(data.length);
}

function attached(state: { connections: Connection[] }, id: string) {
  return state.connections.filter((connection) => connection.url.searchParams.get("session_id") === id);
}

function connectionStatus(page: Page, id: string) {
  return page.locator(`[data-terminal-session-id="${id}"] [data-terminal-connection]`);
}

// An attached tab reads Connected and offers no control: there is no
// Disconnect, and Reconnect shows only while a tab is detached.
async function expectAttached(page: Page) {
  const status = page.locator("[data-terminal-session-status]:not([hidden])");
  await expect(status.locator("[data-terminal-connection]")).toHaveText("Connected");
  await expect(status.locator("[data-terminal-toggle]")).toBeHidden();
}

// The server drops the connection, as an upstream restart does, and the tab
// offers Reconnect. The page's clock (installed before the page loaded) stays
// paused, so the automatic retry waits for the test: Reconnect cancels it, and
// the test resumes the clock when output must render again.
async function dropConnection(page: Page, connection: Connection) {
  await pauseClock(page);
  await settleReadiness(page);
  connection.route.close({ code: 1011, reason: "upstream restarted" });
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeVisible();
}

// A fake-clock jump can start a readiness read. Let it finish before time
// moves again so its own abort deadline cannot report the Sandbox unavailable.
async function settleReadiness(page: Page) {
  await expect(page.locator("[data-sandbox-observation-status]")).not.toHaveAttribute("aria-busy", "true", readinessDeadline);
}

// Reaches the page's timers, such as the retry after a failed readiness read.
// fastForward fires each due timer once at the target time; runFor would also
// fire a just-started read's abort deadline within the same long advance.
async function advance(page: Page, ms: number) {
  await page.clock.fastForward(ms);
  await settleReadiness(page);
}

// An event from the live stream, as live.js dispatches it (#4762).
const sendLive = (page: Page, kind: "sandbox" | "resync", id = environment) => page.evaluate(({ kind, id }) =>
  document.body.dispatchEvent(new CustomEvent(`codewire:live:${kind}`, { detail: { organization: "org_fixture", environment: id } })), { kind, id });

// This Sandbox changed: the page reads its status again. Asking with
// visibilitychange or focus instead would also make the terminal re-check its
// account, which lists sessions (#4542).
async function sandboxChanged(page: Page) {
  await settleReadiness(page);
  await sendLive(page, "sandbox");
  await settleReadiness(page);
}

test("the workspace keeps the terminal between its tab bar and status bar, with alerts and short viewports", async ({ page }) => {
  const state = await transport(page);
  let release!: () => void;
  state.launchGate = new Promise<void>((resolve) => { release = resolve; });
  await openFixture(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  // Empty ready Sandbox lands on the Tab Home Page before any terminal launches.
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toBeVisible();
  expect(state.launches).toBe(0);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]').click();
  await expect(page.locator("[data-terminal-message]")).toHaveText("Starting a terminal…");
  release();
  await expect(page.getByRole("tab")).toHaveCount(1);
  await expect.poll(() => state.connections.length).toBe(1);
  expect(state.launches).toBe(1);
  output(state.connections[0], "usable-terminal-output\r\n");
  const terminal = page.locator("[data-terminal-root]");
  await expect(terminal.locator(".xterm-rows")).toContainText("usable-terminal-output");
  const statusBar = page.locator(".cw-workspace-statusbar");
  for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }, { width: 390, height: 560 }]) {
    await page.setViewportSize(viewport);
    for (const showAlert of [false, true]) {
      await page.locator("#fixture-lifecycle-message").evaluate((node, visible) => { (node as HTMLElement).hidden = !visible; }, showAlert);
      // A capability that needs Reconnect stays readable without costing the terminal.
      await expect(page.getByRole("link", { name: "Codex needs Reconnect", exact: true })).toBeInViewport();
      await expect.poll(async () => (await terminal.boundingBox())!.height).toBeGreaterThanOrEqual(180);
      const layout = await page.evaluate(() => {
        const box = (selector: string) => document.querySelector(selector)!.getBoundingClientRect().toJSON() as DOMRect;
        const main = document.querySelector(".cw-workspace-main")!;
        return { output: box("[data-terminal-root]"), tabs: box(".cw-terminal-tabs-bar"), status: box(".cw-workspace-statusbar"),
          sidebar: box(".cw-sidebar-slot"),
          horizontal: document.documentElement.scrollWidth - innerWidth, page: document.documentElement.scrollHeight - innerHeight,
          main: main.scrollHeight - main.clientHeight,
          sections: [...main.children].map((node) => ({ name: node.tagName, class: node.className,
            height: Math.round(node.getBoundingClientRect().height) })) };
      });
      const context = `${viewport.width}×${viewport.height}, lifecycle alert ${showAlert ? "visible" : "hidden"}: ${JSON.stringify(layout.sections)}`;
      // The window never scrolls; the output fills the main column beside the
      // sidebar (under the menu bar below 640 px) from the tab bar down to the
      // status bar.
      expect(layout.horizontal, context).toBeLessThanOrEqual(0);
      expect(layout.page, context).toBeLessThanOrEqual(0);
      expect(Math.abs(layout.output.top - layout.tabs.bottom), context).toBeLessThanOrEqual(1);
      expect(Math.abs(layout.output.bottom - layout.status.top), context).toBeLessThanOrEqual(1);
      expect(Math.abs(layout.output.left - (viewport.width >= 640 ? layout.sidebar.right : 0)), context).toBeLessThanOrEqual(1);
      if (viewport.width >= 640) expect(layout.sidebar.width, context).toBeGreaterThan(0);
      expect(Math.abs(layout.output.right - viewport.width), context).toBeLessThanOrEqual(1);
      expect(layout.status.height, context).toBeLessThan(viewport.width >= 640 ? 40 : 100);
      if (viewport.height >= 844) expect(layout.main, context).toBeLessThanOrEqual(1);
      // A short screen keeps the output and scrolls below the header instead.
      await statusBar.scrollIntoViewIfNeeded();
      await expect(statusBar).toBeInViewport();
    }
  }
});

// The workspace has one left line, its gutter (routes/terminal.css): the
// notice boxes start on it, and the back arrow and the new-terminal plus draw
// from it, measured at the glyphs, not their buttons.
test("the back arrow, the notices and the plus start on one left line", async ({ page }) => {
  const state = await transport(page);
  let release!: () => void;
  state.listGate = new Promise<void>((resolve) => { release = resolve; });
  await gotoFixture(page);
  await expect(page.locator("[data-terminal-message]")).toBeHidden();
  await expect(page.locator("[data-terminal-empty-state]")).toHaveAttribute("data-loading", "true");
  await expect(page.locator("[data-terminal-loading-spinner]")).toBeVisible();
  await page.locator("#fixture-lifecycle-message").evaluate((node) => { (node as HTMLElement).hidden = false; });
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: width > 1024 ? 900 : 844 });
    await expectOnAnchorLines(page, `${width}`, ".cw-workspace", "var(--cw-workspace-gutter)", [
      { selector: ".cw-terminal-back > .cw-icon", at: "start" },
      { selector: "#fixture-lifecycle-message", at: "text" },
      { selector: ".cw-workspace-attention", at: "text" },
      { selector: "[data-terminal-new] > .cw-icon", at: "start" },
      // On a phone the actions wrap to their own row, which starts on the line.
      ...(width < 1024 ? [{ selector: ".cw-workspace-actions :is(a, button, summary)", at: "start" as const }] : []),
    ]);
  }
  release();
});

// Distance from the centre of a control's padding box to the centre of its
// label's capitals: the baseline sits the font's ascent below the top of the
// text's own box (a Range, never the line box), and the capitals rise their
// measured height above it.
async function capitalsOffset(control: Locator) {
  return control.evaluate((node) => {
    const bounds = node.getBoundingClientRect();
    const middle = bounds.top + node.clientTop + node.clientHeight / 2;
    const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT, { acceptNode: (text) =>
      text.textContent!.trim() && (text.parentElement!.offsetParent !== null || text.parentElement === node)
        && !text.parentElement!.closest(".cw-sr-only") ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT });
    const text = walker.nextNode()!;
    const range = document.createRange();
    range.selectNodeContents(text);
    const style = getComputedStyle(text.parentElement!);
    const context = document.createElement("canvas").getContext("2d")!;
    context.font = `${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
    const metrics = context.measureText("H");
    return range.getClientRects()[0].top + metrics.fontBoundingBoxAscent - metrics.actualBoundingBoxAscent / 2 - middle;
  });
}

async function centreY(locator: Locator) {
  const box = (await locator.boundingBox())!;
  return box.y + box.height / 2;
}

test("the header keeps its actions on one line and the selected tab carries the indicator", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [1, 2, 3].map((index) => ({ sessionId: sessionId(index), state: "running" }));
  await openFixture(page);
  await expect(page.getByRole("tab")).toHaveCount(3);
  const actions = [
    page.getByRole("button", { name: "Edit", exact: true }),
    page.getByRole("button", { name: "Suspend", exact: true }),
    page.locator("[data-sandbox-menu] > summary"),
  ];
  const title = [
    page.getByRole("heading", { level: 1 }),
    page.locator("[data-sandbox-state]"),
  ];
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: width > 1024 ? 900 : 844 });
    // Actions share one centre line; on a desktop the name and state share it too.
    const centres = await Promise.all((width > 1024 ? [...actions, ...title] : actions).map(centreY));
    expect(Math.max(...centres) - Math.min(...centres), `${width}: ${centres}`).toBeLessThanOrEqual(1);
    if (width <= 1024) {
      const line = await Promise.all(title.map(centreY));
      expect(Math.abs(line[0] - line[1]), `${width}: ${line}`).toBeLessThanOrEqual(1);
      expect(centres[0]).toBeGreaterThan(line[0]);
    }
    // Each control's capitals sit on its centre: the shared primitives carry
    // no leading and trim their labels to the capitals.
    const offsets: number[] = [];
    for (const control of [...actions.slice(0, 2), page.locator("[data-sandbox-state]")]) {
      offsets.push(await capitalsOffset(control));
      expect.soft(Math.abs(offsets.at(-1)!), `${width}: ${await control.textContent()}`).toBeLessThanOrEqual(0.75);
    }
    expect(Math.max(...offsets) - Math.min(...offsets), `${width}: ${offsets}`).toBeLessThanOrEqual(0.5);
    // The selected pill tab, and only it, carries the selected pill background (#7039).
    const selectedBg = await tokenColor(page, "--bg-selected");
    await expect.poll(async () => page.locator("[data-terminal-tab-item]").evaluateAll((items) => items.map((item) => {
      const style = getComputedStyle(item);
      return {
        selected: item.querySelector('[role="tab"]')!.getAttribute("aria-selected") === "true",
        bg: style.backgroundColor,
        radiusOk: parseFloat(style.borderTopLeftRadius) >= 12,
      };
    }))).toEqual([
      { selected: true, bg: selectedBg, radiusOk: true },
      { selected: false, bg: "rgba(0, 0, 0, 0)", radiusOk: true },
      { selected: false, bg: "rgba(0, 0, 0, 0)", radiusOk: true },
    ]);
    // Tabs scroll inside their strip; New tab and the page stay put.
    await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeInViewport();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.getByRole("tab", { name: "Terminal 3", exact: true }).click();
    await expect(page.getByRole("tab", { name: "Terminal 3", exact: true })).toBeInViewport({ ratio: 1 });
    await page.getByRole("tab", { name: "Terminal 1", exact: true }).click();
    await expect(page.getByRole("tab", { name: "Terminal 1", exact: true })).toBeInViewport({ ratio: 1 });
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await artifactScreenshot(page, "workspace-1440.png");
});

// More actions lists Open in VS Code, the Audit log, and the Resize and
// Delete items, under the Sandbox's details; its icon says it opens outside the page, and the
// link's name is its words alone (owner, 2026-11-13, #4542).
test("More actions lists Open in VS Code, marked as opening outside the page, with Resize and Delete", { tag: "@mobile" }, async ({ page }) => {
  await transport(page);
  await openFixture(page);
  const menu = await openMenu(page, "More actions");
  const open = menu.getByRole("link", { name: "Open in VS Code", exact: true });
  await expect(open).toBeVisible();
  await expect(open).toHaveClass(/\bcw-menu-item\b/);
  await expect(open).toHaveAttribute("href", /^vscode:\/\//);
  await expect(open.locator('svg[aria-hidden="true"] use')).toHaveAttribute("href", /#icon-external$/);
  // The icon sits to the right of the label, on its line.
  const label = (await open.locator("span").boundingBox())!;
  const icon = (await open.locator("svg").boundingBox())!;
  expect(icon.x).toBeGreaterThanOrEqual(label.x + label.width);
  expect(Math.abs(icon.y + icon.height / 2 - (label.y + label.height / 2))).toBeLessThanOrEqual(1);
  // The Sandbox's Audit log is a page of its own (#6189).
  await expect(menu.getByRole("link", { name: "Audit log", exact: true })).toHaveAttribute("href", "sandbox-audit.html");
  const items = menu.locator(":scope > .cw-menu-panel > .cw-menu-item:visible");
  await expect(items).toHaveText([
    "Edit(ports, network, size, etc.)",
    "Open in VS Code",
    "Audit log",
    "Suspend",
    "Hibernate",
    "Stop",
    "Snapshots",
    "Save checkpoint…",
    "Restore checkpoint…",
    "Fork",
    "Delete",
  ]);
});

test("More actions exposes Suspend, Resume, Hibernate, Snapshot, and Fork according to Sandbox state", { tag: "@mobile" }, async ({ page }) => {
  const state = await transport(page);
  await openFixture(page);
  const viewportWidth = page.viewportSize()!.width;
  const assertFitsViewport = async (locator: import("@playwright/test").Locator) => {
    const box = await locator.boundingBox();
    expect(box).not.toBeNull();
    expect(box!.x).toBeGreaterThanOrEqual(-1);
    expect(box!.x + box!.width).toBeLessThanOrEqual(viewportWidth + 1);
  };
  // Running standard Sandbox: Suspend, Hibernate dialog, and Fork dialog.
  let menu = await openMenu(page, "More actions");
  await assertFitsViewport(menu.locator(":scope > .cw-menu-panel"));
  await expect(menu.getByRole("button", { name: "Suspend", exact: true })).toBeVisible();
  await expect(menu.getByRole("button", { name: "Resume", exact: true })).toBeHidden();
  await expect(menu.getByRole("button", { name: "Create snapshot", exact: true })).toHaveCount(0);
  await menu.getByRole("button", { name: "Hibernate", exact: true }).click();
  const hibernateDialog = page.getByRole("dialog", { name: "Hibernate Fixture Sandbox?", exact: true });
  await expect(hibernateDialog).toBeVisible();
  await assertFitsViewport(hibernateDialog);
  await expect(hibernateDialog).toContainText("starting the Sandbox again restores your processes and files");
  await hibernateDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(hibernateDialog).toBeHidden();

  // Snapshots dialog loads snapshots via HTMX and displays ready snapshot + Create Sandbox link.
  menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Snapshots", exact: true }).click();
  const forkDialog = page.getByRole("dialog", { name: "Snapshots of Fixture Sandbox", exact: true });
  await expect(forkDialog).toBeVisible();
  await assertFitsViewport(forkDialog);
  await expect(forkDialog).toContainText("before-upgrade");
  await expect(forkDialog.getByRole("link", { name: "Create Sandbox from before-upgrade", exact: true })).toBeVisible();
  await forkDialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(forkDialog).toBeHidden();

  // Suspended Sandbox: pill reads suspended, minimal Resume Sandbox overlay + menu offer Resume, header Resume & Suspend hide.
  state.lifecycle = {
    stateLabel: "suspended", suspended: true, hibernated: false,
    suspendEligible: false, resumeEligible: true, hibernateEligible: true,
    snapshotEligible: false, forkEligible: true,
  };
  state.notice = {
    kind: "none", tone: "neutral", action: "", label: "", dismissible: false, graphic: "",
    text: "",
  };
  await page.evaluate(() => document.body.dispatchEvent(new CustomEvent("codewire:live:resync")));
  await expect(page.locator("[data-sandbox-state]")).toHaveText("suspended");
  await expect(page.locator("[data-suspend-overlay]")).toBeVisible();
  await expect(page.locator("[data-suspend-resume]")).toBeVisible();
  await expect(page.locator("[data-suspend-resume]")).toHaveText("Resume Sandbox");
  await expect(page.locator('[data-sandbox-actions] > button[data-sandbox-action="resume"]')).toBeHidden();
  menu = await openMenu(page, "More actions");
  await expect(menu.getByRole("button", { name: "Resume", exact: true })).toBeVisible();
  await expect(menu.getByRole("button", { name: "Suspend", exact: true })).toBeHidden();
  await expect(menu.getByRole("button", { name: "Hibernate", exact: true })).toBeVisible();
  await menu.locator(":scope > summary").click();

  // Hibernated (stopped) Sandbox: pill reads hibernated, sleep-family Wake Sandbox overlay shown, Snapshot dialog opens.
  state.running = false;
  state.detail = {
    state: "stopped", desiredState: "stopped", tone: "neutral", lastEvent: "5 min ago",
    resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
    startEligible: true, stopEligible: false, deleteEligible: true, deletionState: "unscheduled",
    shutdownAt: null, actionsAllowed: true, pending: false,
  };
  state.lifecycle = {
    stateLabel: "hibernated", suspended: false, hibernated: true, hibernating: false, stopping: false,
    sleepMode: "hibernated", hibernatedMeta: "Hibernated 5 min ago · Processes and files saved", waking: false,
    suspendEligible: false, resumeEligible: false, hibernateEligible: false,
    snapshotEligible: true, forkEligible: true,
  };
  state.notice = {
    kind: "none", tone: "neutral", action: "", label: "", dismissible: false, graphic: "",
    text: "",
  };
  await page.evaluate(() => document.body.dispatchEvent(new CustomEvent("codewire:live:resync")));
  await expect(page.locator("[data-sandbox-state]")).toHaveText("hibernated");
  await expect(page.locator("[data-sleep-wake]")).toBeVisible();
  await expect(page.locator("[data-suspend-meta]")).toContainText("Processes and files saved");
  menu = await openMenu(page, "More actions");
  await expect(menu.getByRole("button", { name: "Create snapshot", exact: true })).toHaveCount(0);
  await expect(menu.getByRole("button", { name: "Snapshots", exact: true })).toBeVisible();
  await expect(menu.getByRole("button", { name: "Suspend", exact: true })).toBeHidden();
  await expect(menu.getByRole("button", { name: "Hibernate", exact: true })).toBeHidden();
  await menu.getByRole("button", { name: "Snapshots", exact: true }).click();
  const snapshotDialog = page.getByRole("dialog", { name: "Snapshots of Fixture Sandbox", exact: true });
  await expect(snapshotDialog).toBeVisible();
  await expect(snapshotDialog.getByLabel("Create snapshot", { exact: true })).toHaveValue("fixture-sandbox-snapshot");
  await expect(snapshotDialog.getByRole("button", { name: "Create snapshot", exact: true })).toBeEnabled();
  await snapshotDialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(snapshotDialog).toBeHidden();
});

test("More actions exposes Save checkpoint, Restore checkpoint dialog with confirmation guards, and live Fork across states (#6819)", async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await page.route("**/_fragments/desktop", async (route) => {
    await route.fulfill({ status: 200, json: { accountId: state.accountId, state: "stopped" } });
  });
  let deleteCalls = 0;
  let restoreCalls = 0;
  let saveCalls = 0;
  await page.route("**/fixture-org/_actions/sandboxes/checkpoint/delete", async (route) => {
    deleteCalls += 1;
    await route.fulfill({
      status: 200,
      contentType: "text/html",
      body: '<p class="cw-alert" role="status">Checkpoint deletion requested.</p><p class="cw-empty-inline">No checkpoints of Fixture Sandbox yet.</p>',
    });
  });
  await page.route("**/fixture-org/_actions/sandboxes/checkpoint/restore", async (route) => {
    restoreCalls += 1;
    await route.fulfill({
      status: 200,
      contentType: "text/html",
      body: '<p class="cw-alert cw-alert--error" role="alert">Live memory restore is unavailable for this checkpoint.</p>',
    });
  });
  await page.route("**/fixture-org/_actions/sandboxes/checkpoint", async (route) => {
    saveCalls += 1;
    await route.fulfill({
      status: 200,
      contentType: "text/html",
      body: '<p class="cw-alert" role="status">Checkpoint capture started.</p>',
    });
  });

  await openFixture(page);

  // Running standard Sandbox: Save checkpoint…, Restore checkpoint…, and Fork are all visible.
  let menu = await openMenu(page, "More actions");
  await expect(menu.getByRole("button", { name: "Save checkpoint…", exact: true })).toBeVisible();
  await expect(menu.getByRole("button", { name: "Restore checkpoint…", exact: true })).toBeVisible();
  await expect(menu.getByRole("button", { name: "Fork", exact: true })).toBeVisible();

  // Save checkpoint dialog validates pattern cleanly.
  await menu.getByRole("button", { name: "Save checkpoint…", exact: true }).click();
  const saveDialog = page.getByRole("dialog", { name: "Save checkpoint of Fixture Sandbox", exact: true });
  await expect(saveDialog).toBeVisible();
  const ckptName = saveDialog.getByLabel("Checkpoint name", { exact: true });
  await expect(ckptName).toHaveValue("fixture-sandbox-checkpoint");
  expect(await ckptName.evaluate((el) => (el as HTMLInputElement).checkValidity())).toBe(true);
  await saveDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(saveDialog).toBeHidden();

  // Fork dialog launches live fork with optional name.
  menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Fork", exact: true }).click();
  const forkDialog = page.getByRole("dialog", { name: "Fork Fixture Sandbox", exact: true });
  await expect(forkDialog).toBeVisible();
  await expect(forkDialog.getByLabel("Fork name (optional)", { exact: true })).toHaveValue("fixture-sandbox-fork");
  await forkDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(forkDialog).toBeHidden();

  // Restore checkpoint dialog loads sandbox-checkpoints.html via HTMX.
  menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Restore checkpoint…", exact: true }).click();
  const checkpointsDialog = page.getByRole("dialog", { name: "Checkpoints of Fixture Sandbox", exact: true });
  await expect(checkpointsDialog).toBeVisible();
  await expect(checkpointsDialog).toContainText("Checkpoints of Fixture Sandbox (2/10)");
  await expect(checkpointsDialog).toContainText("before-refactor");
  await expect(checkpointsDialog).toContainText("older-runtime");
  await expect(checkpointsDialog).toContainText("Runtime upgraded since capture");

  // Cold-fallback checkpoint restore dialog enforces required discard checkbox and offers fallback checkbox.
  await checkpointsDialog.getByRole("button", { name: "Restore checkpoint older-runtime", exact: true }).click();
  const restoreDialog = page.getByRole("dialog", { name: "Restore older-runtime?", exact: true });
  await expect(restoreDialog).toBeVisible();
  await expect(restoreDialog).toContainText("permanently discards its current running processes");
  await expect(restoreDialog.getByRole("checkbox", { name: /Allow cold disk boot fallback/ })).toBeVisible();
  // Clicking submit without checking confirm_discard_state is blocked by native form validation.
  await restoreDialog.getByRole("button", { name: "Restore checkpoint", exact: true }).click();
  expect(restoreCalls).toBe(0);
  await restoreDialog.getByRole("checkbox", { name: /I understand current memory and disk changes/ }).check();
  await restoreDialog.getByRole("button", { name: "Restore checkpoint", exact: true }).click();
  await expect.poll(() => restoreCalls).toBe(1);
  // Error response renders inline inside the Checkpoints dialog.
  await expect(checkpointsDialog.getByRole("alert")).toContainText("Live memory restore is unavailable");

  // Reopen to test HTMX inline Save and Delete confirmation.
  await checkpointsDialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(checkpointsDialog).toBeHidden();
  menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Restore checkpoint…", exact: true }).click();
  await expect(checkpointsDialog).toContainText("before-refactor");

  // Inline Save checkpoint submits over HTMX inside the Checkpoints dialog.
  await checkpointsDialog.getByRole("button", { name: "Save checkpoint", exact: true }).click();
  await expect.poll(() => saveCalls).toBe(1);
  await expect(checkpointsDialog).toContainText("Checkpoint capture started.");

  // Reload fragment and exercise Delete confirmation.
  await checkpointsDialog.getByRole("button", { name: "Close", exact: true }).click();
  menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Restore checkpoint…", exact: true }).click();
  await expect(checkpointsDialog).toContainText("before-refactor");
  await checkpointsDialog.getByRole("button", { name: "Delete checkpoint before-refactor", exact: true }).click();
  const deleteDialog = page.getByRole("dialog", { name: "Delete before-refactor?", exact: true });
  await expect(deleteDialog).toBeVisible();
  await deleteDialog.getByRole("button", { name: "Delete checkpoint", exact: true }).click();
  await expect.poll(() => deleteCalls).toBe(1);
  await expect(checkpointsDialog).toContainText("Checkpoint deletion requested.");
  await checkpointsDialog.getByRole("button", { name: "Close", exact: true }).click();

  // When the Sandbox transitions to stopped/hibernated, Save checkpoint… and Fork hide while Restore checkpoint… stays available.
  state.running = false;
  state.detail = {
    state: "stopped", desiredState: "stopped", tone: "neutral", lastEvent: "5 min ago",
    resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
    startEligible: true, stopEligible: false, deleteEligible: true, deletionState: "unscheduled",
    shutdownAt: null, actionsAllowed: true, pending: false,
  };
  state.lifecycle = {
    stateLabel: "stopped", suspended: false, hibernated: false, hibernating: false, stopping: false,
    sleepMode: "", hibernatedMeta: "", waking: false,
    suspendEligible: false, resumeEligible: false, hibernateEligible: false,
    snapshotEligible: true, forkEligible: true,
  };
  await page.evaluate(() => document.body.dispatchEvent(new CustomEvent("codewire:live:resync")));
  menu = await openMenu(page, "More actions");
  await expect(menu.getByRole("button", { name: "Save checkpoint…", exact: true })).toBeHidden();
  await expect(menu.getByRole("button", { name: "Fork", exact: true })).toBeHidden();
  await expect(menu.getByRole("button", { name: "Restore checkpoint…", exact: true })).toBeVisible();

  expect(consoleErrors.filter((text) => !text.includes("status of 404"))).toEqual([]);
});

test("Suspend freezes the viewport without auto-resuming, and Resume keeps keyboard focus through failure and recovery", { tag: "@mobile" }, async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  let suspendCalls = 0;
  let resumeCalls = 0;
  let resumeOutcome: "error" | "ok" = "error";
  let releaseResume = () => {};
  let resumeGate = Promise.resolve();
  let desktopCalls = 0;
  await page.route("**/_fragments/desktop", async (route) => {
    desktopCalls += 1;
    await route.fulfill({ status: 200, json: { accountId: state.accountId, state: "stopped" } });
  });
  await page.route("**/_actions/sandboxes/suspend", async (route) => {
    suspendCalls += 1;
    expect(route.request().headers()["accept"]).toContain("application/json");
    state.lifecycle = {
      stateLabel: "suspended", suspended: true, hibernated: false,
      suspendEligible: false, resumeEligible: true, hibernateEligible: true,
      snapshotEligible: false, forkEligible: true,
    };
    state.notice = { kind: "none", tone: "neutral", action: "", label: "", dismissible: false, graphic: "", text: "" };
    await route.fulfill({ status: 200, json: { status: "suspended" } });
  });
  await page.route("**/_actions/sandboxes/resume", async (route) => {
    resumeCalls += 1;
    expect(route.request().headers()["accept"]).toContain("application/json");
    await resumeGate;
    if (resumeOutcome === "error") {
      await route.fulfill({ status: 502, json: { error: "suspend-refused", message: "Could not wake sandbox right now." } });
      return;
    }
    state.lifecycle = {
      stateLabel: "running", suspended: false, hibernated: false,
      suspendEligible: true, resumeEligible: false, hibernateEligible: true,
      snapshotEligible: false, forkEligible: true,
    };
    await route.fulfill({ status: 200, json: { status: "resumed" } });
  });

  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const listsBeforeSuspend = state.lists;
  const desktopBeforeSuspend = desktopCalls;

  // Click Suspend from More actions: stays in-place, detaches socket, shows minimal Resume Sandbox.
  const menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Suspend", exact: true }).click();
  await expect.poll(() => suspendCalls).toBe(1);
  await expect(page.locator("[data-sandbox-state]")).toHaveText("suspended");
  await expect(page.locator("[data-suspend-overlay]")).toBeVisible();
  const resumeBtn = page.locator("[data-suspend-resume]");
  await expect(resumeBtn).toBeVisible();
  await expect(resumeBtn).toHaveText("Resume Sandbox");
  await expect(resumeBtn.locator("svg use")).toHaveAttribute("href", /#icon-play$/);
  const viewportWidth = page.viewportSize()!.width;
  const resumeBox = (await resumeBtn.boundingBox())!;
  expect(resumeBox.x).toBeGreaterThanOrEqual(0);
  expect(resumeBox.x + resumeBox.width).toBeLessThanOrEqual(viewportWidth);
  const iconBox = (await resumeBtn.locator("svg").boundingBox())!;
  const labelBox = (await resumeBtn.locator("[data-suspend-resume-label]").boundingBox())!;
  expect(iconBox.x + iconBox.width).toBeLessThan(labelBox.x);
  expect(Math.abs(iconBox.y + iconBox.height / 2 - (labelBox.y + labelBox.height / 2))).toBeLessThanOrEqual(1);
  await expect(page.locator("[data-suspend-meta]")).toContainText(/^Paused at /);
  await expect(page.locator('[data-sandbox-actions] > button[data-sandbox-action="resume"]')).toBeHidden();
  // Active terminal socket closed and did not reconnect or re-list while suspended.
  await expect.poll(() => state.connections[0].closed).toBe(true);
  expect(state.connections.length).toBe(1);
  expect(state.lists).toBe(listsBeforeSuspend);
  // Focusing the window while suspended must never wake the Sandbox.
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect.poll(() => state.lists).toBe(listsBeforeSuspend);
  expect(desktopCalls).toBe(desktopBeforeSuspend);

  // Held failing Resume via keyboard keeps focus on Resume Sandbox and shows inline error.
  resumeGate = new Promise<void>((resolve) => { releaseResume = resolve; });
  await resumeBtn.focus();
  await page.keyboard.press("Enter");
  await expect.poll(() => resumeCalls).toBe(1);
  await expect(resumeBtn).toHaveAttribute("aria-disabled", "true");
  await expect(resumeBtn).toHaveText("Resuming…");
  await expect.poll(() => page.evaluate(() => document.activeElement === document.querySelector("[data-suspend-resume]"))).toBe(true);
  releaseResume();
  await expect(page.locator("[data-suspend-error]")).toHaveText("Could not wake sandbox right now.");
  await expect(resumeBtn).toHaveAttribute("aria-disabled", "false");
  await expect(resumeBtn).toHaveText("Resume Sandbox");
  await expect.poll(() => page.evaluate(() => document.activeElement === document.querySelector("[data-suspend-resume]"))).toBe(true);

  // Held succeeding Resume keeps focus during request, clears overlay, and reconnects terminal.
  resumeOutcome = "ok";
  resumeGate = new Promise<void>((resolve) => { releaseResume = resolve; });
  await page.keyboard.press("Enter");
  await expect.poll(() => resumeCalls).toBe(2);
  await expect(resumeBtn).toHaveAttribute("aria-disabled", "true");
  await expect.poll(() => page.evaluate(() => document.activeElement === document.querySelector("[data-suspend-resume]"))).toBe(true);
  releaseResume();
  await expect(page.locator("[data-suspend-overlay]")).toBeHidden();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await expect.poll(() => state.connections.length).toBe(2);
});

test("Suspend frost canvas covers the full terminal viewport across DPRs and resizes without clipping (#7512)", async ({ browser }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");

  for (const dpr of [1, 2, 3]) {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      deviceScaleFactor: dpr,
      colorScheme: "dark",
    });
    const page = await context.newPage();
    try {
      const state = await transport(page);
      state.sessions = [{ sessionId: sessionId(1), state: "running" }];
      await page.route("**/_fragments/desktop", async (route) => {
        await route.fulfill({ status: 200, json: { accountId: state.accountId, state: "stopped" } });
      });
      await page.route("**/_actions/sandboxes/suspend", async (route) => {
        state.lifecycle = {
          stateLabel: "suspended", suspended: true, hibernated: false,
          suspendEligible: false, resumeEligible: true, hibernateEligible: true,
          snapshotEligible: false, forkEligible: true,
        };
        state.notice = { kind: "none", tone: "neutral", action: "", label: "", dismissible: false, graphic: "", text: "" };
        await route.fulfill({ status: 200, json: { status: "suspended" } });
      });

      await openFixture(page);
      await expect.poll(() => state.connections.length).toBe(1);
      const bar = "─".repeat(20);
      const lines = Array.from({ length: 70 }, (_, idx) => {
        const tag = String(idx).padStart(3, "0");
        return `\x1b[32m[${tag}]\x1b[0m \x1b[1;36m╭${bar}╮\x1b[0m /usr/lib/python3/dist-packages/pip/_internal/operations/build/item_${tag}.py :: \x1b[33m✓ OK\x1b[0m [0123456789ABCDEF_${tag}]\r\n`;
      }).join("");
      let nextOff = 0n;
      for (let pos = 0; pos < lines.length; pos += 2048) {
        nextOff = output(state.connections[0], lines.slice(pos, pos + 2048), nextOff);
      }
      await expect(page.locator(".xterm-rows")).toContainText("item_069.py");

      const menu = await openMenu(page, "More actions");
      await menu.getByRole("button", { name: "Suspend", exact: true }).click();
      await expect(page.locator("[data-suspend-overlay]")).toBeVisible();
      await expect(page.locator("[data-suspend-fx]")).toBeVisible();

      const inspectCanvas = () => page.evaluate(() => {
        const panels = document.querySelector("[data-terminal-panels]") as HTMLElement;
        const fxLayer = document.querySelector("[data-suspend-fx]") as HTMLElement;
        const fxCanvas = document.querySelector("[data-suspend-fx-canvas]") as HTMLCanvasElement;
        const gl = fxCanvas.getContext("webgl");
        const panelsRect = panels.getBoundingClientRect();
        const layerRect = fxLayer.getBoundingClientRect();
        const canvasRect = fxCanvas.getBoundingClientRect();
        const w = gl?.drawingBufferWidth ?? 0;
        const h = gl?.drawingBufferHeight ?? 0;
        const maxTex = gl ? (gl.getParameter(gl.MAX_TEXTURE_SIZE) as number) || 4096 : 4096;
        const maxVp = gl ? (gl.getParameter(gl.MAX_VIEWPORT_DIMS) as Int32Array | null) : null;
        const maxDim = Math.max(1, Math.min(maxTex, maxVp ? maxVp[0] : maxTex, maxVp ? maxVp[1] : maxTex));
        const viewport = gl ? Array.from(gl.getParameter(gl.VIEWPORT) as Int32Array) : [];
        const read = (x: number, y: number) => {
          if (!gl || w < 1 || h < 1) return [0, 0, 0, 0];
          const px = new Uint8Array(4);
          gl.readPixels(Math.min(w - 1, Math.max(0, x)), Math.min(h - 1, Math.max(0, y)), 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
          return Array.from(px);
        };
        const quadrantContrast = (x0: number, y0: number, qw: number, qh: number) => {
          if (!gl || qw < 4 || qh < 4) return 0;
          const sw = Math.min(qw, 240);
          const sh = Math.min(qh, 160);
          const sx = Math.max(0, Math.min(w - sw, Math.floor(x0 + (qw - sw) / 2)));
          const sy = Math.max(0, Math.min(h - sh, Math.floor(y0 + (qh - sh) / 2)));
          const buf = new Uint8Array(sw * sh * 4);
          gl.readPixels(sx, sy, sw, sh, gl.RGBA, gl.UNSIGNED_BYTE, buf);
          let edges = 0;
          for (let y = 1; y < sh - 1; y += 2) {
            for (let x = 1; x < sw - 3; x += 2) {
              const i = (y * sw + x) * 4;
              const j = (y * sw + x + 2) * 4;
              const diff = Math.abs(buf[i] - buf[j]) + Math.abs(buf[i + 1] - buf[j + 1]) + Math.abs(buf[i + 2] - buf[j + 2]);
              if (diff >= 10) edges += 1;
            }
          }
          return edges;
        };
        const hw = Math.floor(w / 2);
        const hh = Math.floor(h / 2);
        return {
          dpr: window.devicePixelRatio,
          maxDim,
          panelsRect: { width: panelsRect.width, height: panelsRect.height },
          layerRect: { width: layerRect.width, height: layerRect.height },
          canvasRect: { width: canvasRect.width, height: canvasRect.height },
          attr: { width: fxCanvas.width, height: fxCanvas.height },
          gl: {
            available: Boolean(gl),
            drawingBufferWidth: w,
            drawingBufferHeight: h,
            viewport,
            corners: {
              tl: read(8, h - 8),
              tr: read(w - 8, h - 8),
              bl: read(8, 8),
              br: read(w - 8, 8),
            },
            quadrantEdges: {
              tl: quadrantContrast(0, hh, hw, h - hh),
              tr: quadrantContrast(hw, hh, w - hw, h - hh),
              bl: quadrantContrast(0, 0, hw, hh),
              br: quadrantContrast(hw, 0, w - hw, hh),
            },
          },
        };
      });

      const expectFullViewport = async () => {
        await expect.poll(async () => {
          const info = await inspectCanvas();
          const scale = Math.min(info.dpr, info.maxDim / Math.max(info.layerRect.width, 1), info.maxDim / Math.max(info.layerRect.height, 1));
          const expectedW = Math.round(info.layerRect.width * scale);
          const expectedH = Math.round(info.layerRect.height * scale);
          return {
            layerMatchesPane: Math.abs(info.layerRect.width - info.panelsRect.width) <= 1
              && Math.abs(info.layerRect.height - info.panelsRect.height) <= 1,
            canvasMatchesLayer: Math.abs(info.canvasRect.width - info.layerRect.width) <= 1
              && Math.abs(info.canvasRect.height - info.layerRect.height) <= 1,
            bufferMatchesExpected: !info.gl.available
              || (Math.abs(info.attr.width - expectedW) <= 2
                && Math.abs(info.attr.height - expectedH) <= 2
                && info.gl.drawingBufferWidth === info.attr.width
                && info.gl.drawingBufferHeight === info.attr.height
                && info.gl.viewport[0] === 0 && info.gl.viewport[1] === 0
                && info.gl.viewport[2] === info.gl.drawingBufferWidth
                && info.gl.viewport[3] === info.gl.drawingBufferHeight),
            cornersPainted: !info.gl.available
              || Object.values(info.gl.corners).every(([r, g, b, a]) => a === 255 && (r + g + b) > 0),
            allQuadrantsCarryFrostedText: !info.gl.available
              || Object.values(info.gl.quadrantEdges).every((edges) => edges > 20),
          };
        }).toEqual({
          layerMatchesPane: true,
          canvasMatchesLayer: true,
          bufferMatchesExpected: true,
          cornersPainted: true,
          allQuadrantsCarryFrostedText: true,
        });
      };

      await expectFullViewport();

      // Growing the viewport while suspended must keep the WebGL drawing buffer
      // and viewport covering 100% of the terminal without black cutoff.
      await page.setViewportSize({ width: 1520, height: 960 });
      await expectFullViewport();
    } finally {
      await context.close();
    }
  }
});

test("Suspend followed immediately by Resume without page refresh stays Resuming until live state clears suspended", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  let suspendCalls = 0;
  let resumeCalls = 0;
  await page.route("**/_actions/sandboxes/suspend", async (route) => {
    suspendCalls += 1;
    state.lifecycle = {
      stateLabel: "suspended", suspended: true, hibernated: false,
      suspendEligible: false, resumeEligible: true, hibernateEligible: true,
      snapshotEligible: false, forkEligible: true,
    };
    state.notice = { kind: "none", tone: "neutral", action: "", label: "", dismissible: false, graphic: "", text: "" };
    await route.fulfill({ status: 200, json: { status: "suspended" } });
  });
  await page.route("**/_actions/sandboxes/resume", async (route) => {
    resumeCalls += 1;
    // Simulate a quick Suspend -> Resume where ResumeEnvironment wakes the VM
    // and returns "resuming" while the guest daemon's ReportWake has not yet
    // cleared suspended_at in readiness.
    await route.fulfill({ status: 200, json: { status: "resuming" } });
  });

  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);

  const menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Suspend", exact: true }).click();
  await expect.poll(() => suspendCalls).toBe(1);
  await expect(page.locator("[data-sandbox-state]")).toHaveText("suspended");
  const resumeBtn = page.locator("[data-suspend-resume]");
  await expect(resumeBtn).toBeVisible();
  await expect(resumeBtn).toHaveText("Resume Sandbox");
  await expect.poll(() => state.connections[0].closed).toBe(true);

  const readinessBeforeResume = state.readinessReads;
  await resumeBtn.click();
  await expect.poll(() => resumeCalls).toBe(1);
  await expect.poll(() => state.readinessReads).toBeGreaterThan(readinessBeforeResume);
  // Readiness still reports suspended: true while ReportWake is in flight; the
  // button must stay "Resuming…" rather than reverting to "Resume Sandbox".
  await expect(resumeBtn).toHaveText("Resuming…");
  await expect(resumeBtn).toHaveAttribute("aria-disabled", "true");
  await expect(resumeBtn).toHaveAttribute("aria-busy", "true");
  await expect(page.locator("[data-sandbox-state]")).toHaveText("resuming…");
  await expect(page.locator("[data-suspend-error]")).toBeHidden();

  // Once ReportWake clears suspended_at and emits codewire:live:sandbox, the
  // page thaws Cryo-Frost and reconnects the terminal with no page refresh.
  state.lifecycle = {
    stateLabel: "running", suspended: false, hibernated: false,
    suspendEligible: true, resumeEligible: false, hibernateEligible: true,
    snapshotEligible: false, forkEligible: true,
  };
  await page.evaluate((envId) => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: envId } }));
  }, environment);
  await expect(page.locator("[data-suspend-overlay]")).toBeHidden();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await expect.poll(() => state.connections.length).toBe(2);
});

test("initial live handshake closes the SSR-to-SSE race for in-flight setup without re-fetching steady sandboxes", async ({ page }) => {
  const state = await transport(page);
  state.setupComplete = false;
  state.notice = {
    kind: "setup",
    text: "Setting up this Sandbox. Terminals open when setup completes.",
    tone: "neutral",
    action: "",
    label: "",
    dismissible: false,
    graphic: "",
  };
  let releaseLive = () => {};
  const liveGate = new Promise<void>((resolve) => { releaseLive = resolve; });
  await page.route("**/_events/live", async (route) => {
    await liveGate;
    await route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body: "retry: 600000\n\nevent: resync\ndata: {}\n\n",
    });
  });

  await gotoFixture(page);
  await expect.poll(() => state.readinessReads).toBe(1);
  await expect(page.locator("[data-sandbox-notice]")).toBeVisible();

  // Setup completes before /_events/live subscribes, so Watch only delivers
  // its initial resync handshake (no sandbox event).
  state.setupComplete = true;
  state.notice = { kind: "none", text: "", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" };

  await page.addScriptTag({ url: `${process.env.CODEWIRE_DESIGN_ORIGIN}/live.js` });
  releaseLive();

  await expect(page.locator("[data-sandbox-notice]")).toBeHidden();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  expect(state.readinessReads).toBe(2);

  // A subsequent live:connected on a steady Sandbox must not trigger an extra read.
  await page.evaluate(() => document.body.dispatchEvent(new CustomEvent("codewire:live:connected", { detail: {} })));
  await page.waitForTimeout(300);
  expect(state.readinessReads).toBe(2);
});

test("Resume recovers live SSE after a prior 503 fallback and clears Resuming… without page refresh (#7075)", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  let liveAttempts = 0;
  let releaseWakeEvent = () => {};
  const wakeEventGate = new Promise<void>((resolve) => { releaseWakeEvent = resolve; });
  await page.route("**/_events/live", async (route) => {
    liveAttempts += 1;
    if (liveAttempts === 1) {
      // Simulate a transient 503 during a rollout: EventSource transitions to
      // CLOSED and live.js enters fallback mode.
      await route.fulfill({ status: 503, body: "" });
      return;
    }
    // Hold the recovered stream until ReportWake clears suspended_at, then
    // deliver the real SSE sandbox frame just as /_events/live does.
    await wakeEventGate;
    await route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body: `retry: 600000\n\nevent: sandbox\ndata: ${JSON.stringify({ organization: org, environment })}\n\n`,
    });
  });
  await page.route("**/_actions/sandboxes/suspend", async (route) => {
    state.lifecycle = {
      stateLabel: "suspended", suspended: true, hibernated: false,
      hibernating: false, stopping: false, sleepMode: "suspended", hibernatedMeta: "", waking: false,
      suspendEligible: false, resumeEligible: true, hibernateEligible: true,
      snapshotEligible: false, forkEligible: true,
    };
    state.notice = { kind: "none", tone: "neutral", action: "", label: "", dismissible: false, graphic: "", text: "" };
    await route.fulfill({ status: 200, json: { status: "suspended" } });
  });
  await page.route("**/_actions/sandboxes/resume", async (route) => {
    await route.fulfill({ status: 200, json: { status: "resuming" } });
  });

  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  // Load live.js as production terminal.html does; the initial 503 drops it
  // into fallback mode.
  await page.addScriptTag({ url: `${process.env.CODEWIRE_DESIGN_ORIGIN}/live.js` });
  await expect.poll(() => liveAttempts).toBe(1);

  // Advance past the short ensure cooldown so Resume asks live.js to restore SSE.
  await page.clock.fastForward(2_500);

  const menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Suspend", exact: true }).click();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("suspended");
  const resumeBtn = page.locator("[data-suspend-resume]");
  await expect(resumeBtn).toHaveText("Resume Sandbox");
  await expect.poll(() => state.connections[0].closed).toBe(true);

  await resumeBtn.click();
  await expect(resumeBtn).toHaveText("Resuming…");
  await expect(page.locator("[data-sandbox-state]")).toHaveText("resuming…");
  // Resume must trigger live.js to reopen /_events/live rather than remaining
  // stuck in 60s fallback mode.
  await expect.poll(() => liveAttempts).toBe(2);

  // ReportWake clears suspended_at and Postgres -> LiveService -> /_events/live
  // delivers the sandbox SSE event; the UI clears Resuming… with no refresh.
  state.lifecycle = {
    stateLabel: "running", suspended: false, hibernated: false,
    hibernating: false, stopping: false, sleepMode: "", hibernatedMeta: "", waking: false,
    suspendEligible: true, resumeEligible: false, hibernateEligible: true,
    snapshotEligible: false, forkEligible: true,
  };
  releaseWakeEvent();
  await expect(page.locator("[data-suspend-overlay]")).toBeHidden();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await expect.poll(() => state.connections.length).toBe(2);
});

test("Rapid Suspend -> Resume -> Suspend -> Resume clears Suspending… and Resuming… cleanly (#7075)", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await page.route("**/_actions/sandboxes/suspend", async (route) => {
    state.lifecycle = {
      stateLabel: "suspended", suspended: true, hibernated: false,
      hibernating: false, stopping: false, sleepMode: "suspended", hibernatedMeta: "", waking: false,
      suspendEligible: false, resumeEligible: true, hibernateEligible: true,
      snapshotEligible: false, forkEligible: true,
    };
    state.notice = { kind: "none", tone: "neutral", action: "", label: "", dismissible: false, graphic: "", text: "" };
    await route.fulfill({ status: 200, json: { status: "suspended" } });
  });
  await page.route("**/_actions/sandboxes/resume", async (route) => {
    state.lifecycle = {
      stateLabel: "running", suspended: false, hibernated: false,
      hibernating: false, stopping: false, sleepMode: "", hibernatedMeta: "", waking: false,
      suspendEligible: true, resumeEligible: false, hibernateEligible: true,
      snapshotEligible: false, forkEligible: true,
    };
    await route.fulfill({ status: 200, json: { status: "resumed" } });
  });

  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);

  for (let cycle = 1; cycle <= 2; cycle += 1) {
    const menu = await openMenu(page, "More actions");
    await menu.getByRole("button", { name: "Suspend", exact: true }).click();
    await expect(page.locator("[data-sandbox-state]")).toHaveText("suspended");
    const resumeBtn = page.locator("[data-suspend-resume]");
    await expect(resumeBtn).toBeVisible();
    await expect(resumeBtn).toHaveText("Resume Sandbox");

    await resumeBtn.click();
    await expect(page.locator("[data-suspend-overlay]")).toBeHidden();
    await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
    await expect.poll(() => state.connections.length).toBe(cycle + 1);
  }
});

test("cold-loaded suspended Sandbox never opens terminal or desktop transports", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  state.lifecycle = {
    stateLabel: "suspended", suspended: true, hibernated: false,
    suspendEligible: false, resumeEligible: true, hibernateEligible: true,
    snapshotEligible: false, forkEligible: true,
  };
  state.notice = { kind: "none", tone: "neutral", action: "", label: "", dismissible: false, graphic: "", text: "" };
  let desktopCalls = 0;
  await page.route("**/_fragments/desktop", async (route) => {
    desktopCalls += 1;
    await route.fulfill({ status: 200, json: { accountId: state.accountId, state: "stopped" } });
  });

  await gotoFixture(page);
  await expect(page.locator("[data-sandbox-state]")).toHaveText("suspended");
  await expect(page.locator("[data-suspend-overlay]")).toBeVisible();
  await expect(page.locator("[data-suspend-resume]")).toHaveText("Resume Sandbox");
  // Zero terminal session lists, zero terminal WebSockets: the Sandbox stays asleep.
  expect(state.lists).toBe(0);
  expect(state.connections.length).toBe(0);
  // Desktop viewer must not wake a suspended Sandbox once readiness marks it suspended.
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  expect(state.lists).toBe(0);
  expect(state.connections.length).toBe(0);
  expect(desktopCalls).toBeLessThanOrEqual(1);
});

test("the status bar follows the selected terminal's connection", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }, { sessionId: sessionId(2), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(2);
  const bar = page.locator(".cw-workspace-statusbar");
  const shown = bar.locator("[data-terminal-session-status]:not([hidden]) [data-terminal-connection]");
  const dot = () => shown.evaluate((node) => getComputedStyle(node, "::before").backgroundColor);
  await expect(bar.locator("[data-terminal-session-status]:not([hidden])")).toHaveCount(1);
  await expect(shown).toHaveText("Connected");
  await expect(shown).toHaveAttribute("data-tone", "success");
  expect(await dot()).toBe(await tokenColor(page, "--success"));
  // Healthy Connected stays in the live region without cluttering the bar visually.
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(bar.getByRole("button")).toHaveCount(0);
  expect((await shown.boundingBox())!.width).toBeLessThanOrEqual(1);
  // Rendered text, as read: the hidden tab's group is not part of it, and no UUID clutters the footer.
  await expect.poll(() => bar.innerText()).toMatch(/^Connected\s+Last event\s+just now\s+TTL\s+off\s+EU-WEST\s+1 vCPU · 2 GiB · 10 GiB$/);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  // Transport loss: the selected tab shows Reconnecting in amber, using the bar's font, with its dot on the capitals.
  attached(state, sessionId(1))[0].route.close({ code: 1011, reason: "upstream restarted" });
  await expect(shown).toHaveText("Disconnected. Reconnecting…");
  await expect(shown).toHaveAttribute("data-tone", "warning");
  expect(await dot()).toBe(await tokenColor(page, "--warning"));
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    expect((await shown.boundingBox())!.width).toBeGreaterThan(20);
    expect(Math.abs(await capitalsOffset(shown)), `${width}`).toBeLessThanOrEqual(0.75);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(bar.getByRole("button", { name: "Reconnect", exact: true })).toBeVisible();
  // Another tab's state shows only while that tab is selected.
  await page.getByRole("tab", { name: "Terminal 2", exact: true }).click();
  await expect(shown).toHaveText("Connected");
  await expect(bar.locator("[data-terminal-session-status]:not([hidden])")).toHaveAttribute("data-terminal-session-id", sessionId(2));
  await page.getByRole("tab", { name: "Terminal 1", exact: true }).click();
  await advance(page, 1000);
  await expect.poll(() => attached(state, sessionId(1)).length).toBe(2);
  await expect(shown).toHaveText("Connected");
  await expect(shown).toHaveAttribute("data-tone", "success");
  // Output that cannot be verified detaches the tab for good, with Reconnect
  // beside its status.
  output(attached(state, sessionId(1)).at(-1)!, "out-of-order", 7n);
  await expect(shown).toHaveText("Connection closed because terminal output could not be verified.");
  await expect(bar.getByRole("button", { name: "Reconnect", exact: true })).toBeVisible();
  // A Sandbox status outage pauses it in amber, then a terminal that cannot
  // continue reads in red.
  state.statusAvailable = false;
  await sandboxChanged(page);
  await expect(shown).toHaveText("Sandbox status is unavailable. Terminal controls are paused.");
  await expect(shown).toHaveAttribute("data-tone", "warning");
  state.statusAvailable = true;
  await advance(page, 5000); // the failed read is retried 5 s later
  // The open Terminal 2 stayed attached through the outage.
  expect(attached(state, sessionId(2))).toHaveLength(1);
  await page.getByRole("tab", { name: "Terminal 2", exact: true }).click();
  await expect(shown).toHaveText("Connected");
  output(attached(state, sessionId(2))[0], "out-of-order", 7n);
  await expect(shown).toHaveText("Connection closed because terminal output could not be verified.");
  await expect(shown).toHaveAttribute("data-tone", "danger");
  expect(await dot()).toBe(await tokenColor(page, "--destructive"));
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("tabs answer the keyboard and a double-click like a desktop terminal", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }, { sessionId: sessionId(2), state: "exited" }];
  await openFixture(page);
  await expect(page.getByRole("tab")).toHaveCount(1);
  const first = page.getByRole("tab", { name: "Terminal 1", exact: true });
  const rename = page.getByRole("dialog", { name: "Rename terminal", exact: true });
  // F2 renames the focused tab and returns focus to it.
  await first.focus();
  await page.keyboard.press("F2");
  await expect(rename.getByLabel("Terminal name", { exact: true })).toBeFocused();
  await rename.getByLabel("Terminal name", { exact: true }).fill("Build");
  await page.keyboard.press("Enter");
  const build = page.getByRole("tab", { name: "Build", exact: true });
  await expect(build).toBeFocused();
  // A double-click on the selected tab renames it too.
  await build.dblclick();
  await expect(rename).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(build).toBeFocused();
  // Delete asks before closing a live shell, and Escape keeps it.
  await page.keyboard.press("Delete");
  const close = page.getByRole("dialog", { name: "Close terminal?", exact: true });
  await expect(close.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(close).toBeHidden();
  await expect(build).toBeFocused();
  await expect(page.getByRole("button", { name: "Close Build", exact: true })).toBeVisible();
  expect(state.stops).toBe(0);
  // An ended session's tab is removed from this browser without a stop.
  await (await openMenu(page, "Terminal actions")).getByLabel("Existing terminal", { exact: true }).selectOption(sessionId(2));
  await (await terminalAction(page, "Open terminal")).click();
  const ended = page.getByRole("tab", { name: "Terminal 2", exact: true });
  await expect(ended).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("button", { name: "Remove Terminal 2 tab", exact: true })).toBeVisible();
  await ended.focus();
  await page.keyboard.press("Delete");
  await expect(page.getByRole("tab")).toHaveCount(1);
  await expect(build).toBeFocused();
  await expect(page.locator("[data-terminal-message]")).toHaveText("Tab removed from this browser. No terminal stop was requested.");
  expect(state.stops).toBe(0);
  expect(state.launches).toBe(0);
});

test("the selected tab stays in view when the window narrows", async ({ page }) => {
  const state = await transport(page);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openFixture(page);
  await automaticTerminal(page, state);
  for (let count = 2; count <= 3; count += 1) {
    await newTerminalTab(page);
    await expect(page.getByRole("tab")).toHaveCount(count);
  }
  const selected = page.getByRole("tab", { selected: true });
  await expect(selected).toHaveAccessibleName("Terminal 3");
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(selected).toBeInViewport({ ratio: 1 });
});

test("workspace menus close after an in-place action and stay open behind a dialog", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(9), state: "running" }];
  await openFixture(page);
  await expect(page.getByRole("tab")).toHaveCount(1);
  const more = menuOf(page, "More actions");
  const terminalMenu = menuOf(page, "Terminal actions");
  // Rename opens a dialog, so its menu stays open to take focus back.
  const rename = await terminalAction(page, "Rename terminal");
  await rename.click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Rename terminal", exact: true })).toBeHidden();
  await expect(terminalMenu).toHaveJSProperty("open", true);
  await expect(rename).toBeFocused();
  await (await terminalAction(page, "Refresh sessions")).click();
  await expect(terminalMenu).toHaveJSProperty("open", false);
  await expect(terminalMenu.locator(":scope > summary")).toBeFocused();
  // On a phone the More actions panel covers the tab bar while it is open;
  // once it closes, the tab bar is in reach again.
  await page.setViewportSize({ width: 390, height: 844 });
  const panel = (await openMenu(page, "More actions")).locator(":scope > .cw-menu-panel");
  const box = (await panel.boundingBox())!;
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(390);
  await page.keyboard.press("Escape");
  await expect(more).toHaveJSProperty("open", false);
  await newTerminalTab(page);
  await expect(page.getByRole("tab")).toHaveCount(2);
  expect(state.launches).toBe(1);
  expect(state.stops).toBe(0);
});

async function holdRenderCallbacks(page: Page) {
  await page.addInitScript(() => {
    type Presentation = { terminal: { write(data: string | Uint8Array, callback?: () => void): void } };
    type Factory = { open(...args: unknown[]): Presentation };
    const state = { hold: true, throwNext: false, writes: [] as string[], callbacks: [] as Array<() => void>,
      releaseOne() { this.callbacks.shift()?.(); }, release() {
      this.hold = false;
      for (const callback of this.callbacks.splice(0)) callback();
    } };
    (window as unknown as { terminalTestWrites: typeof state }).terminalTestWrites = state;
    Object.defineProperty(window, "CodewireTerminalPresentation", { configurable: true, set(factory: Factory) {
      Object.defineProperty(window, "CodewireTerminalPresentation", { configurable: true, value: {
        ...factory, open(...args: unknown[]) {
          const presentation = factory.open(...args);
          const write = presentation.terminal.write.bind(presentation.terminal);
          presentation.terminal.write = (data, callback) => {
            if (state.throwNext) { state.throwNext = false; throw new Error("Synthetic renderer failure"); }
            state.writes.push(typeof data === "string" ? data : new TextDecoder().decode(data));
            write(data, () => {
              if (!callback) return;
              if (state.hold) state.callbacks.push(callback); else callback();
            });
          };
          return presentation;
        },
      } });
    } });
  });
}

// Control drainage from outside the product. Actual frame delivery still uses
// Playwright's WebSocket route; this models only the browser's pending buffer.
function gap(connection: Connection, requested: bigint, retained: bigint) {
  connection.route.send(JSON.stringify({ type: "historyGap", requestedOffset: String(requested), retainedStartOffset: String(retained) }));
}

async function heldWrites(page: Page) {
  return page.evaluate(() => {
    const state = (window as unknown as { terminalTestWrites: { writes: string[]; callbacks: unknown[] } }).terminalTestWrites;
    return { writes: state.writes, callbacks: state.callbacks.length };
  });
}

async function releaseOneWrite(page: Page) {
  await page.evaluate(() => (window as unknown as { terminalTestWrites: { releaseOne(): void } }).terminalTestWrites.releaseOne());
}

test("old output, history gap and recent output render serially before final settled state", async ({ page }) => {
  await holdRenderCallbacks(page);
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const oldEnd = output(state.connections[0], "old-output\r\n");
  gap(state.connections[0], oldEnd, 4096n);
  const recentEnd = output(state.connections[0], "recent-output\r\n", 4096n);
  state.connections[0].route.send(JSON.stringify({ type: "status", state: "exited", exitCode: 0 }));
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  expect((await heldWrites(page)).writes).toEqual(["old-output\r\n"]);
  await expect(page.locator("[data-terminal-history-gap]")).toBeHidden();
  await expect(page.locator("[data-terminal-root]")).toHaveAttribute("data-terminal-settled", "false");
  await releaseOneWrite(page);
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  await expect(page.locator("[data-terminal-history-gap]")).toBeVisible();
  expect((await heldWrites(page)).writes[1]).toContain("Older terminal output is unavailable");
  await expect.poll(() => state.connections[0].frames.filter((frame) => frame.type === "ack").map((frame) => frame.offset)).toEqual([String(oldEnd)]);
  await releaseOneWrite(page);
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  expect((await heldWrites(page)).writes[2]).toBe("recent-output\r\n");
  await expect.poll(() => state.connections[0].frames.filter((frame) => frame.type === "ack").map((frame) => frame.offset)).toEqual([String(oldEnd), "4096"]);
  await expect(page.locator("[data-terminal-root]")).toHaveAttribute("data-terminal-settled", "false");
  await releaseOneWrite(page);
  await expect.poll(() => state.connections[0].frames.filter((frame) => frame.type === "ack").map((frame) => frame.offset)).toEqual([String(oldEnd), "4096", String(recentEnd)]);
  await expect(page.locator("[data-terminal-root]")).toHaveAttribute("data-terminal-settled", "true");
  await expect(page.locator("[data-terminal-connection]")).toHaveText("Exited with code 0");
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("reconnect drains queued history gaps without ACKing the replacement socket", async ({ page }) => {
  await page.clock.install();
  await holdRenderCallbacks(page);
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const oldEnd = output(state.connections[0], "old\r\n");
  gap(state.connections[0], oldEnd, 4096n);
  const end = output(state.connections[0], "recent\r\n", 4096n);
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  await dropConnection(page, state.connections[0]);
  await page.getByRole("button", { name: "Reconnect", exact: true }).click();
  await page.clock.resume();
  await expect.poll(() => state.lists).toBe(2);
  for (let index = 0; index < 3; index += 1) {
    await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
    expect(state.connections.length).toBe(1);
    await releaseOneWrite(page);
  }
  await expect.poll(() => state.connections.length).toBe(2);
  expect(state.connections[1].url.searchParams.get("output_offset")).toBe(String(end));
  expect(state.connections.flatMap((connection) => connection.frames).some((frame) => frame.type === "ack")).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("queued final rendering cannot overwrite a later protocol rejection", async ({ page }) => {
  await holdRenderCallbacks(page);
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const cursor = output(state.connections[0], "queued-before-final\r\n");
  state.connections[0].route.send(JSON.stringify({ type: "status", state: "exited", exitCode: 0 }));
  output(state.connections[0], "invalid-after-final\r\n", cursor);
  await expect(page.locator("[data-terminal-connection]")).toContainText("could not be verified");
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  await releaseOneWrite(page);
  await expect(page.locator("[data-terminal-root]")).toHaveAttribute("data-terminal-settled", "true");
  await expect(page.locator("[data-terminal-connection]")).toContainText("could not be verified");
  expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("clean final socket closure drains output before publishing the exact exit status", async ({ page }) => {
  await holdRenderCallbacks(page);
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "last-output\r\n");
  state.connections[0].route.send(JSON.stringify({ type: "status", state: "exited", exitCode: 7 }));
  state.connections[0].route.close({ code: 1000, reason: "finished" });
  await expect(page.locator("[data-terminal-connection]")).toHaveText("Rendering terminal output…");
  await expect(page.locator("[data-terminal-root]")).toHaveAttribute("data-terminal-settled", "false");
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  await releaseOneWrite(page);
  await expect(page.locator("[data-terminal-connection]")).toHaveText("Exited with code 7");
  await expect(page.locator("[data-terminal-root]")).toHaveAttribute("data-terminal-settled", "true");
  expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("abnormal final socket closure remains visible after queued output drains", async ({ page }) => {
  await holdRenderCallbacks(page);
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "output-before-transport-failure\r\n");
  state.connections[0].route.send(JSON.stringify({ type: "status", state: "exited", exitCode: 0 }));
  state.connections[0].route.close({ code: 1008, reason: "invalid upstream" });
  await expect(page.locator("[data-terminal-connection]")).toContainText("could be confirmed");
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  await releaseOneWrite(page);
  await expect(page.locator("[data-terminal-root]")).toHaveAttribute("data-terminal-settled", "true");
  await expect(page.locator("[data-terminal-connection]")).toContainText("could be confirmed");
  expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

for (const retire of ["replay", "account-change"] as const) {
  test(`${retire} cancels queued renders and late callbacks cannot mutate the new presentation`, async ({ page }) => {
    await holdRenderCallbacks(page);
    const state = await transport(page);
    state.sessions = [{ sessionId: sessionId(1), state: "running" }];
    await openFixture(page);
    await expect.poll(() => state.connections.length).toBe(1);
    const oldEnd = output(state.connections[0], "old-epoch\r\n");
    gap(state.connections[0], oldEnd, 4096n);
    output(state.connections[0], "must-not-render\r\n", 4096n);
    await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
    if (retire === "replay") {
      await (await terminalAction(page, "Replay recent output")).click();
    } else {
      state.accountId = "account-b";
      state.sessions = [{ sessionId: sessionId(2), state: "running" }];
      await (await terminalAction(page, "Refresh sessions")).click();
    }
    await expect.poll(() => state.connections.length).toBe(2);
    expect(state.connections[1].url.searchParams.get("output_offset")).toBe("0");
    await releaseOneWrite(page);
    expect((await heldWrites(page)).writes).toEqual(["old-epoch\r\n"]);
    await expect(page.locator("[data-terminal-history-gap]")).toBeHidden();
    const newEnd = output(state.connections[1], "new-epoch\r\n");
    await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
    await releaseOneWrite(page);
    await expect.poll(() => state.connections[1].frames.filter((frame) => frame.type === "ack").map((frame) => frame.offset)).toEqual([String(newEnd)]);
    expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
    expect(state.stops).toBe(0);
  });
}

test("unrendered history gap frames are bounded without ACK or shell mutation", async ({ page }) => {
  await holdRenderCallbacks(page);
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  for (let index = 0; index < 65; index += 1) gap(state.connections[0], BigInt(index), BigInt(index + 1));
  await expect(page.locator("[data-terminal-connection]")).toContainText("could not be verified");
  expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

for (const [requested, retained] of [[1n, 4096n], [0n, 0n]] as const) {
  test(`invalid gap ${requested} to ${retained} cannot render or advance the cursor`, async ({ page }) => {
    await holdRenderCallbacks(page);
    const state = await transport(page);
    state.sessions = [{ sessionId: sessionId(1), state: "running" }];
    await openFixture(page);
    await expect.poll(() => state.connections.length).toBe(1);
    gap(state.connections[0], requested, retained);
    await expect(page.locator("[data-terminal-connection]")).toContainText("could not be verified");
    expect((await heldWrites(page)).writes).toEqual([]);
    await expect(page.locator("[data-terminal-history-gap]")).toBeHidden();
    expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  });
}

test("a queued write failing during reconnect cannot admit a replacement transport", async ({ page }) => {
  await page.clock.install();
  await holdRenderCallbacks(page);
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const first = output(state.connections[0], "first\r\n");
  output(state.connections[0], "throws-on-drain\r\n", first);
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  await dropConnection(page, state.connections[0]);
  await page.getByRole("button", { name: "Reconnect", exact: true }).click();
  await page.clock.resume();
  await expect.poll(() => state.lists).toBe(2);
  await page.evaluate(() => { (window as unknown as { terminalTestWrites: { throwNext: boolean } }).terminalTestWrites.throwNext = true; });
  await releaseOneWrite(page);
  await expect(page.locator("[data-terminal-connection]")).toContainText("could not be rendered");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeDisabled();
  expect(state.connections.length).toBe(1);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("a synchronous renderer failure resolves the old queue and permits explicit replay", async ({ page }) => {
  await holdRenderCallbacks(page);
  const failures: string[] = [];
  page.on("pageerror", (error) => failures.push(error.message));
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await page.evaluate(() => { (window as unknown as { terminalTestWrites: { throwNext: boolean } }).terminalTestWrites.throwNext = true; });
  output(state.connections[0], "failed-write");
  await expect(page.locator("[data-terminal-connection]")).toContainText("could not be rendered");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeDisabled();
  await (await terminalAction(page, "Replay recent output")).click();
  await expect.poll(() => state.connections.length).toBe(2);
  const end = output(state.connections[1], "recovered\r\n");
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  await releaseOneWrite(page);
  await expect.poll(() => state.connections[1].frames.some((frame) => frame.type === "ack" && frame.offset === String(end))).toBe(true);
  expect(failures).toEqual([]);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

// Installed before the page loads, so it also controls the automatic terminal's socket.
async function controlledSendBuffer(page: Page, tail: number | null = null) {
  await page.addInitScript((tail) => {
    const Native = WebSocket;
    const state = { buffered: 0, tail, sizes: [] as number[] };
    (window as unknown as { terminalTestBuffer: typeof state }).terminalTestBuffer = state;
    window.WebSocket = class extends Native {
      constructor(url: string | URL, protocols?: string | string[]) {
        super(url, protocols);
        Object.defineProperty(this, "bufferedAmount", { configurable: true, get: () => state.buffered });
        const send = this.send.bind(this);
        this.send = (data) => {
          if (typeof data !== "string") throw new Error("Expected a JSON terminal frame");
          const bytes = new TextEncoder().encode(data).length;
          send(data);
          state.sizes.push(bytes);
          state.buffered = state.tail === null ? state.buffered + bytes : Math.min(state.tail, state.buffered + bytes);
        };
      }
    };
  }, tail);
}

test("continuous partial drainage does not count already transmitted frames toward the limit", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await controlledSendBuffer(page, 8);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.some((frame) => frame.type === "resize")).toBe(true);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  const input = page.getByRole("textbox", { name: "Terminal input" });
  await input.focus();
  for (let index = 0; index < 80; index += 1) {
    await page.keyboard.insertText("é");
    await page.clock.runFor(20);
  }
  await expect.poll(() => state.connections[0].frames.filter((frame) => frame.type === "input").length).toBe(80);
  await expectAttached(page);
  expect(state.stops).toBe(0);
});

test("a genuinely full frame queue pauses and reconnects automatically without replaying input", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await controlledSendBuffer(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await page.getByRole("textbox", { name: "Terminal input" }).focus();
  const initialFrames = state.connections[0].frames.length;
  for (let index = initialFrames; index < 64; index += 1) {
    await page.keyboard.insertText("x");
    await page.clock.runFor(20);
  }
  await expect.poll(() => state.connections[0].frames.length).toBe(64);
  await page.keyboard.insertText("not-sent");
  const connection = page.locator("[data-terminal-connection]");
  await expect(connection).toHaveText("Connection paused. Some input may not have arrived and will not be resent. Reconnecting…");
  expect(state.connections[0].frames).toHaveLength(64);
  await page.evaluate(() => { (window as unknown as { terminalTestBuffer: { buffered: number } }).terminalTestBuffer.buffered = 0; });
  await page.clock.runFor(999);
  await expect(connection).toContainText("Reconnecting…");
  expect(state.connections).toHaveLength(1);
  await page.clock.runFor(1);
  await expect.poll(() => state.connections.length).toBe(2);
  expect(state.connections[1].url.searchParams.get("session_id")).toBe(sessionId(1));
  await expectAttached(page);
  expect(state.connections[1].frames.some((frame) => frame.type === "input")).toBe(false);
  expect(state.connections[0].frames.filter((frame) => frame.data === "not-sent")).toHaveLength(0);
  expect(state.stops).toBe(0);
});

test("fast multibyte keystrokes batch once in order and continuous typing cannot delay the flush", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await controlledSendBuffer(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await page.getByRole("textbox", { name: "Terminal input" }).focus();
  const inputFrames = () => state.connections[0].frames.filter((frame) => frame.type === "input").map((frame) => frame.data);
  for (let index = 0; index < 80; index += 1) await page.keyboard.insertText("é");
  expect(inputFrames()).toEqual([]);
  await page.clock.runFor(8);
  await page.keyboard.insertText("a");
  await page.clock.runFor(8);
  await expect.poll(inputFrames).toEqual(["é".repeat(80) + "a"]);
  await page.keyboard.insertText("b");
  await page.clock.runFor(8);
  await page.keyboard.insertText("c");
  await page.clock.runFor(8);
  await expect.poll(inputFrames).toEqual(["é".repeat(80) + "a", "bc"]);
  await expectAttached(page);
  expect(state.stops).toBe(0);
});

for (const transition of ["disconnect", "stopping", "exited"] as const) {
  test(`staged input is discarded on ${transition} without replay or a spurious deadline`, async ({ page }) => {
    await page.clock.install();
    const state = await transport(page);
    await openFixture(page);
    await automaticTerminal(page, state);
    await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);
    await page.clock.pauseAt(new Date(Date.now() + 1000));
    await page.getByRole("textbox", { name: "Terminal input" }).focus();
    await page.keyboard.insertText("abandoned");
    if (transition === "disconnect") {
      // The connection drops; Reconnect acts before the paused automatic retry.
      state.connections[0].route.close({ code: 1011, reason: "upstream restarted" });
      await page.getByRole("button", { name: "Reconnect", exact: true }).click();
      await expect.poll(() => state.connections.length).toBe(2);
    } else {
      state.connections[0].route.send(JSON.stringify({ type: "status", state: transition }));
      await expect(page.locator("[data-terminal-connection]")).toHaveText(transition === "stopping" ? "Stopping…" : "Exited");
      if (transition === "stopping") {
        state.connections[0].route.send(JSON.stringify({ type: "status", state: "running" }));
        await expect(page.locator("[data-terminal-connection]")).toHaveText("Connected");
        await page.keyboard.insertText("new-input");
      }
    }
    await page.clock.runFor(6000);
    await expect.poll(() => state.connections.flatMap((connection) => connection.frames.filter((frame) => frame.type === "input").map((frame) => frame.data)))
      .toEqual(transition === "stopping" ? ["new-input"] : []);
    if (transition === "exited") await expect(page.locator("[data-terminal-connection]")).toHaveText("Exited");
    else await expectAttached(page);
    expect(state.stops).toBe(0);
  });
}

test("a staged frame reserves capacity against newer output acknowledgements", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await controlledSendBuffer(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await page.getByRole("textbox", { name: "Terminal input" }).focus();
  for (let index = state.connections[0].frames.length; index < 63; index += 1) {
    await page.keyboard.insertText("x");
    await page.clock.runFor(20);
  }
  await expect.poll(() => state.connections[0].frames.length).toBe(63);
  await page.keyboard.insertText("reserved");
  output(state.connections[0], "acknowledge");
  await expect(page.locator("[data-terminal-connection]")).toContainText("will not be resent");
  expect(state.connections[0].frames).toHaveLength(63);
  await page.clock.runFor(20);
  await expect(page.getByRole("tabpanel")).toContainText("acknowledge");
  expect(state.connections[0].frames.some((frame) => frame.data === "reserved")).toBe(false);
  expect(state.stops).toBe(0);
});

test("staged encoded bytes reserve capacity against newer output acknowledgements", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await controlledSendBuffer(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await page.getByRole("textbox", { name: "Terminal input" }).focus();
  for (let index = 0; index < 15; index += 1) {
    await page.keyboard.insertText("x".repeat(16384));
    await page.clock.runFor(20);
  }
  await expect.poll(() => state.connections[0].frames.filter((frame) => frame.type === "input").length).toBe(15);
  const sentBytes = state.connections[0].frames.reduce((sum, frame) => sum + Buffer.byteLength(JSON.stringify(frame)), 0);
  const remaining = 262144 - sentBytes - Buffer.byteLength(JSON.stringify({ type: "input", data: "" })) - 1;
  expect(remaining).toBeGreaterThan(0);
  expect(remaining).toBeLessThan(16384);
  await page.keyboard.insertText("y".repeat(remaining));
  output(state.connections[0], "acknowledge");
  await expect(page.locator("[data-terminal-connection]")).toContainText("will not be resent");
  await page.clock.runFor(20);
  await expect(page.getByRole("tabpanel")).toContainText("acknowledge");
  expect(state.connections[0].frames.filter((frame) => frame.type === "input")).toHaveLength(15);
  expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  expect(state.stops).toBe(0);
});

test("staged input retains its older deadline when an ACK overtakes it on the wire", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await controlledSendBuffer(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await page.evaluate(() => { (window as unknown as { terminalTestBuffer: { buffered: number } }).terminalTestBuffer.buffered = 0; });
  await page.getByRole("textbox", { name: "Terminal input" }).focus();
  await page.keyboard.insertText("older");
  await page.clock.runFor(8);
  output(state.connections[0], "ack");
  await expect.poll(() => state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(true);
  await page.clock.runFor(8);
  await expect.poll(() => state.connections[0].frames.filter((frame) => ["ack", "input"].includes(String(frame.type))).map((frame) => frame.type))
    .toEqual(["ack", "input"]);
  await page.clock.runFor(4983);
  await expectAttached(page);
  await page.clock.runFor(1);
  await expect(page.locator("[data-terminal-connection]")).toContainText("will not be resent");
  expect(state.stops).toBe(0);
});

test("send deadlines follow the oldest outstanding frame and partial progress cannot renew them", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await controlledSendBuffer(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);
  await page.clock.fastForward(2000);
  await page.getByRole("textbox", { name: "Terminal input" }).focus();
  await page.keyboard.insertText("é");
  await expect.poll(() => state.connections[0].frames.some((frame) => frame.type === "input")).toBe(true);
  await page.evaluate(() => {
    const buffer = (window as unknown as { terminalTestBuffer: { buffered: number; sizes: number[] } }).terminalTestBuffer;
    buffer.buffered = buffer.sizes.at(-1)!;
  });
  await page.clock.fastForward(3200);
  await expectAttached(page);
  await page.evaluate(() => { (window as unknown as { terminalTestBuffer: { buffered: number } }).terminalTestBuffer.buffered -= 1; });
  await page.clock.fastForward(2100);
  await expect(page.locator("[data-terminal-connection]")).toContainText("will not be resent");
  await page.evaluate(() => { (window as unknown as { terminalTestBuffer: { buffered: number } }).terminalTestBuffer.buffered = 0; });
  await page.getByRole("button", { name: "Reconnect", exact: true }).click();
  await expect.poll(() => state.connections.length).toBe(2);
  await expectAttached(page);
  // The reconnected socket drains everything it sends, including a late
  // resize under load, so no frame is outstanding when the clock jumps.
  await page.evaluate(() => {
    const buffer = (window as unknown as { terminalTestBuffer: { buffered: number; tail: number | null } }).terminalTestBuffer;
    buffer.buffered = 0;
    buffer.tail = 0;
  });
  await page.clock.fastForward(6000);
  await expectAttached(page);
  expect(state.connections[1].frames.some((frame) => frame.type === "input")).toBe(false);
  // Manual Reconnect replaced the pending automatic attempt; one transport remains.
  expect(state.connections).toHaveLength(2);
  expect(state.stops).toBe(0);
});

test("genuine encoded bytes are bounded before the frame cap is reached", async ({ page }) => {
  const state = await transport(page);
  await controlledSendBuffer(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);
  await page.getByRole("textbox", { name: "Terminal input" }).focus();
  for (let index = 0; index < 16; index += 1) await page.keyboard.insertText("é".repeat(8192));
  await expect(page.locator("[data-terminal-connection]")).toContainText("will not be resent");
  const encodedBytes = state.connections[0].frames.reduce((total, frame) => total + Buffer.byteLength(JSON.stringify(frame)), 0);
  expect(encodedBytes).toBeLessThanOrEqual(262144);
  expect(encodedBytes).toBeGreaterThan(245760);
  expect(state.connections[0].frames.length).toBeLessThan(64);
  expect(state.connections[0].frames.filter((frame) => frame.type === "input")).toHaveLength(15);
  expect(state.stops).toBe(0);
});

test("terminal tabs after the first launch explicitly, retain separate displays and bound the visible tab set", { tag: "@mobile" }, async ({ page }) => {
  const state = await transport(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  const rename = await terminalAction(page, "Rename terminal");
  await expect(page.locator(".cw-terminal-tabs-bar").getByRole("button", { name: "Rename terminal", exact: true })).toHaveCount(1);
  output(state.connections[0], "first-terminal-output\r\n");
  await expect(page.getByRole("tabpanel")).toContainText("first-terminal-output");
  await renameTerminal(page, "Build");
  await expect(rename).toBeFocused();
  await expect(page.getByRole("tabpanel").getByRole("button", { name: "Rename terminal", exact: true })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Build", exact: true })).toBeVisible();
  expect(state.launches).toBe(1);
  expect(state.connections).toHaveLength(1);
  await newTerminalTab(page);
  await expect.poll(() => state.connections.length).toBe(2);
  output(state.connections[1], "second-terminal-output\r\n");
  await expect(page.getByRole("tabpanel")).toContainText("second-terminal-output");
  await expect(page.getByRole("tabpanel")).not.toContainText("first-terminal-output");
  await page.getByRole("tab", { name: "Build", exact: true }).click();
  await expect(page.getByRole("tabpanel")).toContainText("first-terminal-output");
  await page.getByRole("tab", { name: "Build", exact: true }).press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Terminal 2", exact: true })).toBeFocused();
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: new URL(page.url()).origin });
  for (const [name, text] of [["Build", "first-terminal-output"], ["Terminal 2", "second-terminal-output"]]) {
    await page.getByRole("tab", { name, exact: true }).click();
    const panel = page.getByRole("tabpanel");
    const copyStatus = page.locator("[data-terminal-session-status]:not([hidden]) [data-terminal-copy-status]");
    await expect(await terminalAction(page, "Copy selection")).toBeDisabled();
    // Keep the empty live region in the accessibility tree, without reserving
    // a blank status-bar place before its first clipboard announcement.
    await expect(copyStatus).not.toHaveCSS("display", "none");
    await page.keyboard.press("Escape");
    const renderedOutput = panel.locator(".xterm-rows").getByText(text, { exact: true });
    // Switching tabs can schedule a fit/repaint. Copy the visible rendered
    // output, not stale row text while that presentation is still hidden.
    await expect(renderedOutput).toBeVisible();
    // A repaint between the visibility check and the measurement can briefly
    // detach the row, so wait for a real box rather than assume one.
    const measured = { box: null as Awaited<ReturnType<typeof renderedOutput.boundingBox>> };
    await expect.poll(async () => (measured.box = await renderedOutput.boundingBox())).not.toBeNull();
    const bounds = measured.box;
    if (!bounds) throw new Error("rendered terminal output has no bounding box");
    await page.mouse.move(bounds.x, bounds.y + bounds.height / 2);
    await page.mouse.down();
    await page.mouse.move(bounds.x + bounds.width, bounds.y + bounds.height / 2, { steps: 12 });
    await page.mouse.up();
    const copy = await terminalAction(page, "Copy selection");
    await expect(copy).toBeEnabled();
    await copy.click();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(text);
    await expect(copyStatus).toHaveText("Selection copied.");
  }
  for (let count = 3; count <= 8; count += 1) {
    await newTerminalTab(page);
    await expect(page.getByRole("tab")).toHaveCount(count);
  }
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeInViewport();
  // The limit is explained where it applies, not only by a disabled button.
  const limit = page.locator("[data-terminal-limit]");
  await expect(limit).toHaveText("Up to 8 terminals can be open at once. Close one to open another.");
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toHaveAccessibleDescription("Up to 8 terminals can be open at once. Close one to open another.");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  const stored = await page.evaluate(() => ({ ...sessionStorage }));
  const references = JSON.parse(stored[`${prefix}account-a:${org}:${environment}`]);
  expect(Object.keys(references).sort()).toEqual(["accountId", "activeSessionId", "environmentId", "labels", "organizationId", "sessions", "version"]);
  expect(references.sessions).toEqual(Array.from({ length: 8 }, (_, index) => sessionId(index + 1)));
  expect(references.labels).toEqual(Array.from({ length: 8 }, (_, index) => ({ sessionId: sessionId(index + 1), label: index ? `Terminal ${index + 1}` : "Build" })));
  expect(JSON.stringify(stored)).not.toContain("terminal-output");
  expect(JSON.stringify(stored)).not.toContain("csrf");
  await page.getByRole("tab", { name: "Build", exact: true }).click();
  await artifactScreenshot(page, "durable-terminal-tabs.png", { fullPage: true });
  expect(state.stops).toBe(0);
});


test("the tab limit note appears only at the limit", async ({ page }) => {
  const state = await transport(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  const limit = page.locator("[data-terminal-limit]");
  const create = page.getByRole("button", { name: "New tab", exact: true });
  for (let count = 2; count <= 8; count += 1) {
    await expect(limit).toBeHidden();
    await expect(create).not.toHaveAttribute("aria-describedby");
    await newTerminalTab(page);
    await expect(page.getByRole("tab")).toHaveCount(count);
  }
  await expect(limit).toBeVisible();
  await closeSelected(page);
  await expect(page.getByRole("tab")).toHaveCount(7);
  await expect(limit).toBeHidden();
  await expect(create).toBeEnabled();
  expect(state.stops).toBe(1);
});

test("a terminal refused at the session limit says so and leaves the Tab Home Page usable", async ({ page }) => {
  const state = await transport(page);
  state.launchFailure = "limit";
  await openFixture(page);
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toBeVisible();
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]').click();
  await expect(page.locator("[data-terminal-message]")).toHaveText("This Sandbox has reached its terminal session limit. Close a terminal you no longer need, then try again.");
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  expect(state.launches).toBe(1);
  // Trying Terminal again once a slot frees opens the terminal in place of the Home tab.
  state.launchFailure = "";
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]').click();
  await expect(page.getByRole("tab", { name: "Terminal 1", exact: true })).toBeVisible();
  await expect.poll(() => state.connections.length).toBe(1);
  expect(state.launches).toBe(2);
});

test("the Close terminal dialog dismisses from its backdrop and Escape without stopping the shell", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const close = page.getByRole("button", { name: "Close Terminal 1", exact: true });
  const dialog = page.getByRole("dialog", { name: "Close terminal?", exact: true });
  await close.click();
  await expect(dialog).toBeVisible();
  await page.mouse.click(4, 4);
  await expect(dialog).toBeHidden();
  await expect(close).toBeFocused();
  await close.click();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("tab")).toHaveCount(1);
  expect(state.stops).toBe(0);
});

test("an ended session offers Replay, not Reconnect", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "last-output\r\n");
  state.connections[0].route.send(JSON.stringify({ type: "status", state: "exited", exitCode: 0 }));
  await expect(page.locator("[data-terminal-connection]")).toHaveText("Exited with code 0");
  // The session inventory reports the exit too, as the daemon does.
  state.sessions = [{ sessionId: sessionId(1), state: "exited" }];
  state.connections[0].route.close({ code: 1000, reason: "finished" });
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeDisabled();
  await expect(await terminalAction(page, "Replay recent output")).toBeEnabled();
  expect(state.launches).toBe(0);
});

test("a failed Sandbox operation is announced and Start retries it", async ({ page }) => {
  const state = await transport(page);
  state.running = false;
  state.detail = { state: "error", desiredState: "started", tone: "danger", lastEvent: "just now",
    resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
    startEligible: true, stopEligible: false, deleteEligible: true, actionsAllowed: true, pending: false,
    deletionState: "unscheduled", shutdownAt: null };
  await openFixture(page);
  const status = page.locator("[data-sandbox-observation-status]");
  await expect(status).toHaveText("The Sandbox operation failed. Choose Start to try again.");
  await expect(page.getByRole("button", { name: "Start", exact: true })).toBeEnabled();
  state.detail = { ...state.detail, startEligible: false };
  await checkReadinessNow(page);
  await expect(status).toHaveText("The Sandbox operation failed. No action was retried; its status here updates on its own.");
  expect(state.launches).toBe(0);
});

const deletingDetail: Detail = { state: "destroying", desiredState: "destroyed", tone: "warning", lastEvent: "just now",
  resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
  startEligible: false, stopEligible: false, deleteEligible: false, actionsAllowed: true, pending: true,
  deletionState: "unscheduled", shutdownAt: null };

// A Sandbox being deleted hides its terminal, so do not wait for terminal controls.
async function openDeletingFixture(page: Page) {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/terminal-tabs.html`);
}

test("a Sandbox deleted while its page is open ends with a way back and no dead controls", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.running = false;
  state.detail = deletingDetail;
  const polls: string[] = [];
  page.on("request", (request) => { if (request.url().includes("/_fragments/terminal-readiness")) polls.push(request.url()); });
  await openDeletingFixture(page);
  const status = page.locator("[data-sandbox-observation-status]");
  const panel = page.locator("[data-sandbox-deleted]");
  await expect(status).toBeHidden();
  await expect(panel).toBeVisible();
  await expect(panel).toHaveAttribute("data-deletion-mode", "deleting");
  await expect(panel.locator("[data-deletion-progress]")).toContainText("Deleting Sandbox…");
  await expect(panel.locator("[data-sandbox-deleted-action]")).toBeHidden();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("deleting…");
  await expect(page.locator("[data-sandbox-actions]")).toBeHidden();
  await expect(page.getByRole("region", { name: "Sandbox terminal", exact: true })).toBeHidden();
  state.detail = { ...deletingDetail, state: "destroyed", tone: "neutral", pending: false };
  await sandboxChanged(page);
  await expect(status).toBeHidden();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("deleted");
  await expect(panel).toBeVisible();
  await expect(panel).toHaveAttribute("data-deletion-mode", "deleted");
  await expect(panel.getByRole("heading", { name: "This Sandbox was deleted", exact: true })).toBeVisible();
  await expect(panel.getByRole("link", { name: "Back to Sandboxes", exact: true }))
    .toHaveAttribute("href", "sandboxes.html?search=quiet-mesa&state=running");
  await expect(page.locator("[data-sandbox-actions]")).toBeHidden();
  await expect(page.getByRole("region", { name: "Sandbox terminal", exact: true })).toBeHidden();
  // Deletion is final: the page stops asking for status.
  const settled = polls.length;
  await page.clock.fastForward(30_000);
  expect(polls).toHaveLength(settled);
  expect(state.launches).toBe(0);
});

test("a failed deletion restores the actions that recover the Sandbox", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.running = false;
  state.detail = deletingDetail;
  await openDeletingFixture(page);
  const status = page.locator("[data-sandbox-observation-status]");
  const panel = page.locator("[data-sandbox-deleted]");
  await expect(status).toBeHidden();
  await expect(panel).toBeVisible();
  await expect(panel.locator("[data-deletion-progress]")).toContainText("Deleting Sandbox…");
  state.detail = { ...deletingDetail, state: "error", tone: "danger", pending: false, startEligible: true, deleteEligible: true };
  await sandboxChanged(page);
  await expect(status).toHaveText("This Sandbox could not be deleted. Choose Delete to try again.");
  await expect(page.locator("[data-sandbox-state]")).toHaveText("error");
  await expect(page.locator("[data-sandbox-actions]")).toBeVisible();
  await expect(await sandboxAction(page, "Delete")).toBeEnabled();
  await expect(page.getByRole("region", { name: "Sandbox terminal", exact: true })).toBeVisible();
  await expect(panel).toBeHidden();
});

test("a terminal refit after copying keeps the copy announcement", { tag: "@mobile" }, async ({ page }) => {
  const state = await transport(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "refit-output\r\n");
  const panel = page.getByRole("tabpanel");
  const rendered = panel.locator(".xterm-rows").getByText("refit-output", { exact: true });
  await expect(rendered).toBeVisible();
  // The terminal fits itself again once its font has loaded, and a fit that
  // changes its rows clears the selection. That fit sends the terminal's size,
  // so select only after it: on a loaded runner the font landed between the
  // drag and the click, and Copy selection stayed disabled (run 76390).
  await expect.poll(() => state.connections[0].frames.some((frame) => frame.type === "resize")).toBe(true);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: new URL(page.url()).origin });
  const measured = { box: null as Awaited<ReturnType<typeof rendered.boundingBox>> };
  await expect.poll(async () => (measured.box = await rendered.boundingBox())).not.toBeNull();
  const bounds = measured.box;
  if (!bounds) throw new Error("rendered terminal output has no bounding box");
  await page.mouse.move(bounds.x, bounds.y + bounds.height / 2);
  await page.mouse.down();
  await page.mouse.move(bounds.x + bounds.width, bounds.y + bounds.height / 2, { steps: 12 });
  await page.mouse.up();
  await (await terminalAction(page, "Copy selection")).click();
  const status = page.locator("[data-terminal-session-status]:not([hidden]) [data-terminal-copy-status]");
  await expect(status).toHaveText("Selection copied.");
  // A narrower viewport refits the terminal and redraws its selection. That is
  // not a new user selection, so the announcement must stay.
  const screen = panel.locator(".xterm-screen");
  const width = await screen.evaluate((element) => element.getBoundingClientRect().width);
  const viewport = page.viewportSize();
  if (!viewport) throw new Error("the fixture page has no viewport");
  await page.setViewportSize({ width: viewport.width - 60, height: viewport.height });
  await expect.poll(() => screen.evaluate((element) => element.getBoundingClientRect().width)).toBeLessThan(width);
  await expect(status).toHaveText("Selection copied.");
});
test("terminal names survive reload and reconnect, render literally, and clear only the closed tab", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "private-transcript-not-a-name\r\n");
  await renameTerminal(page, "<b>Build</b>");
  const build = page.getByRole("tab", { name: "<b>Build</b>", exact: true });
  await expect(build).toHaveText("<b>Build</b>");
  await expect(build.locator("b")).toHaveCount(0);
  await newTerminalTab(page);
  await expect.poll(() => state.connections.length).toBe(2);
  await renameTerminal(page, "Logs");
  await reloadFixture(page);
  await expect.poll(() => state.connections.length).toBe(4);
  await expect(page.getByRole("tab", { name: "Logs", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", sessionId(2));
  await dropConnection(page, attached(state, sessionId(2)).at(-1)!);
  await renameTerminal(page, "Server logs");
  expect(state.connections).toHaveLength(4);
  await page.getByRole("button", { name: "Reconnect", exact: true }).click();
  await page.clock.resume();
  await expect.poll(() => state.connections.length).toBe(6);
  await expect(page.getByRole("tab", { name: "Server logs", exact: true })).toHaveAttribute("aria-selected", "true");
  expect(state.connections.at(-1)!.url.searchParams.get("session_id")).toBe(sessionId(2));
  expect(state.launches).toBe(2);
  expect(state.stops).toBe(0);
  await closeSelected(page);
  await expect(page.getByRole("tab")).toHaveCount(1);
  await expect(build).toHaveAttribute("aria-selected", "true");
  const saved = await page.evaluate((key) => sessionStorage.getItem(key)!, `${prefix}account-a:${org}:${environment}`);
  expect(JSON.parse(saved).labels).toEqual([{ sessionId: sessionId(1), label: "<b>Build</b>" }]);
  expect(saved).not.toContain("private-transcript");
  expect(saved).not.toContain("Server logs");
  expect(state.stops).toBe(1);
});

test("new terminal names do not collide with restored numeric labels", async ({ page }) => {
  const state = await transport(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await newTerminalTab(page);
  await expect(page.getByRole("tab")).toHaveCount(2);
  await page.getByRole("tab", { name: "Terminal 1", exact: true }).click();
  await closeSelected(page);
  await expect(page.getByRole("tab")).toHaveCount(1);
  await reloadFixture(page);
  await expect(page.getByRole("tab", { name: "Terminal 2", exact: true })).toBeVisible();
  await newTerminalTab(page);
  await expect(page.getByRole("tab", { name: "Terminal 3", exact: true })).toBeVisible();
  await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", sessionId(3));
  expect(state.launches).toBe(3);
});

test("tab-bar Rename captures the selected terminal and disables after the last tab closes", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }, { sessionId: sessionId(2), state: "running" }];
  await openFixture(page);
  await expect(page.getByRole("tab")).toHaveCount(2);
  const trigger = await terminalAction(page, "Rename terminal");
  await trigger.click();
  const dialog = page.getByRole("dialog", { name: "Rename terminal", exact: true });
  await expect(dialog.getByLabel("Terminal name", { exact: true })).toHaveValue("Terminal 1");
  await dialog.getByLabel("Terminal name", { exact: true }).fill("Build");
  // An unrelated selection update cannot retarget an already-open editor.
  await page.locator('[role="tab"]').nth(1).dispatchEvent("click");
  await dialog.getByRole("button", { name: "Save name", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Build", exact: true })).toHaveAttribute("aria-selected", "false");
  await expect(page.getByRole("tab", { name: "Terminal 2", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(trigger).toBeFocused();
  for (const remaining of [1, 0]) {
    await closeSelected(page);
    await expect(page.getByRole("tab")).toHaveCount(remaining);
  }
  await expect(page.locator("[data-terminal-rename]")).toBeDisabled();
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(2);
});

test("terminal rename cancellation and validation preserve the name and return focus", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const trigger = await terminalAction(page, "Rename terminal");
  const dialog = page.getByRole("dialog", { name: "Rename terminal", exact: true });
  for (const cancel of ["Cancel", "Escape"] as const) {
    await trigger.click();
    await expect(dialog.getByLabel("Terminal name", { exact: true })).toBeFocused();
    await dialog.getByLabel("Terminal name", { exact: true }).fill("Do not save");
    if (cancel === "Escape") await page.keyboard.press("Escape");
    else await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(dialog).toBeHidden();
    await expect(trigger).toBeFocused();
    await expect(page.getByRole("tab", { name: "Terminal 1", exact: true })).toBeVisible();
    await expect(page.locator("[data-terminal-name]")).toHaveValue("");
  }
  await trigger.click();
  const input = dialog.getByLabel("Terminal name", { exact: true });
  await expect(input).toHaveAttribute("maxlength", "64");
  for (const name of [" ", "bad\u202ename", "bad\u200fname", "x".repeat(65)]) {
    await input.evaluate((node, value) => { (node as HTMLInputElement).value = value; node.dispatchEvent(new Event("input", { bubbles: true })); }, name);
    await dialog.getByRole("button", { name: "Save name", exact: true }).click();
    await expect(dialog).toBeVisible();
    await expect(page.locator('[data-terminal-tabs] [role="tab"]')).toHaveText("Terminal 1");
    expect(await input.evaluate((node) => (node as HTMLInputElement).checkValidity())).toBe(false);
  }
  await input.fill("  Build  ");
  await dialog.getByRole("button", { name: "Save name", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Build", exact: true })).toBeVisible();
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("terminal labels preserve v1 references and reject malformed or differently scoped optional metadata", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }, { sessionId: sessionId(2), state: "running" }];
  await openFixture(page);
  await expect(page.getByRole("tab")).toHaveCount(2);
  const record = { version: 1, accountId: "account-a", organizationId: org, environmentId: environment,
    sessions: [sessionId(2), sessionId(1)], activeSessionId: sessionId(2) };
  const label = { sessionId: sessionId(2), label: "Deploy" };
  const cases = [
    { value: record, named: false, selected: sessionId(2) },
    { value: { ...record, labels: [label] }, named: true, selected: sessionId(2) },
    { value: { ...record, labels: [{ ...label, label: "x".repeat(65) }] }, named: false, selected: sessionId(2) },
    { value: { ...record, labels: [{ ...label, label: "bad\u202ename" }] }, named: false, selected: sessionId(2) },
    { value: { ...record, labels: [{ ...label, sessionId: sessionId(3) }] }, named: false, selected: sessionId(2) },
    { value: { ...record, labels: [label, label] }, named: false, selected: sessionId(2) },
    { value: { ...record, labels: [label], accountId: "another-account" }, named: false, selected: sessionId(1) },
    { value: { ...record, labels: [label], organizationId: environment }, named: false, selected: sessionId(1) },
    { value: { ...record, labels: [label], environmentId: org }, named: false, selected: sessionId(1) },
    { value: { ...record, labels: [label] }, named: false, selected: sessionId(1), oversized: true },
  ];
  for (const item of cases) {
    const raw = JSON.stringify(item.value) + (item.oversized ? " ".repeat(4097) : "");
    await page.evaluate(({ key, raw }) => sessionStorage.setItem(key, raw), { key: `${prefix}account-a:${org}:${environment}`, raw });
    await reloadFixture(page);
    await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", item.selected);
    await expect(page.getByRole("tab", { name: "Deploy", exact: true })).toHaveCount(item.named ? 1 : 0);
  }
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("an account change found on return clears terminal labels and a stale rename editor", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await renameTerminal(page, "Private account name");
  await (await terminalAction(page, "Rename terminal")).click();
  await page.getByLabel("Terminal name", { exact: true }).fill("Unsaved private name");
  state.accountId = "account-b";
  await page.evaluate(() => dispatchEvent(new Event("focus")));
  // The background check finds the new account, then a full refresh clears.
  await expect.poll(() => state.lists).toBe(3);
  await expect(page.getByRole("dialog", { name: "Rename terminal", exact: true })).toBeHidden();
  await expect(page.locator("[data-terminal-name]")).toHaveValue("");
  await expect(page.getByRole("tab", { name: "Terminal 2", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Private account name", exact: true })).toHaveCount(0);
  await page.locator("[data-terminal-rename-form]").evaluate((form) => {
    form.querySelector<HTMLInputElement>("input")!.value = "Stale rename";
    (form as HTMLFormElement).requestSubmit();
  });
  await expect(page.getByRole("tab", { name: "Stale rename", exact: true })).toHaveCount(0);
  await expect(page.locator("[data-terminal-name]")).toHaveValue("");
  const saved = await page.evaluate(() => ({ ...sessionStorage }));
  expect(JSON.stringify(saved)).not.toMatch(/Private account name|Unsaved private name|Stale rename/);
  expect(Object.keys(saved).some((key) => key.startsWith(`${prefix}account-a:`))).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("a dropped connection retains output, reload replays from zero, and Close requires confirmation", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections.length).toBe(1);
  const cursor = output(state.connections[0], "retained-output\r\n");
  await expect.poll(() => state.connections[0].frames.some((frame) => frame.type === "ack" && frame.offset === String(cursor))).toBe(true);
  await dropConnection(page, state.connections[0]);
  await expect(page.getByRole("tabpanel")).toContainText("retained-output");
  expect(state.stops).toBe(0);
  await page.getByRole("button", { name: "Reconnect", exact: true }).click();
  await page.clock.resume();
  await expect.poll(() => state.connections.length).toBe(2);
  expect(state.connections[1].url.searchParams.get("output_offset")).toBe(String(cursor));
  expect(state.connections[1].url.searchParams.get("session_id")).toBe(sessionId(1));
  await reloadFixture(page);
  await expect.poll(() => state.connections.length).toBe(3);
  expect(state.connections[2].url.searchParams.get("output_offset")).toBe("0");
  expect(state.connections[2].url.searchParams.get("session_id")).toBe(sessionId(1));
  expect(state.launches).toBe(1);
  output(state.connections[2], "replayed-output\r\n");
  await expect(page.getByRole("tabpanel")).toContainText("replayed-output");
  await closeButton(page).click();
  const dialog = page.getByRole("dialog", { name: "Close terminal?" });
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  expect(state.stops).toBe(0);
  await closeButton(page).click();
  await dialog.getByRole("button", { name: "Close terminal", exact: true }).click();
  await expect(page.getByRole("tab")).toHaveCount(0);
  expect(state.stops).toBe(1);
  // Closing the last terminal on purpose does not open another in this page.
  await expect(page.locator("[data-terminal-empty]")).toHaveText("No tab is open. Choose New tab to start an agent, terminal, or desktop.");
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  expect(state.launches).toBe(1);
});

// The replay follows the socket's opening, so a lost connection can overtake
// it. That leaves the screen short, never the session: Reconnect resumes from
// the last rendered byte.
test("a dropped connection that overtakes a restored terminal's replay loses no output", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await newTerminalTab(page);
  await expect.poll(() => state.connections.length).toBe(2);
  await reloadFixture(page);
  await expect.poll(() => state.connections.length).toBe(4);
  await page.getByRole("tab", { name: "Terminal 1", exact: true }).click();
  const panel = page.getByRole("tabpanel");
  const reconnect = page.getByRole("button", { name: "Reconnect", exact: true });
  const latest = () => attached(state, sessionId(1)).at(-1)!;

  // No replay frame has arrived.
  await expectAttached(page);
  await dropConnection(page, latest());
  await expect(panel).not.toContainText("restored-first");
  await reconnect.click();
  await page.clock.resume();
  await expect.poll(() => attached(state, sessionId(1)).length).toBe(3);
  expect(latest().url.searchParams.get("output_offset")).toBe("0");

  // Only the first replay frame has arrived.
  const cursor = output(latest(), "restored-first\r\n");
  await expect(panel).toContainText("restored-first");
  await expect.poll(() => latest().frames.some((frame) => frame.type === "ack" && frame.offset === String(cursor))).toBe(true);
  await dropConnection(page, latest());
  await reconnect.click();
  await page.clock.resume();
  await expect.poll(() => attached(state, sessionId(1)).length).toBe(4);
  expect(latest().url.searchParams.get("output_offset")).toBe(String(cursor));

  output(latest(), "restored-second\r\n", cursor);
  await expect(panel).toContainText("restored-first");
  await expect(panel).toContainText("restored-second");
});

test("reconnect drains old render callbacks and never ACKs them on the replacement socket", async ({ page }) => {
  await page.clock.install();
  await holdRenderCallbacks(page);
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const cursor = output(state.connections[0], "delayed-render\r\n");
  await expect.poll(() => page.evaluate(() => (window as unknown as { terminalTestWrites: { callbacks: unknown[] } }).terminalTestWrites.callbacks.length)).toBe(1);
  expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  await dropConnection(page, state.connections[0]);
  await page.getByRole("button", { name: "Reconnect", exact: true }).click();
  await page.clock.resume();
  await expect.poll(() => state.lists).toBe(2);
  expect(state.connections.length).toBe(1);
  await page.evaluate(() => (window as unknown as { terminalTestWrites: { release(): void } }).terminalTestWrites.release());
  await expect.poll(() => state.connections.length).toBe(2);
  expect(state.connections[1].url.searchParams.get("output_offset")).toBe(String(cursor));
  expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  expect(state.connections[1].frames.some((frame) => frame.type === "ack")).toBe(false);
  const next = output(state.connections[1], "next-output\r\n", cursor);
  await expect.poll(() => state.connections[1].frames.some((frame) => frame.type === "ack" && frame.offset === String(next))).toBe(true);
  await (await terminalAction(page, "Replay recent output")).click();
  await expect.poll(() => state.connections.length).toBe(3);
  expect(state.connections[2].url.searchParams.get("output_offset")).toBe("0");
});

test("unknown launch outcomes require inspection and stale CSRF requires reload without retry", async ({ page }) => {
  const state = await transport(page);
  state.launchFailure = "lost";
  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]').click();
  await expect(page.locator("[data-terminal-message]")).toHaveText("The terminal change could not be confirmed. Refresh sessions to inspect the result before another change.");
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  expect(state.launches).toBe(1);
  expect(state.connections.length).toBe(0);
  // Refresh sessions re-lists first: the terminal that did start is re-attached, not doubled.
  state.launchFailure = "";
  await (await terminalAction(page, "Refresh sessions")).click();
  await expect.poll(() => state.connections.length).toBe(1);
  expect(state.connections[0].url.searchParams.get("session_id")).toBe(sessionId(1));
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  expect(state.launches).toBe(1);
  output(state.connections[0], "keep-on-stale-csrf\r\n");
  await page.getByRole("tab", { name: "Terminal 1", exact: true }).click();
  await expect(page.getByRole("tabpanel")).toContainText("keep-on-stale-csrf");
  state.launchFailure = "csrf";
  await newTerminalTab(page);
  await expect(page.getByRole("link", { name: "Reload page", exact: true })).toBeVisible();
  await page.getByRole("tab", { name: "Terminal 1", exact: true }).click();
  await expect(page.getByRole("tabpanel")).toContainText("keep-on-stale-csrf");
  await (await terminalAction(page, "Refresh sessions")).click();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  expect(state.launches).toBe(2);
});

test("fresh identity precedes restored output and account change clears only terminal references", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "previous-account-output\r\n");
  await expect(page.getByRole("tabpanel")).toContainText("previous-account-output");
  await page.evaluate(() => sessionStorage.setItem("unrelated-user-setting", "preserve"));
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  await expect(page.locator("[data-terminal-panels]")).toBeHidden();
  let release!: () => void;
  state.listGate = new Promise<void>((resolve) => { release = resolve; });
  state.accountId = "account-b";
  state.sessions = [{ sessionId: sessionId(2), state: "running" }];
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  await expect.poll(() => state.lists).toBe(2);
  await expect(page.locator("[data-terminal-panels]")).toBeHidden();
  release();
  await expect.poll(() => state.connections.length).toBe(2);
  await expect(page.locator("[data-terminal-panels]")).not.toContainText("previous-account-output");
  const stored = await page.evaluate(() => ({ ...sessionStorage }));
  expect(stored[`${prefix}account`]).toBe("account-b");
  expect(stored["unrelated-user-setting"]).toBe("preserve");
  expect(Object.keys(stored).some((key) => key.startsWith(`${prefix}account-a:`))).toBe(false);
  expect(state.stops).toBe(0);

  await page.route("**/settings/_actions/sign-out", (route) => route.fulfill({ contentType: "text/html", body: "<p>Signed out fixture</p>" }));
  await page.evaluate(() => {
    const form = document.createElement("form");
    form.method = "post";
    form.action = "/settings/_actions/sign-out";
    document.body.append(form);
    form.requestSubmit();
  });
  await expect(page).toHaveURL(/\/settings\/_actions\/sign-out$/);
  expect(await page.evaluate(() => Object.keys(sessionStorage).filter((key) => key.startsWith("codewire:terminal:v1:")))).toEqual([]);
  expect(await page.evaluate(() => sessionStorage.getItem("unrelated-user-setting"))).toBe("preserve");
  expect(state.stops).toBe(0);
});

test("missing stored sessions do not launch replacements", async ({ page }) => {
  await page.addInitScript(({ prefix, org, environment, id }) => {
    sessionStorage.setItem(`${prefix}account`, "account-a");
    sessionStorage.setItem(`${prefix}account-a:${org}:${environment}`, JSON.stringify({ version: 1,
      accountId: "account-a", organizationId: org, environmentId: environment, sessions: [id], activeSessionId: id }));
  }, { prefix, org, environment, id: sessionId(99) });
  const state = await transport(page);
  await openFixture(page);
  await expect(page.locator("[data-terminal-message]")).toContainText("no longer available");
  expect(state.launches).toBe(0);
  expect(state.connections.length).toBe(0);
});

test("ended terminals replay without resize and can be removed locally", async ({ page }) => {
  const state = await transport(page);
  state.sessions = ["exited", "failed", "interrupted"].map((status, index) => ({ sessionId: sessionId(index + 1), state: status }));
  await openFixture(page);
  // No session is live, so the page lands on the Tab Home Page without launching a shell.
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Close New tab", exact: true }).click();
  await expect(page.getByRole("tab")).toHaveCount(0);
  for (let index = 0; index < 3; index += 1) {
    await (await openMenu(page, "Terminal actions")).getByLabel("Existing terminal", { exact: true }).selectOption(sessionId(index + 1));
    await (await terminalAction(page, "Open terminal")).click();
    await expect.poll(() => state.connections.length).toBe(index + 1);
    const connection = state.connections[index];
    const cursor = output(connection, `historical-output-${index}\r\n`);
    await expect(page.getByRole("tabpanel")).toContainText(`historical-output-${index}`);
    await expect.poll(() => connection.frames.some((frame) => frame.type === "ack" && frame.offset === String(cursor))).toBe(true);
    expect(connection.frames.some((frame) => ["resize", "input"].includes(String(frame.type)))).toBe(false);
    await expect(closeButton(page)).toBeHidden();
    await expect(page.getByRole("button", { name: `Remove Terminal ${index + 1} tab`, exact: true })).toBeVisible();
    await removeButton(page).click();
    await expect(page.getByRole("tab")).toHaveCount(0);
  }
  expect(state.stops).toBe(0);
  expect(state.launches).toBe(0);
});

test("unknown Stop is not repeated and a missing tab can be removed without another Stop", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  state.stopFailure = "lost";
  await openFixture(page);
  await closeSelected(page);
  await expect(page.locator("[data-terminal-message]")).toContainText("could not be confirmed");
  await expect(closeButton(page)).toBeDisabled();
  expect(state.stops).toBe(1);
  await (await terminalAction(page, "Refresh sessions")).click();
  await removeButton(page).click();
  await expect(page.getByRole("tab")).toHaveCount(0);
  await expect(page.locator("[data-terminal-message]")).toContainText("No terminal stop was requested");
  expect(state.stops).toBe(1);
  expect(state.launches).toBe(0);
});

test("Close confirmation rechecks a terminal that ended while the dialog was open", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await closeButton(page).click();
  state.connections[0].route.send(JSON.stringify({ type: "status", state: "failed" }));
  await expect(page.locator("[data-terminal-connection]")).toHaveText("Failed");
  await page.getByRole("dialog").getByRole("button", { name: "Close terminal", exact: true }).click();
  await expect(page.locator("[data-terminal-message]")).toContainText("Remove its tab");
  await removeButton(page).click();
  expect(state.stops).toBe(0);
});

test("initial terminal restoration waits for fresh status rather than rendered running state", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  let release!: () => void;
  state.statusGate = new Promise<void>((resolve) => { release = resolve; });
  // Readiness is held, so start-up cannot settle; read the waiting page.
  await gotoFixture(page);
  await expect(page.locator("[data-terminal-empty]")).toHaveText("Checking Sandbox status before restoring terminals…");
  await expect(page.locator("[data-terminal-message]")).toBeHidden();
  await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  expect(state.lists).toBe(0);
  expect(state.connections).toHaveLength(0);
  expect(state.launches).toBe(0);
  release();
  await expect.poll(() => state.connections.length).toBe(1);
  expect(state.launches).toBe(0);
});

test("a Sandbox stopped at load says how to use its terminals instead of checking forever", async ({ page }) => {
  const state = await transport(page);
  state.running = false;
  state.sessions = [{ sessionId: sessionId(1), state: "interrupted" }];
  await openFixture(page);
  await expect(page.locator("[data-terminal-empty]")).toHaveText("Start this Sandbox to use its terminals.");
  // The explanation appears once, not also in the status line.
  await expect(page.locator("[data-terminal-message]")).toBeHidden();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  expect(state.lists).toBe(0);
  expect(state.launches).toBe(0);
});

test("incomplete setup blocks launch and attachment until readiness, then re-attaches without launching", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.setupComplete = false;
  state.sessions = [{ sessionId: sessionId(9), state: "running" }];
  await openFixture(page);
  await pauseClock(page);
  await expect(page.locator("[data-terminal-empty]")).toContainText("setup is not complete");
  expect(state.lists).toBe(0);
  // An explicit inventory read still permits inspecting/stopping a shell
  // during setup; only automatic initial restoration waits for completion.
  await (await terminalAction(page, "Refresh sessions")).click();
  await expect(page.getByRole("tab")).toHaveCount(1);
  await expect(page.locator("[data-terminal-connection]")).toContainText("setup is not complete");
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeDisabled();
  await expect(closeButton(page)).toBeEnabled();
  expect(state.launches).toBe(0);
  expect(state.connections).toHaveLength(0);
  state.setupComplete = true;
  await sandboxChanged(page);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  // Readiness re-attaches the restored existing session; it never launches one.
  await expect.poll(() => state.connections.length).toBe(1);
  expect(state.connections[0].url.searchParams.get("session_id")).toBe(sessionId(9));
  await expectAttached(page);
  expect(state.lists).toBe(2);
  expect(state.launches).toBe(0);
  await newTerminalTab(page);
  await expect.poll(() => state.launches).toBe(1);
  await expect.poll(() => state.connections.length).toBe(2);
});

test("initial terminal inventory waits until workspace setup finishes", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.setupComplete = false;
  state.listStatus = 503;
  await openFixture(page);
  await pauseClock(page);
  await expect(page.locator("[data-terminal-empty]")).toContainText("setup is not complete");
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  expect(state.lists).toBe(0);
  expect(state.connections).toHaveLength(0);
  expect(state.launches).toBe(0);
  state.setupComplete = true;
  state.listStatus = 200;
  await sandboxChanged(page);
  // The first list after setup finishes opens the page's terminal, once.
  await automaticTerminal(page, state);
  expect(state.lists).toBe(1);
  expect(state.stops).toBe(0);
});

test("a failed setup opens terminals under its banner, and setup holding the Sandbox again closes new ones (#4767)", async ({ page }) => {
  const state = await transport(page);
  state.setupComplete = false;
  state.setupFailed = true;
  const text = "Setup failed at Running install command: npm ci exited 1";
  state.notice = { kind: "banner", text, tone: "danger", action: "retry-setup", label: "Retry setup", dismissible: false, graphic: "" };
  await openFixture(page);
  // The page opens its terminal as it does for a completed setup.
  await automaticTerminal(page, state);
  const notice = page.locator("[data-sandbox-notice]");
  await expect(notice).toBeVisible();
  await expect(notice).toHaveAttribute("data-kind", "banner");
  await expect(notice).toHaveAttribute("data-tone", "danger");
  await expect(notice.locator("[data-sandbox-notice-text]")).toHaveText(text);
  await expect(notice.getByRole("button", { name: "Retry setup" })).toBeVisible();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  await artifactScreenshot(page, "failed-setup-terminal.png");
  // A Retry holds setup's lease again: the failure is no longer recorded, the
  // open terminal waits with its session kept, and new terminals wait, as
  // they do while a first setup runs.
  const launches = state.launches;
  const opened = state.connections.length;
  const session = state.connections[opened - 1].url.searchParams.get("session_id");
  state.setupFailed = false;
  state.notice = null;
  await checkReadinessNow(page);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  await expect(page.locator("[data-terminal-connection]")).toContainText("setup is not complete");
  // The Retry's setup completes: the same session re-attaches, and nothing launches.
  state.setupComplete = true;
  await checkReadinessNow(page);
  await expect.poll(() => state.connections.length).toBe(opened + 1);
  expect(state.connections[opened].url.searchParams.get("session_id")).toBe(session);
  await expectAttached(page);
  expect(state.launches).toBe(launches);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
});

test("a Sandbox still being created says its terminals open when ready", async ({ page }) => {
  const state = await transport(page);
  state.running = false;
  state.setupComplete = false;
  state.detail = { state: "creating", desiredState: "started", tone: "warning", lastEvent: "just now",
    resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
    startEligible: false, stopEligible: false, deleteEligible: true, actionsAllowed: true, pending: true,
    deletionState: "unscheduled", shutdownAt: null };
  await openFixture(page);
  await expect(page.locator("[data-terminal-empty]")).toHaveText("This Sandbox is starting. Terminals open when it is ready.");
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  // A starting Sandbox gets no list and no launch until it is ready.
  expect(state.lists).toBe(0);
  expect(state.launches).toBe(0);
  state.running = true;
  state.setupComplete = true;
  state.detail = null;
  await checkReadinessNow(page);
  await automaticTerminal(page, state);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
});

test("starting a stopped Sandbox enables terminals after its first ready status without reload", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.running = false;
  state.setupComplete = false;
  state.listStatus = 503;
  await openFixture(page);
  await pauseClock(page);
  await expect(page.locator("[data-terminal-empty]")).toContainText("Start this Sandbox");
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  expect(state.lists).toBe(0);
  state.running = true;
  state.setupComplete = true;
  state.listStatus = 200;
  await sandboxChanged(page);
  await automaticTerminal(page, state);
  expect(state.lists).toBe(1);
});

test("setup loss pauses input and attachment but still permits explicit Stop", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  state.setupComplete = false;
  await checkReadinessNow(page);
  await expect.poll(() => state.connections[0].closed).toBe(true);
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeDisabled();
  await closeSelected(page);
  await expect.poll(() => state.stops).toBe(1);
  expect(state.launches).toBe(0);
});

test("a pending stopped-state list cannot consume initial restoration when setup becomes ready", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.running = false;
  state.setupComplete = false;
  state.listStatus = 503;
  let release!: () => void;
  state.listGate = new Promise<void>((resolve) => { release = resolve; });
  await openFixture(page);
  await pauseClock(page);
  await expect(page.locator("[data-terminal-empty]")).toContainText("Start this Sandbox");
  await (await terminalAction(page, "Refresh sessions")).click();
  await expect.poll(() => state.lists).toBe(1);
  state.running = true;
  state.setupComplete = true;
  await sandboxChanged(page);
  await expect(page.locator("[data-terminal-empty]")).toHaveText("Loading workspace…");
  // The restoration readiness asked for waits on its own release.
  let releaseRestoration!: () => void;
  state.listGate = new Promise<void>((resolve) => { releaseRestoration = resolve; });
  release();
  // The stopped-state list fails and launches nothing; the page then restores
  // once, with no second status to wait for (#4762).
  await expect.poll(() => state.lists).toBe(2);
  expect(state.launches).toBe(0);
  state.listStatus = 200;
  releaseRestoration();
  await automaticTerminal(page, state);
  expect(state.lists).toBe(2);
});

test("a session list the Sandbox refuses says so in place of the invitation, and Retry recovers without reload", async ({ page }) => {
  const state = await transport(page);
  state.listStatus = 409;
  state.listError = "sessions-refused";
  await openFixture(page);
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(page.locator("[data-terminal-empty]")).toHaveText("This Sandbox can't list its terminals right now. Retry, or restart the Sandbox.");
  await expect(retry).toBeVisible();
  // It names no disabled action as the way in, and the status line is not a second copy.
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  await expect(page.locator("[data-terminal-message]")).toBeHidden();
  expect(state.launches).toBe(0);
  // A Retry that fails again keeps focus on Retry.
  await retry.click();
  await expect.poll(() => state.lists).toBe(2);
  await expect(retry).toBeFocused();
  state.listStatus = 200;
  await retry.click();
  await automaticTerminal(page, state);
  expect(state.lists).toBe(3);
  await expect(retry).toBeHidden();
});

// An organization whose deletion has started refuses every new stream (#3586).
// No Retry or restart can change that, so the page says why and offers neither (#5677).
const organizationDeleting = "This organization is being deleted, so its Sandboxes can't open terminals.";

test("a session list refused because the organization is being deleted says so, with no Retry", async ({ page }) => {
  const state = await transport(page);
  state.listStatus = 409;
  state.listError = "organization-deleting";
  await openFixture(page);
  await expect(page.locator("[data-terminal-empty]")).toHaveText(organizationDeleting);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toBeHidden();
  expect(state.launches).toBe(0);
});

test("an open terminal whose organization starts being deleted says why, offers no Reconnect and stops reconnecting", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await expectAttached(page);
  await pauseClock(page);
  await settleReadiness(page);
  state.listStatus = 409;
  state.listError = "organization-deleting";
  await (await terminalAction(page, "Refresh sessions")).click();
  await expect(connectionStatus(page, sessionId(1))).toHaveText(organizationDeleting);
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await expect.poll(() => state.connections[0].closed).toBe(true);
  // No automatic reconnect follows.
  await advance(page, 30_000);
  expect(state.connections).toHaveLength(1);
  expect(state.launches).toBe(0);
});

// A dropped socket learns of the deletion at its reconnect's inventory check,
// and a page coming back to the foreground at its account check (#5944).
test("a reconnecting terminal whose organization is being deleted says why at its check and stops", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const status = connectionStatus(page, sessionId(1));
  await expect(status).toHaveText("Connected");
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  const fail = async (count: number) => {
    await expect(status).toHaveText("Connected");
    state.connections[count - 1].route.close({ code: 1011, reason: "upstream unavailable" });
    await expect(status).toHaveText("Disconnected. Reconnecting…");
  };
  await fail(1);
  await advance(page, 1000);
  await expect.poll(() => state.connections.length).toBe(2);
  await fail(2);
  await advance(page, 2000);
  await expect.poll(() => state.connections.length).toBe(3);
  state.listStatus = 409;
  state.listError = "organization-deleting";
  await fail(3);
  // The third retry re-reads the inventory instead of connecting.
  await advance(page, 4000);
  await expect(status).toHaveText(organizationDeleting);
  await expect(page.locator("[data-terminal-message]")).toHaveText(organizationDeleting);
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await advance(page, 60_000);
  expect(state.connections).toHaveLength(3);
  expect(state.launches).toBe(0);
});

test("an open terminal whose organization is being deleted says why when the page returns", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await expectAttached(page);
  await pauseClock(page);
  await settleReadiness(page);
  state.listStatus = 409;
  state.listError = "organization-deleting";
  await page.evaluate(() => dispatchEvent(new Event("focus")));
  await expect(connectionStatus(page, sessionId(1))).toHaveText(organizationDeleting);
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await expect.poll(() => state.connections[0].closed).toBe(true);
  await advance(page, 30_000);
  expect(state.connections).toHaveLength(1);
  expect(state.launches).toBe(0);
});

// The deletion then stops the Sandbox, or the status feed reports it running
// again: neither replaces the organization line or brings Reconnect back.
test("an open terminal keeps the organization line when the Sandbox then stops or runs again", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await expectAttached(page);
  await pauseClock(page);
  await settleReadiness(page);
  state.listStatus = 409;
  state.listError = "organization-deleting";
  await page.evaluate(() => dispatchEvent(new Event("focus")));
  const status = connectionStatus(page, sessionId(1));
  await expect(status).toHaveText(organizationDeleting);
  const sandbox = (running: boolean) => page.evaluate((detail) => {
    document.dispatchEvent(new CustomEvent("codewire:sandbox-status", { detail }));
  }, { environmentId: environment, available: true, running, setupComplete: true });
  for (const running of [false, true]) {
    await sandbox(running);
    await expect(status).toHaveText(organizationDeleting);
    await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  }
  await advance(page, 30_000);
  expect(state.connections).toHaveLength(1);
  expect(state.launches).toBe(0);
});

// A socket the server closes because the sign-in, key or account behind it was
// revoked says so in the CLI's words, and offers no Reconnect (#5660). Any other
// close keeps "Disconnected." and its Reconnect.
// The deletion starting ends an open terminal's socket on the server (#3586):
// it closes with the deletion's reason, and the page says so and stops.
test("a terminal closed because its organization is being deleted says why and stops", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await expectAttached(page);
  await pauseClock(page);
  await settleReadiness(page);
  state.connections[0].route.close({ code: 1008, reason: "organization is being deleted" });
  await expect(connectionStatus(page, sessionId(1))).toHaveText(organizationDeleting);
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await advance(page, 30_000);
  await expect(page).toHaveURL(/\/reference\/fixtures\/terminal-tabs\.html$/);
  expect(state.connections).toHaveLength(1);
  expect(state.launches).toBe(0);
});

test("a terminal whose access is revoked says so, offers no Reconnect, and moves to sign-in", async ({ page }) => {
  const state = await transport(page);
  await page.route("**/login**", (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: "<!doctype html><main>Sign in</main>",
  }));
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await expectAttached(page);
  await pauseClock(page);
  await settleReadiness(page);
  state.connections[0].route.close({ code: 1008, reason: "access revoked" });
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Access revoked. Sign in again to continue.");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await advance(page, 1_000);
  await expect(page).toHaveURL(/\/reference\/fixtures\/terminal-tabs\.html$/);
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Access revoked. Sign in again to continue.");
  await page.clock.fastForward(4_000);
  await expect(page).toHaveURL(/\/login\?return_to=%2Freference%2Ffixtures%2Fterminal-tabs\.html$/);
  expect(state.connections).toHaveLength(1);
});

// A member removed from the organization, or one who left it, can't sign in
// back to it, so the line says what happened and doesn't ask (#6407).
test("a terminal whose member left the organization says so, asks no sign-in and offers no Reconnect", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await expectAttached(page);
  await pauseClock(page);
  await settleReadiness(page);
  state.connections[0].route.close({ code: 1008, reason: "membership ended" });
  await expect(connectionStatus(page, sessionId(1))).toHaveText("You're no longer a member of this organization.");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await page.evaluate((detail) => {
    document.dispatchEvent(new CustomEvent("codewire:sandbox-status", { detail }));
  }, { environmentId: environment, available: true, running: true, setupComplete: true });
  await expect(connectionStatus(page, sessionId(1))).toHaveText("You're no longer a member of this organization.");
  await advance(page, 30_000);
  await expect(page).toHaveURL(/\/reference\/fixtures\/terminal-tabs\.html$/);
  expect(state.connections).toHaveLength(1);
});

// The same sign-out fails the page's status feed a moment later. The revoked
// line stays, with no Reconnect, until the page moves to sign-in (#5943).
test("a revoked terminal keeps its line when the Sandbox status then fails or returns", async ({ page }) => {
  const state = await transport(page);
  await page.route("**/login**", (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: "<!doctype html><main>Sign in</main>",
  }));
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await expectAttached(page);
  await pauseClock(page);
  await settleReadiness(page);
  state.connections[0].route.close({ code: 1008, reason: "access revoked" });
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Access revoked. Sign in again to continue.");
  const status = (available: boolean) => page.evaluate((detail) => {
    document.dispatchEvent(new CustomEvent("codewire:sandbox-status", { detail }));
  }, { environmentId: environment, available, running: true, setupComplete: true });
  await status(false);
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Access revoked. Sign in again to continue.");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await status(true);
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Access revoked. Sign in again to continue.");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await page.clock.fastForward(5_000);
  await expect(page).toHaveURL(/\/login\?return_to=%2Freference%2Ffixtures%2Fterminal-tabs\.html$/);
  expect(state.connections).toHaveLength(1);
});

test("a revoked terminal stops sibling tabs, resists focus re-check, and moves to sign-in with return_to", async ({ page }) => {
  const state = await transport(page);
  await page.route("**/login**", (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: "<!doctype html><main>Sign in</main>",
  }));
  state.sessions = [
    { sessionId: sessionId(1), state: "running" },
    { sessionId: sessionId(2), state: "running" },
  ];
  await openFixtureWithQuery(page, "?list_state=running");
  await expect.poll(() => state.connections.length).toBe(2);
  await expectAttached(page);
  await pauseClock(page);
  await settleReadiness(page);
  state.listStatus = 401;
  state.connections[0].route.close({ code: 1008, reason: "access revoked" });
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Access revoked. Sign in again to continue.");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeHidden();
  await expect.poll(() => state.connections[1].closed).toBe(true);
  const listsBeforeFocus = state.lists;
  await page.evaluate(() => { window.dispatchEvent(new Event("focus")); });
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Access revoked. Sign in again to continue.");
  expect(state.lists).toBe(listsBeforeFocus);
  await page.clock.fastForward(5_000);
  await expect(page).toHaveURL(/\/login\?return_to=%2Freference%2Ffixtures%2Fterminal-tabs\.html%3Flist_state%3Drunning$/);
  expect(state.connections).toHaveLength(2);
});

test("Sandbox lifecycle changes pause terminal controls without automatic launch, and re-attaches existing sessions automatically when ready again", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const cursor = output(state.connections[0], "retained-on-sandbox-stop\r\n");
  await expect(page.getByRole("tabpanel")).toContainText("retained-on-sandbox-stop");
  await expect.poll(() => state.connections[0].frames.some((frame) => frame.type === "ack" && frame.offset === String(cursor))).toBe(true);
  const status = async (available: boolean, running: boolean, id = environment) => {
    if (id === environment) { state.statusAvailable = available; state.running = running; }
    await page.evaluate((detail) => {
      document.dispatchEvent(new CustomEvent("codewire:sandbox-status", { detail }));
    }, { environmentId: id, available, running, setupComplete: true });
  };
  await status(false, false, org);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  await status(true, false);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeDisabled();
  await expect(page.getByRole("tabpanel")).toContainText("retained-on-sandbox-stop");
  await expect.poll(() => state.connections[0].closed).toBe(true);
  await status(false, true);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  await (await terminalAction(page, "Refresh sessions")).click();
  await expect(page.locator("[data-terminal-refresh]")).toBeEnabled();
  expect(state.connections.length).toBe(1);
  await status(true, true);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  // Readiness returning re-attaches the same session from its rendered cursor.
  await expect.poll(() => state.connections.length).toBe(2);
  expect(state.connections[1].url.searchParams.get("session_id")).toBe(sessionId(1));
  expect(state.connections[1].url.searchParams.get("output_offset")).toBe(String(cursor));
  await expectAttached(page);
  await expect(page.getByRole("tabpanel")).toContainText("retained-on-sandbox-stop");
  expect(state.connections[1].frames.some((frame) => frame.type === "input")).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("a transport loss without final status re-attaches the same session from the rendered offset after backoff", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const cursor = output(state.connections[0], "before-transport-loss\r\n");
  await expect.poll(() => state.connections[0].frames.some((frame) => frame.type === "ack" && frame.offset === String(cursor))).toBe(true);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  const connection = page.locator("[data-terminal-connection]");
  state.connections[0].route.close({ code: 1011, reason: "upstream restarted" });
  await expect(connection).toHaveText("Disconnected. Reconnecting…");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeEnabled();
  await advance(page, 999);
  await expect(connection).toHaveText("Disconnected. Reconnecting…");
  expect(state.connections).toHaveLength(1);
  await advance(page, 1);
  await expect.poll(() => state.connections.length).toBe(2);
  expect(state.connections[1].url.searchParams.get("session_id")).toBe(sessionId(1));
  expect(state.connections[1].url.searchParams.get("output_offset")).toBe(String(cursor));
  await expect(connection).toHaveText("Connected");
  await expectAttached(page);
  await expect(page.getByRole("tabpanel")).toContainText("before-transport-loss");
  // The first attempt re-attaches directly without re-listing sessions.
  expect(state.lists).toBe(1);
  expect(state.connections[0].frames.filter((frame) => frame.type === "ack")).toHaveLength(1);
  expect(state.connections[1].frames.some((frame) => ["ack", "input"].includes(String(frame.type)))).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

for (const ending of ["exited", "abnormal-final", "unverifiable", "render-failure"] as const) {
  test(`${ending} ending stays manual and never reconnects automatically`, async ({ page }) => {
    if (ending === "render-failure") await holdRenderCallbacks(page);
    await page.clock.install();
    const state = await transport(page);
    state.sessions = [{ sessionId: sessionId(1), state: "running" }];
    await openFixture(page);
    await expect.poll(() => state.connections.length).toBe(1);
    await expectAttached(page);
    await page.clock.pauseAt(new Date(Date.now() + 1000));
    await settleReadiness(page);
    const socket = state.connections[0];
    const connection = page.locator("[data-terminal-connection]");
    if (ending === "exited") {
      socket.route.send(JSON.stringify({ type: "status", state: "exited", exitCode: 0 }));
      socket.route.close({ code: 1000, reason: "finished" });
      await expect(connection).toHaveText("Exited with code 0");
    } else if (ending === "abnormal-final") {
      socket.route.send(JSON.stringify({ type: "status", state: "exited", exitCode: 0 }));
      socket.route.close({ code: 1011, reason: "upstream failed" });
      await expect(connection).toHaveText("Connection closed before terminal output could be confirmed.");
    } else if (ending === "unverifiable") {
      output(socket, "out-of-order", 7n);
      await expect(connection).toHaveText("Connection closed because terminal output could not be verified.");
    } else {
      await page.evaluate(() => { (window as unknown as { terminalTestWrites: { throwNext: boolean } }).terminalTestWrites.throwNext = true; });
      output(socket, "failed-write");
      await expect(connection).toHaveText("Output could not be rendered. Choose Replay recent output to recover.");
    }
    await advance(page, 60_000);
    await advance(page, 60_000);
    expect(state.connections).toHaveLength(1);
    expect(state.lists).toBe(1);
    expect(state.launches).toBe(0);
    expect(state.stops).toBe(0);
  });
}

test("an automatic reconnect whose old output cannot finish rendering stays manual", async ({ page }) => {
  await holdRenderCallbacks(page);
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "never-finishes-rendering\r\n");
  await expect.poll(async () => (await heldWrites(page)).callbacks).toBe(1);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  const connection = page.locator("[data-terminal-connection]");
  state.connections[0].route.close({ code: 1011, reason: "upstream restarted" });
  await expect(connection).toHaveText("Disconnected. Reconnecting…");
  await advance(page, 1000);
  await expect(connection).toHaveText("Connecting…");
  await advance(page, 5000);
  await expect(connection).toHaveText("Output is still rendering. Replay output before reconnecting.");
  await advance(page, 60_000);
  expect(state.connections).toHaveLength(1);
  expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("a failed readiness read keeps open terminals attached and typing; a stopped Sandbox still pauses them", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }, { sessionId: sessionId(2), state: "running" }];
  await openFixture(page);
  await expect(page.getByRole("tab")).toHaveCount(2);
  await expect.poll(() => state.connections.length).toBe(2);
  const [first] = attached(state, sessionId(1));
  output(first, "survives-readiness-flap\r\n");
  // Terminal 2 is detached and stays so until Reconnect: its output could not
  // be verified.
  await page.getByRole("tab", { name: "Terminal 2", exact: true }).click();
  output(attached(state, sessionId(2))[0], "out-of-order", 7n);
  await expect(connectionStatus(page, sessionId(2))).toHaveText("Connection closed because terminal output could not be verified.");
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  const lists = state.lists;
  // One failed read leaves the Sandbox's state unknown, not stopped: the open
  // terminal keeps its socket and its input, nothing new starts, and the
  // disconnected tab says why it waits.
  state.statusAvailable = false;
  await sandboxChanged(page);
  await expect(connectionStatus(page, sessionId(2))).toHaveText("Sandbox status is unavailable. Terminal controls are paused.");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  await page.getByRole("tab", { name: "Terminal 1", exact: true }).click();
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Connected");
  expect(first.closed).toBeFalsy();
  await page.getByRole("textbox", { name: "Terminal input" }).focus();
  await page.keyboard.insertText("typed-while-unknown");
  await page.clock.runFor(100);
  await expect.poll(() => first.frames.filter((frame) => frame.type === "input").map((frame) => frame.data).join(""))
    .toContain("typed-while-unknown");
  // The status returns: the open terminal never dropped, so nothing re-lists
  // or re-attaches, and the disconnected tab offers Reconnect again.
  state.statusAvailable = true;
  await advance(page, 5000); // the failed read is retried 5 s later
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Connected");
  await page.getByRole("tab", { name: "Terminal 2", exact: true }).click();
  await expect(connectionStatus(page, sessionId(2))).toHaveText("Disconnected. Reconnect to resume this terminal.");
  await expect(page.getByRole("button", { name: "Reconnect", exact: true })).toBeEnabled();
  expect(state.connections).toHaveLength(2);
  expect(state.lists).toBe(lists);
  // A status that says the Sandbox stopped still pauses the open terminal.
  state.running = false;
  await sandboxChanged(page);
  await expect.poll(() => first.closed).toBe(true);
  await expect(connectionStatus(page, sessionId(1))).toHaveText("Start this Sandbox to use its terminals.");
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("automatic retries back off to a cap, revalidate only the failing tab, and stop when its session disappears", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }, { sessionId: sessionId(2), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(2);
  const [sibling] = attached(state, sessionId(2));
  const status = connectionStatus(page, sessionId(1));
  await expect(status).toHaveText("Connected");
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  // Each replacement is accepted and then closes at once, like a failing upstream.
  const fail = async (count: number) => {
    await expect(status).toHaveText("Connected");
    attached(state, sessionId(1))[count - 1].route.close({ code: 1011, reason: "upstream unavailable" });
    await expect(status).toHaveText("Disconnected. Reconnecting…");
  };
  await fail(1);
  const lists = state.lists;
  for (const [delay, count] of [[1000, 2], [2000, 3], [4000, 4], [8000, 5], [15000, 6]] as const) {
    await advance(page, delay - 1);
    await expect(status).toHaveText("Disconnected. Reconnecting…");
    expect(attached(state, sessionId(1))).toHaveLength(count - 1);
    await advance(page, 1);
    await expect.poll(() => attached(state, sessionId(1)).length).toBe(count);
    await fail(count);
  }
  // Only the third attempt re-read the inventory, and the sibling stayed attached.
  expect(state.lists).toBe(lists + 1);
  expect(sibling.closed).toBe(false);
  expect(state.connections).toHaveLength(7);
  state.sessions = state.sessions.filter((session) => session.sessionId !== sessionId(1));
  await advance(page, 14_999);
  await expect(status).toHaveText("Disconnected. Reconnecting…");
  await advance(page, 1);
  await expect(status).toHaveText("This terminal is no longer available.");
  await expect(page.locator("[data-terminal-message]")).toContainText("no longer available");
  expect(state.lists).toBe(lists + 2);
  await advance(page, 60_000);
  await advance(page, 60_000);
  expect(attached(state, sessionId(1))).toHaveLength(6);
  expect(sibling.closed).toBe(false);
  await expect(connectionStatus(page, sessionId(2))).toHaveText("Connected");
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("a replacement that closes before the stability window does not reset the backoff", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const connection = page.locator("[data-terminal-connection]");
  await expect(connection).toHaveText("Connected");
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  state.connections[0].route.close({ code: 1011, reason: "upstream restarted" });
  await advance(page, 1000);
  await expect.poll(() => state.connections.length).toBe(2);
  await expect(connection).toHaveText("Connected");
  // Open for less than five seconds: the next wait doubles.
  await advance(page, 4999);
  state.connections[1].route.close({ code: 1011, reason: "upstream restarted" });
  await expect(connection).toHaveText("Disconnected. Reconnecting…");
  await advance(page, 1999);
  await expect(connection).toHaveText("Disconnected. Reconnecting…");
  expect(state.connections).toHaveLength(2);
  await advance(page, 1);
  await expect.poll(() => state.connections.length).toBe(3);
  await expect(connection).toHaveText("Connected");
  // Open for the full window: the next loss waits only one second again.
  await advance(page, 5000);
  state.connections[2].route.close({ code: 1011, reason: "upstream restarted" });
  await expect(connection).toHaveText("Disconnected. Reconnecting…");
  await advance(page, 999);
  await expect(connection).toHaveText("Disconnected. Reconnecting…");
  expect(state.connections).toHaveLength(3);
  await advance(page, 1);
  await expect.poll(() => state.connections.length).toBe(4);
  expect(state.connections.every((item) => item.url.searchParams.get("session_id") === sessionId(1))).toBe(true);
  expect(state.lists).toBe(1);
  expect(state.launches).toBe(0);
});

test("an account change found by revalidation pauses every terminal even while a launch is pending", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(11), state: "running" }, { sessionId: sessionId(12), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(2);
  const [sibling] = attached(state, sessionId(12));
  const status = connectionStatus(page, sessionId(11));
  await expect(status).toHaveText("Connected");
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  for (const [count, delay] of [[1, 1000], [2, 2000]] as const) {
    await expect(status).toHaveText("Connected");
    attached(state, sessionId(11))[count - 1].route.close({ code: 1011, reason: "upstream unavailable" });
    await advance(page, delay);
    await expect.poll(() => attached(state, sessionId(11)).length).toBe(count + 1);
  }
  await expect(status).toHaveText("Connected");
  attached(state, sessionId(11))[2].route.close({ code: 1011, reason: "upstream unavailable" });
  await expect(status).toHaveText("Disconnected. Reconnecting…");
  // The third attempt's inventory read is held while a launch starts.
  let releaseList!: () => void;
  state.listGate = new Promise<void>((resolve) => { releaseList = resolve; });
  await advance(page, 4000);
  await expect.poll(() => state.lists).toBe(2);
  let releaseLaunch!: () => void;
  state.launchGate = new Promise<void>((resolve) => { releaseLaunch = resolve; });
  await newTerminalTab(page);
  await expect.poll(() => state.launches).toBe(1);
  state.accountId = "account-b";
  state.sessions = [];
  releaseList();
  // Output stays hidden and no transport stays open until identity is known.
  await expect(page.locator("[data-terminal-panels]")).toBeHidden();
  await expect.poll(() => sibling.closed).toBe(true);
  expect(state.lists).toBe(2);
  releaseLaunch();
  await expect.poll(() => state.lists).toBe(3);
  await expect(page.locator(`[data-terminal-session-id="${sessionId(11)}"]`)).toHaveCount(0);
  await expect(page.locator(`[data-terminal-session-id="${sessionId(12)}"]`)).toHaveCount(0);
  expect(await page.evaluate(() => sessionStorage.getItem("codewire:terminal:v1:account"))).toBe("account-b");
  expect(state.launches).toBe(1);
  expect(state.stops).toBe(0);
});

test("readiness returning during a pending launch re-lists sessions before re-attaching", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(11), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  await expect(connectionStatus(page, sessionId(11))).toHaveText("Connected");
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  let releaseLaunch!: () => void;
  state.launchGate = new Promise<void>((resolve) => { releaseLaunch = resolve; });
  await newTerminalTab(page);
  await expect.poll(() => state.launches).toBe(1);
  // The Sandbox reports stopped, then running again: it may have restarted.
  state.running = false;
  await sandboxChanged(page);
  await expect(connectionStatus(page, sessionId(11))).toHaveText("Start this Sandbox to use its terminals.");
  state.running = true;
  await sandboxChanged(page);
  await expect(connectionStatus(page, sessionId(11))).toHaveText("Reconnecting…");
  expect(state.lists).toBe(1);
  // Completing the launch promptly re-lists; the clock does not advance.
  releaseLaunch();
  await expect.poll(() => state.lists).toBe(2);
  await expect.poll(() => attached(state, sessionId(11)).length).toBe(2);
  await expect(connectionStatus(page, sessionId(11))).toHaveText("Connected");
  await expect(page.getByRole("tab")).toHaveCount(2);
  expect(state.launches).toBe(1);
  expect(state.stops).toBe(0);
});

test("a hidden page makes no automatic attempts and returning revalidates before re-attaching", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const cursor = output(state.connections[0], "before-hidden\r\n");
  await expect.poll(() => state.connections[0].frames.some((frame) => frame.type === "ack" && frame.offset === String(cursor))).toBe(true);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await settleReadiness(page);
  const connection = page.locator("[data-terminal-connection]");
  state.connections[0].route.close({ code: 1011, reason: "upstream restarted" });
  await expect(connection).toHaveText("Disconnected. Reconnecting…");
  const visibility = (hidden: boolean) => page.evaluate((hidden) => {
    Object.defineProperty(document, "hidden", { configurable: true, get: () => hidden });
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => hidden ? "hidden" : "visible" });
    document.dispatchEvent(new Event("visibilitychange"));
  }, hidden);
  await visibility(true);
  await expect(connection).toHaveText("Sandbox status is unavailable. Terminal controls are paused.");
  // Readiness polling is paused while hidden, so there is no poll to settle.
  await page.clock.fastForward(60_000);
  await page.clock.fastForward(60_000);
  await expect(connection).toHaveText("Sandbox status is unavailable. Terminal controls are paused.");
  expect(state.connections).toHaveLength(1);
  expect(state.lists).toBe(1);
  await visibility(false);
  await expect.poll(() => state.connections.length).toBe(2);
  expect(state.lists).toBeGreaterThanOrEqual(2);
  expect(state.connections[1].url.searchParams.get("session_id")).toBe(sessionId(1));
  expect(state.connections[1].url.searchParams.get("output_offset")).toBe(String(cursor));
  await expectAttached(page);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("inventory keeps scheduled and protected deletion metadata visible on mobile", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 800 });
    await expect(page.locator("#quiet-mesa .cw-sandbox-lifetime")).toBeVisible();
    await expect(page.locator("#quiet-mesa .cw-sandbox-lifetime time")).toHaveAttribute("datetime", "2026-09-17T00:26:00.123456789Z");
    await expect(page.locator("#quiet-mesa .cw-sandbox-lifetime time")).toHaveAttribute("title", "Automatic deletion: 17 Sep 2026, 00:26 UTC");
    await expect(page.locator("#dry-harbor .cw-sandbox-lifetime")).toBeVisible();
    await expect(page.locator("#dry-harbor .cw-sandbox-lifetime")).toHaveText("Protected");
    await expect(page.locator("#dry-harbor .cw-sandbox-lifetime span")).toHaveAttribute("title", "Protected from automatic deletion");
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  }
});

test("inventory retains usable Actions at each responsive breakpoint and quick search offers supported destinations", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  const table = page.getByRole("table");
  await expect(table.locator('thead th:not([scope="col"])')).toHaveCount(0);
  await expect(table.locator("thead").getByText("Snapshot", { exact: true })).toHaveCount(0);
  await expect(table.locator("thead").getByText("Region", { exact: true })).toHaveCount(0);
  await expect(page.locator(".cw-quota-stub")).toHaveCount(0);
  for (const width of [1280, 900, 390]) {
    await page.setViewportSize({ width, height: 800 });
    await expect(table.getByRole("columnheader", { name: "Actions" })).toBeVisible();
    await expect(page.locator("#quiet-mesa .cw-action-cell")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  }
  await page.keyboard.press("/");
  const search = page.getByRole("dialog", { name: "Search Codewire" });
  await expect(search).toBeVisible();
  await search.getByRole("textbox", { name: "Search Codewire" }).fill("credentials");
  await expect(search.getByRole("link", { name: "Credentials", exact: true })).toBeVisible();
  await expect(search.getByRole("link", { name: "Account", exact: true })).toBeHidden();
  await search.getByRole("textbox", { name: "Search Codewire" }).fill("application secrets");
  await expect(search.getByRole("link", { name: "Personal application secrets", exact: true })).toBeVisible();
  await expect(search.getByRole("link", { name: "Organization application secrets", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(search).not.toBeVisible();
});

test("inventory row menu opens a dialog, guards edits and returns focus without mutation", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  let mutations = 0;
  page.on("request", (request) => { if (request.method() === "POST") mutations += 1; });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  const row = page.locator("#quiet-mesa");
  const actions = row.locator(".cw-row-menu");
  const opener = actions.getByRole("button", { name: "Save checkpoint…", exact: true });
  const dialog = page.getByRole("dialog", { name: "Save checkpoint of quiet-mesa", exact: true });
  const checkpointName = dialog.getByLabel("Checkpoint name", { exact: true });
  // A menu of plain items: nothing in it is a disclosure with its own marker.
  await actions.locator(":scope > summary").click();
  await expect(actions.locator(".cw-menu-panel details")).toHaveCount(1); // the no-script Stop fallback only
  await opener.click();
  await expect(dialog).toBeVisible();
  await checkpointName.fill("before-refactor");
  // An edited form asks before it is thrown away.
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(checkpointName).toHaveValue("before-refactor");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(dialog).not.toBeVisible();
  await expect(opener).toBeFocused();
  await expect(actions).toHaveJSProperty("open", true);
  await page.keyboard.press("Escape");
  await expect(actions).toHaveJSProperty("open", false);
  await expect(actions.locator(":scope > summary")).toBeFocused();
  await actions.locator(":scope > summary").click();
  await opener.click();
  await expect(checkpointName).toHaveValue("quiet-mesa-checkpoint");
  expect(mutations).toBe(0);
});

test("inventory Stop keeps its selected payload across refresh and submits only after confirmation", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const posts: URLSearchParams[] = [];
  await page.route("**/example-org/_actions/sandboxes/stop", async (route) => {
    posts.push(new URLSearchParams(route.request().postData() || ""));
    await route.fulfill({ status: 200, contentType: "text/html", body: "<h1>Stopped</h1>" });
  });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  const actions = page.locator("#quiet-mesa .cw-row-menu");
  await actions.locator(":scope > summary").click();
  const opener = page.locator("#quiet-mesa [data-inventory-stop]");
  await opener.click();
  const dialog = page.getByRole("dialog", { name: "Stop quiet-mesa?" });
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(opener).toBeFocused();
  await opener.click();
  await page.keyboard.press("Escape");
  await expect(dialog).not.toBeVisible();
  await expect(opener).toBeFocused();
  await opener.click();
  await page.mouse.click(1, 1);
  await expect(dialog).not.toBeVisible();
  expect(posts).toHaveLength(0);
  await opener.click();
  await page.evaluate(() => {
    const row = document.querySelector("#quiet-mesa")!;
    const replacement = row.cloneNode(true) as HTMLElement;
    const trigger = replacement.querySelector<HTMLButtonElement>("[data-inventory-stop]")!;
    trigger.hidden = true;
    trigger.dataset.environmentId = "00000000-0000-0000-0000-000000000002";
    trigger.dataset.environmentName = "another-sandbox";
    row.replaceWith(replacement);
    replacement.parentElement!.dispatchEvent(new Event("htmx:afterSwap", { bubbles: true }));
    trigger.click();
  });
  await expect(dialog).toBeVisible();
  await expect(dialog.locator('input[name="environment_id"]')).toHaveValue("00000000-0000-0000-0000-000000000001");
  await expect(page.locator("#quiet-mesa [data-inventory-stop]")).not.toHaveAttribute("hidden");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(posts).toHaveLength(0);
  await page.locator("#quiet-mesa [data-inventory-stop]").click();
  const replacementDialog = page.getByRole("dialog", { name: "Stop another-sandbox?" });
  await page.locator("#quiet-mesa").evaluate((row) => row.remove());
  await replacementDialog.getByRole("button", { name: "Stop Sandbox", exact: true }).click();
  await expect.poll(() => posts.length).toBe(1);
  expect(Object.fromEntries(posts[0])).toEqual({ _csrf: "fixture-csrf", environment_id: "00000000-0000-0000-0000-000000000002", list_search: "quiet-mesa", list_state: "running" });
});

test("inventory Stop has an explicit no-JavaScript confirmation", async ({ browser }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const context = await browser.newContext({ javaScriptEnabled: false });
  try {
    const page = await context.newPage();
    let posts = 0;
    page.on("request", (request) => { if (request.method() === "POST") posts += 1; });
    await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
    await page.locator("#quiet-mesa .cw-row-menu > summary").click();
    const fallback = page.locator("#quiet-mesa [data-inventory-stop-fallback]");
    await fallback.locator(":scope > summary").click();
    await expect(fallback).toContainText("terminal sessions will end");
    await expect(fallback.getByRole("button", { name: "Stop Sandbox", exact: true })).toBeVisible();
    await expect(fallback.locator("form")).toHaveAttribute("action", "/example-org/_actions/sandboxes/stop");
    await fallback.locator(":scope > summary").click();
    expect(posts).toBe(0);
  } finally { await context.close(); }
});

// The Sandbox page's Resize form for a browser without scripts sits in
// <noscript>: with scripts it is never drawn, so it cannot flash beside the
// Resize button; without them it is how a Sandbox is resized (#4542).
test("Sandbox Resize keeps a no-JavaScript form that scripts never draw", async ({ browser }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const context = await browser.newContext({ javaScriptEnabled: false });
  try {
    const page = await context.newPage();
    let posts = 0;
    page.on("request", (request) => { if (request.method() === "POST") posts += 1; });
    await page.goto(`${origin}/reference/fixtures/sandbox-resize.html`);
    const fallback = page.locator("details[data-sandbox-resize]");
    await fallback.locator(":scope > summary").click();
    await expect(fallback.getByLabel("CPU", { exact: true })).toBeVisible();
    await expect(fallback.getByRole("button", { name: "Review resize", exact: true })).toBeVisible();
    await expect(fallback.locator("form")).toHaveAttribute("action", "/fixture-org/_actions/sandboxes/resize/plan");
    expect(posts).toBe(0);
  } finally { await context.close(); }
  const scripted = await browser.newPage();
  try {
    await scripted.goto(`${origin}/reference/fixtures/sandbox-resize.html`);
    await expect(scripted.getByRole("button", { name: "Resize", exact: true })).toBeVisible();
    await expect(scripted.locator("details[data-sandbox-resize]")).toHaveCount(0);
  } finally { await scripted.close(); }
});

test("unified Info panel opens from title or Info button with safe-triangle hover and standardized More actions menu", { tag: "@mobile" }, async ({ page }) => {
  await transport(page);
  await openFixture(page);
  const titleTrigger = page.locator(".cw-workspace-title h1 > button.cw-workspace-title-trigger");
  const infoTrigger = page.locator("[data-sandbox-info-trigger]");
  const card = page.locator("#sandbox-details-card");
  const expectedTerms = [
    "Privacy",
    "Region",
    "Preset",
    "Resources",
    "Credential profile",
    "Secrets",
    "Network policy",
    "Mesh Network",
    "Created",
    "Running time",
    "Rate",
    "ID",
  ];
  const expectedValues = [
    "Private",
    "EU-WEST",
    "Custom",
    "1 vCPU · 2 GiB · 10 GiB",
    "Work",
    "backend-api · Personal",
    "open",
    "team · attached",
    "just now",
    "6m",
    "$0.07287/h",
    "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
  ];

  // Header metadata is collapsed into the Info panel rather than scattered across the title bar.
  await expect(page.locator(".cw-workspace-title .cw-visibility-pill")).toHaveCount(0);
  await expect(page.locator(".cw-workspace-title .cw-workspace-resources")).toHaveCount(0);
  await expect(page.locator(".cw-workspace-details .cw-menu-heading")).toHaveCount(0);
  await expect(page.locator("#sandbox-details-title")).toHaveCount(0);

  // Opening via title hover (desktop) or tap (mobile) displays metadata at the top of the unified Info panel.
  await expect(card).toBeHidden();
  if ((page.viewportSize()?.width ?? 0) > 672) {
    await titleTrigger.hover();
    await expect(card).toBeVisible();
    // Safe-triangle hover: moving diagonally across the gap toward the far corner of the panel keeps it open.
    const triggerBox = (await titleTrigger.boundingBox())!;
    const cardBox = (await card.boundingBox())!;
    const midX = Math.round(triggerBox.x + triggerBox.width * 0.5 + (cardBox.x + cardBox.width - (triggerBox.x + triggerBox.width * 0.5)) * 0.5);
    const midY = Math.round((triggerBox.y + triggerBox.height + cardBox.y) / 2);
    await page.mouse.move(midX, midY, { steps: 6 });
    await page.waitForTimeout(180);
    await expect(card).toBeVisible();
    await page.mouse.move(Math.round(cardBox.x + cardBox.width - 16), Math.round(cardBox.y + 16), { steps: 4 });
    await expect(card).toBeVisible();
  } else {
    await titleTrigger.tap();
    await expect(card).toBeVisible();
  }
  await expect(card.locator(".cw-workspace-details")).toHaveAttribute("aria-label", "Sandbox details");
  await expect(card.locator(".cw-workspace-details dt")).toHaveText(expectedTerms);
  await expect(card.locator(".cw-workspace-details dd")).toHaveText(expectedValues);
  const bounds = await card.boundingBox();
  expect(bounds).not.toBeNull();
  expect(bounds!.x).toBeGreaterThanOrEqual(0);
  expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(page.viewportSize()!.width + 1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);

  await page.keyboard.press("Escape");
  await expect(card).toBeHidden();

  // Clicking the info icon beside the Sandbox name pins the Info panel open; clicking again closes it.
  await infoTrigger.click();
  await expect(card).toBeVisible();
  const infoBounds = await card.boundingBox();
  expect(infoBounds).not.toBeNull();
  expect(infoBounds!.x).toBeGreaterThanOrEqual(0);
  expect(infoBounds!.x + infoBounds!.width).toBeLessThanOrEqual(page.viewportSize()!.width + 1);
  await infoTrigger.click();
  await expect(card).toBeHidden();

  // Keyboard focus from the Back link reaches the title trigger and reveals the Info panel.
  await page.getByRole("link", { name: "Back to Sandboxes", exact: true }).focus();
  await page.keyboard.press("Tab");
  await expect(titleTrigger).toBeFocused();
  await expect(card).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(card).toBeHidden();

  // The standardized More actions menu holds actions only (no inline details wall, no top-level Resize).
  const menu = await openMenu(page, "More actions");
  await expect(menu.locator(".cw-workspace-details")).toHaveCount(0);
  await expect(menu.getByRole("button", { name: "Resize", exact: true })).toHaveCount(0);
  for (const label of ["Edit", "Suspend", "Hibernate", "Stop", "Snapshots", "Save checkpoint…", "Restore checkpoint…", "Fork", "Delete"]) {
    await expect(menu.getByRole("button", { name: label, exact: true })).toBeVisible();
  }
});

test("inventory Stop retains its native fallback when refreshed metadata is invalid", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  await page.evaluate(() => {
    const row = document.querySelector("#quiet-mesa")!;
    const replacement = row.cloneNode(true) as HTMLElement;
    const trigger = replacement.querySelector<HTMLButtonElement>("[data-inventory-stop]")!;
    trigger.hidden = true;
    trigger.dataset.environmentId = "invalid-id";
    replacement.querySelector<HTMLElement>("[data-inventory-stop-fallback]")!.hidden = false;
    row.replaceWith(replacement);
    replacement.parentElement!.dispatchEvent(new Event("htmx:afterSwap", { bubbles: true }));
  });
  await page.locator("#quiet-mesa .cw-row-menu > summary").click();
  await expect(page.locator("#quiet-mesa [data-inventory-stop]")).toBeHidden();
  const fallback = page.locator("#quiet-mesa [data-inventory-stop-fallback]");
  await expect(fallback).toBeVisible();
  await fallback.locator(":scope > summary").click();
  await expect(fallback.getByRole("button", { name: "Stop Sandbox", exact: true })).toBeVisible();
  await expect(page.locator("[data-inventory-stop-dialog]")).not.toBeVisible();
});

test("live deletion metadata preserves nanoseconds, terminal and open confirmation without inferring expiry", { tag: "@mobile" }, async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  state.detail = { state: "running", desiredState: "started", tone: "success", lastEvent: "just now",
    resources: "0.75 vCPU · 1536 MiB · 10 GiB", cpuMillicores: 750, memoryMib: 1536, diskGib: 10,
    startEligible: false, stopEligible: true, deleteEligible: true, actionsAllowed: true, pending: false,
    deletionState: "scheduled", shutdownAt: "1970-01-01T00:00:00.123456789Z" };
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "deadline-preserved-output\r\n");
  const terminal = await page.locator("[data-terminal-root]").elementHandle();
  const lifetime = page.locator("[data-sandbox-lifetime]");
  await expect(lifetime.locator("time")).toHaveAttribute("datetime", state.detail.shutdownAt!);
  await expect(lifetime).toHaveText("01 Jan 1970, 00:00 UTC");
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await (await sandboxAction(page, "Stop")).click();
  const dialog = page.getByRole("dialog", { name: "Stop Fixture Sandbox?" });
  state.detail = { ...state.detail, shutdownAt: "2026-09-17T00:26:00.987654321Z" };
  await checkReadinessNow(page);
  await expect(lifetime.locator("time")).toHaveAttribute("datetime", state.detail.shutdownAt!);
  await expect(lifetime).toHaveText("17 Sep 2026, 00:26 UTC");
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await expect(dialog.getByRole("button", { name: "Stop Sandbox", exact: true })).toBeEnabled();
  state.detail = { ...state.detail, deletionState: "protected", shutdownAt: null };
  await checkReadinessNow(page);
  await expect(lifetime).toHaveText("off (protected)");
  await expect(lifetime.locator("time")).toHaveCount(0);
  const geometry = await page.locator(".cw-workspace-main").evaluate((main) => ({
    overflow: main.scrollHeight - main.clientHeight,
    output: main.querySelector("[data-terminal-root]")!.getBoundingClientRect().height,
  }));
  expect(geometry.output).toBeGreaterThanOrEqual(180);
  expect(geometry.overflow).toBeLessThanOrEqual(1);
  state.detail = { ...state.detail, deletionState: "unavailable" };
  await checkReadinessNow(page);
  await expect(lifetime).toHaveText("unavailable");
  await expect(dialog.getByRole("button", { name: "Stop Sandbox", exact: true })).toBeEnabled();
  expect(await terminal!.evaluate((node) => node.isConnected)).toBe(true);
  await expect(page.getByRole("tabpanel")).toContainText("deadline-preserved-output");
  expect(state.connections.length).toBe(1);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("malformed or contradictory deletion metadata fails closed and retains last known deadline", async ({ page }) => {
  const state = await transport(page);
  // An attached terminal, so any launch below would come from the metadata.
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  state.detail = { state: "running", desiredState: "started", tone: "success", lastEvent: "just now",
    resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
    startEligible: false, stopEligible: true, deleteEligible: true, actionsAllowed: true, pending: false,
    deletionState: "scheduled", shutdownAt: "2026-09-17T00:26:00.123456789Z" };
  await openFixture(page);
  const lifetime = page.locator("[data-sandbox-lifetime]");
  await expect(lifetime).toHaveText("17 Sep 2026, 00:26 UTC");
  for (const [deletionState, shutdownAt] of [
    ["scheduled", null], ["scheduled", "2026-02-30T00:26:00.123456789Z"],
    ["scheduled", "0000-01-01T00:00:00.000000000Z"], ["scheduled", "2026-09-17T00:26:00.12345678Z"],
    ["scheduled", "2026-09-17T00:26:00.123456789+00:00"], ["protected", "2026-09-17T00:26:00.123456789Z"],
    ["unexpected", null],
  ] as Array<[string, string | null]>) {
    state.detail = { ...state.detail, deletionState, shutdownAt };
    await checkReadinessNow(page);
    await expect(page.locator("[data-sandbox-observation-status]")).toContainText("unavailable");
    await expect(lifetime).toHaveText("17 Sep 2026, 00:26 UTC");
    await expect(await sandboxAction(page, "Stop")).toBeDisabled();
    // Re-establish a valid observation so every invalid case proves a fresh
    // transition, rather than merely inheriting the first unavailable result.
    state.detail = { ...state.detail, deletionState: "scheduled", shutdownAt: "2026-09-17T00:26:00.123456789Z" };
    await checkReadinessNow(page);
    await expect(await sandboxAction(page, "Stop")).toBeEnabled();
  }
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("live detail distinguishes pending desired state and preserves terminal and confirmation nodes", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "live-status-preserved-output\r\n");
  await expect(page.getByRole("tabpanel")).toContainText("live-status-preserved-output");
  const terminal = await page.locator("[data-terminal-root]").elementHandle();
  await (await sandboxAction(page, "Stop")).click();
  const dialog = page.getByRole("dialog", { name: "Stop Fixture Sandbox?" });
  await expect(dialog).toBeVisible();
  state.detail = { state: "running", desiredState: "stopped", tone: "success", lastEvent: "a moment ago",
    resources: "2 vCPU · 4 GiB · 20 GiB", cpuMillicores: 2000, memoryMib: 4096, diskGib: 20,
    startEligible: false, stopEligible: false, deleteEligible: false, deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: true };
  // Request from outside the modal without disturbing its focused Cancel.
  await checkReadinessNow(page);
  await expect(page.locator("[data-sandbox-observation-status]")).toContainText("operation is pending");
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await expect(dialog.getByRole("button", { name: "Stop Sandbox", exact: true })).toBeDisabled();
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await expect(dialog).toBeVisible();
  expect(await terminal!.evaluate((node) => node.isConnected)).toBe(true);
  await expect(page.getByRole("tabpanel")).toContainText("live-status-preserved-output");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  state.running = false;
  state.setupComplete = false;
  state.detail = { ...state.detail, state: "stopped", tone: "neutral", startEligible: true,
    stopEligible: false, deleteEligible: true, pending: false };
  await checkReadinessNow(page);
  await expect(page.locator("[data-sandbox-state]")).toHaveText("stopped");
  await expect(page.locator('#sandbox-start-form button[data-sandbox-action="start"]')).toBeEnabled();
  await expect(page.getByRole("button", { name: "Stop", exact: true })).toBeHidden();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  expect(await terminal!.evaluate((node) => node.isConnected)).toBe(true);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("live detail pauses stale actions and leaves an open Resize draft unchanged", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  // An attached terminal, so any launch below would come from the status.
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await pauseClock(page);
  await settleReadiness(page);
  await page.evaluate(() => {
    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.dataset.dialogOpen = "sandbox-resize";
    trigger.textContent = "Resize";
    document.body.append(trigger);
    trigger.click();
  });
  const resize = page.getByRole("dialog", { name: "Resize Fixture Sandbox", exact: true });
  await resize.getByLabel("CPU", { exact: true }).selectOption("4000");
  state.statusAvailable = false;
  await sandboxChanged(page);
  await expect(page.locator("[data-sandbox-observation-status]")).toContainText("status is unavailable");
  await expect(resize.getByRole("button", { name: "Review resize" })).toBeDisabled();
  await expect(resize).toBeVisible();
  await expect(resize.getByLabel("CPU", { exact: true })).toHaveValue("4000");
  state.statusAvailable = true;
  state.detail = { state: "running", desiredState: "started", tone: "success", lastEvent: "a moment ago",
    resources: "2 vCPU · 4 GiB · 20 GiB", cpuMillicores: 2000, memoryMib: 4096, diskGib: 20,
    startEligible: false, stopEligible: true, deleteEligible: true, deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: false };
  await advance(page, 5000); // the failed read is retried 5 s later
  await expect(page.locator("[data-sandbox-resources]")).toHaveText([state.detail.resources, state.detail.resources]);
  await expect(resize.getByLabel("CPU", { exact: true })).toHaveValue("4000");
  await expect(resize.getByRole("button", { name: "Review resize" })).toBeEnabled();
  // Closed, the dialog follows the Sandbox's current resources again.
  await resize.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(resize).toBeHidden();
  await expect(page.locator('#sandbox-resize [name="cpu_millicores"]')).toHaveValue("2000");
  expect(state.launches).toBe(0);
});

test("displayed lifecycle state is not inferred from policy-gated terminal readiness", async ({ page }) => {
  const state = await transport(page);
  state.running = false;
  state.detail = { state: "running", desiredState: "started", tone: "success", lastEvent: "just now",
    resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
    startEligible: false, stopEligible: false, deleteEligible: true, deletionState: "unscheduled", shutdownAt: null, actionsAllowed: false, pending: false };
  await openFixture(page);
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await expect(page.getByRole("button", { name: "Start", exact: true })).toBeHidden();
  await expect(page.getByRole("button", { name: "Stop", exact: true })).toBeHidden();
  await expect(page.getByRole("button", { name: "Edit", exact: true })).toBeHidden();
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeDisabled();
  expect(state.launches).toBe(0);
});

test("a lifecycle submit remains locked across fresh polling and a cached return until explicit reload", async ({ page }) => {
  const state = await transport(page);
  state.running = false;
  state.setupComplete = false;
  let submitted = 0;
  await page.route("**/_actions/sandboxes/delete", async (route) => {
    submitted += 1;
    const form = new URLSearchParams(route.request().postData() || "");
    expect([...form.keys()].sort()).toEqual(["_csrf", "environment_id", "list_search", "list_state", "return_to"]);
    expect(form.get("environment_id")).toBe(environment);
    expect(form.get("return_to")).toBe("detail");
    expect(form.get("list_search")).toBe("quiet-mesa");
    expect(form.get("list_state")).toBe("running");
    // Synthetic unacknowledged native navigation: 204 keeps this document.
    await route.fulfill({ status: 204, body: "" });
  });
  await openFixture(page);
  const menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Delete", exact: true }).click();
  await page.locator('#sandbox-delete [data-sandbox-action="delete"]').click();
  await expect.poll(() => submitted).toBe(1);
  await checkReadinessNow(page);
  await expect(page.locator("[data-sandbox-observation-status]")).toContainText("Action submitted");
  await expect(page.locator('#sandbox-delete [data-sandbox-action="delete"]')).toBeDisabled();
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  await expect(page.locator("[data-sandbox-observation-status]")).toContainText("outcome is not confirmed");
  await expect(page.getByRole("link", { name: "Reload Sandbox status", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Reload Sandbox status", exact: true })).toHaveAttribute("href", "terminal-tabs.html?list_search=quiet-mesa&list_state=running");
  await expect(page.getByRole("link", { name: "Back to Sandboxes", exact: true })).toHaveAttribute("href", "sandboxes.html?search=quiet-mesa&state=running");
  await expect(page.locator("[data-terminal-reload]")).toHaveAttribute("href", "terminal-tabs.html?list_search=quiet-mesa&list_state=running");
  await page.locator('#sandbox-delete [data-sandbox-action="delete"]').evaluate((button: HTMLButtonElement) => button.form!.requestSubmit(button));
  await expect(page.locator('#sandbox-delete [data-sandbox-action="delete"]')).toBeDisabled();
  expect(submitted).toBe(1);
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("a prevented native lifecycle submit does not leave the submission lock latched", async ({ page }) => {
  const state = await transport(page);
  state.running = false;
  state.setupComplete = false;
  await openFixture(page);
  const menu = await openMenu(page, "More actions");
  await menu.getByRole("button", { name: "Delete", exact: true }).click();
  await page.evaluate(() => document.addEventListener("submit", (event) => event.preventDefault(), { once: true }));
  await page.locator('#sandbox-delete [data-sandbox-action="delete"]').click();
  await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
  await checkReadinessNow(page);
  await expect(page.locator('#sandbox-delete [data-sandbox-action="delete"]')).toBeEnabled();
  await expect(page.getByRole("link", { name: "Reload Sandbox status", exact: true })).toBeHidden();
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("returning to the page with the same account keeps the terminal connected and on screen", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "kept-on-return\r\n");
  const panel = page.getByRole("tabpanel");
  await expect(panel).toContainText("kept-on-return");
  // Record any moment the output or the status-bar group is hidden.
  await page.evaluate(() => {
    const hidden: string[] = [];
    for (const selector of ["[data-terminal-panels]", "[data-terminal-statuses]"]) {
      const node = document.querySelector<HTMLElement>(selector)!;
      new MutationObserver(() => { if (node.hidden) hidden.push(selector); })
        .observe(node, { attributes: true, attributeFilter: ["hidden"] });
    }
    Object.assign(window, { hiddenOnReturn: hidden });
  });
  const lists = state.lists;
  await page.evaluate(() => { dispatchEvent(new Event("blur")); dispatchEvent(new Event("focus")); });
  await expect.poll(() => state.lists).toBe(lists + 1);
  await expect(page.locator("[data-terminal-connection]")).toHaveText("Connected");
  await page.locator(".xterm-helper-textarea").focus();
  await page.keyboard.insertText("after-return");
  await expect.poll(() => state.connections[0].frames.filter((frame) => frame.type === "input").map((frame) => frame.data).join(""))
    .toContain("after-return");
  expect(state.connections).toHaveLength(1);
  expect(state.connections[0].closed).toBeFalsy();
  expect(await page.evaluate(() => (window as unknown as { hiddenOnReturn: string[] }).hiddenOnReturn)).toEqual([]);
  await expect(panel).toContainText("kept-on-return");
});

test("an account change found on return clears the old account's output", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  output(state.connections[0], "old-foreground-account\r\n");
  await expect(page.getByRole("tabpanel")).toContainText("old-foreground-account");
  state.accountId = "account-b";
  state.sessions = [];
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect.poll(() => state.lists).toBe(3);
  await expect.poll(() => state.connections[0].closed).toBe(true);
  await expect(page.getByRole("button", { name: "New tab", exact: true })).toBeEnabled();
  await expect(page.locator(".xterm")).toHaveCount(0);
  expect(await page.evaluate(() => sessionStorage.getItem("codewire:terminal:v1:account"))).toBe("account-b");
  expect(state.launches).toBe(0);
  expect(state.stops).toBe(0);
});

test("oversized input and a full browser send buffer are never queued for replay", async ({ page }) => {
  const state = await transport(page);
  // Before the page loads, so it also records the automatic terminal's socket.
  await page.addInitScript(() => {
    const Native = WebSocket;
    const sockets: WebSocket[] = [];
    (window as unknown as { terminalTestSockets: WebSocket[] }).terminalTestSockets = sockets;
    window.WebSocket = class extends Native {
      constructor(url: string | URL, protocols?: string | string[]) { super(url, protocols); sockets.push(this); }
    };
  });
  await openFixture(page);
  await automaticTerminal(page, state);
  const input = page.getByRole("tabpanel").getByRole("textbox", { name: "Terminal input" });
  await input.focus();
  await page.keyboard.insertText("x".repeat(16385));
  await expect(page.locator("[data-terminal-connection]")).toContainText("Input is too large");
  expect(state.connections[0].frames.some((frame) => frame.type === "input")).toBe(false);
  await page.evaluate(() => Object.defineProperty((window as unknown as { terminalTestSockets: WebSocket[] }).terminalTestSockets[0], "bufferedAmount", { configurable: true, value: 262144 }));
  await page.keyboard.type("x");
  await expect(page.locator("[data-terminal-connection]")).toContainText("will not be resent");
  expect(state.connections[0].frames.some((frame) => frame.type === "input")).toBe(false);
  // The stalled transport reconnects automatically; the unsent input is gone.
  await expect.poll(() => state.connections.length).toBe(2);
  expect(state.connections[1].url.searchParams.get("session_id")).toBe(sessionId(1));
  await expectAttached(page);
  expect(state.connections[1].frames.some((frame) => frame.type === "input")).toBe(false);
  expect(state.stops).toBe(0);
});

test("output after a final state is rejected and auth failure clears retained display", async ({ page }) => {
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const cursor = output(state.connections[0], "before-exit\r\n");
  await expect(page.getByRole("tabpanel")).toContainText("before-exit");
  state.connections[0].route.send(JSON.stringify({ type: "status", state: "exited", exitCode: 0 }));
  output(state.connections[0], "invalid-after-exit", cursor);
  await expect(page.locator("[data-terminal-connection]")).toContainText("could not be verified");
  await expect(page.getByRole("tabpanel")).not.toContainText("invalid-after-exit");
  state.listStatus = 401;
  await (await terminalAction(page, "Refresh sessions")).click();
  await expect(page.getByRole("tab")).toHaveCount(0);
  await expect(page.locator(".xterm")).toHaveCount(0);
  expect(await page.evaluate(() => Object.keys(sessionStorage).filter((key) => key.startsWith("codewire:terminal:v1:")))).toEqual([]);
  expect(state.stops).toBe(0);
});

for (const limit of ["frames", "bytes"] as const) {
  test(`unrendered ${limit} are bounded and rejected without ACK or Stop`, async ({ page }) => {
    await holdRenderCallbacks(page);
    const state = await transport(page);
    state.sessions = [{ sessionId: sessionId(1), state: "running" }];
    await openFixture(page);
    await expect.poll(() => state.connections.length).toBe(1);
    let cursor = 0n;
    const count = limit === "frames" ? 65 : 9;
    for (let index = 0; index < count; index += 1) cursor = output(state.connections[0], "x".repeat(limit === "frames" ? 1 : 32768), cursor);
    await expect(page.locator("[data-terminal-connection]")).toContainText("could not be verified");
    expect(state.connections[0].frames.some((frame) => frame.type === "ack")).toBe(false);
    expect(state.stops).toBe(0);
  });
}

// Retry hides while it re-lists, so its status line holds focus; once it
// works, focus goes to the terminal it opens (#4533).
test("Retry hands focus to its status line while it re-lists, then to the tab it opens", async ({ page }) => {
  const state = await transport(page);
  state.listStatus = 409;
  state.listError = "sessions-refused";
  await openFixture(page);
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  state.listStatus = 200;
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  let release!: () => void;
  state.listGate = new Promise<void>((resolve) => { release = resolve; });
  await retry.focus();
  await page.keyboard.press("Enter");
  await expect(retry).toBeHidden();
  await expect(page.locator("[data-terminal-empty]")).toBeFocused();
  release();
  await expect(page.getByRole("tab")).toHaveCount(1);
  await expect(page.getByRole("tab")).toBeFocused();
  expect(state.lists).toBe(2);
  expect(state.launches).toBe(0);
});

test("Tab Home Page shows Agent, Terminal, Desktop on one line with no static badges and reattaches detached sessions", { tag: "@mobile" }, async ({ page }) => {
  const state = await transport(page);
  await openFixture(page);
  const home = page.locator("[data-home-tab-panel]:not([hidden])");
  await expect(home).toBeVisible();
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toHaveAttribute("aria-selected", "true");
  for (const label of ["Agent", "Terminal", "Desktop"]) {
    const choice = home.getByRole("button", { name: new RegExp(`^${label}\\b`) });
    await expect(choice).toBeVisible();
    const iconBox = (await choice.locator("svg").boundingBox())!;
    const titleBox = (await choice.locator(".cw-tab-home-choice-title").boundingBox())!;
    expect(Math.abs((iconBox.y + iconBox.height / 2) - (titleBox.y + titleBox.height / 2))).toBeLessThanOrEqual(2);
  }
  await expect(home).not.toContainText("VNC");
  await expect(home).not.toContainText("Durable PTY");
  // Launch a terminal, then open a second New tab and verify no duplicate detached list for already-open sessions.
  await home.locator('[data-home-open="terminal"]').click();
  await expect(page.getByRole("tab", { name: "Terminal 1", exact: true })).toBeVisible();
  // Add a second detached running session to inventory and refresh.
  state.sessions.push({ sessionId: sessionId(9), state: "running" });
  await (await terminalAction(page, "Refresh sessions")).click();
  await page.getByRole("button", { name: "New tab", exact: true }).click();
  const secondHome = page.locator("[data-home-tab-panel]:not([hidden])");
  await expect(secondHome.locator("[data-home-reattach] h3")).toHaveText("Running in this Sandbox");
  await secondHome.locator("[data-home-reattach]").getByRole("button", { name: "Reattach", exact: true }).click();
  await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", sessionId(9));
});

test("Tab Home Page hides only the Agent choice when the organization disables agent chat", async ({ page }) => {
  await transport(page);
  await page.route("**/reference/fixtures/terminal-tabs.html", async (route) => {
    const response = await route.fetch();
    const body = (await response.text()).replace('data-agent-chat-enabled="true"', 'data-agent-chat-enabled="false"');
    await route.fulfill({ response, body });
  });
  await openFixture(page);
  const home = page.locator("[data-home-tab-panel]:not([hidden])");
  await expect(home).toBeVisible();
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(home.locator('[data-home-open="agent"]')).toBeHidden();
  await expect(home.locator('[data-home-open="terminal"]')).toBeVisible();
  await expect(home.locator('[data-home-open="desktop"]')).toBeVisible();
  // Terminal and Desktop still work normally from the Tab Home Page.
  await home.locator('[data-home-open="terminal"]').click();
  await expect(page.getByRole("tab", { name: "Terminal 1", exact: true })).toBeVisible();
});

test("Agent tab composer opens stable one-level-at-a-time cascading menus with real provider icons", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await transport(page);
  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await expect(agentPanel.locator(".cw-agent-empty-title")).toHaveText("Start an agent session");
  await expect(agentPanel.locator("[data-agent-input]")).toHaveAttribute("placeholder", "What would you like to work on?");
  // Dead lock icon and /workspace pill are removed; only the real Attach image button remains on the left.
  await expect(agentPanel.locator("[data-agent-attach]")).toHaveAttribute("aria-label", "Attach image");
  await expect(agentPanel.locator('button[aria-label="Sandbox credentials"]')).toHaveCount(0);
  await expect(agentPanel.locator("[data-agent-project]")).toHaveCount(0);
  // Equal left, right and bottom padding on the composer around the pill bar.
  const pad = await agentPanel.locator(".cw-agent-composer").evaluate((el) => {
    const s = getComputedStyle(el);
    return { left: parseFloat(s.paddingLeft), right: parseFloat(s.paddingRight), bottom: parseFloat(s.paddingBottom) };
  });
  expect(pad.left).toBe(pad.right);
  expect(pad.left).toBe(pad.bottom);

  const trigger = agentPanel.locator("[data-agent-menu-trigger]");
  await trigger.click();
  const menu1 = agentPanel.locator("[data-agent-menu-root]");
  const menu2 = agentPanel.locator("[data-agent-menu-l2]");
  const menu3 = agentPanel.locator(".cw-agent-menu-models");
  await expect(menu1).toBeVisible();
  await expect(menu2).toBeHidden();
  await expect(menu3).toHaveCount(0);
  const box1 = (await menu1.boundingBox())!;

  await menu1.locator('[data-agent-menu-cat="agent"]').hover();
  await expect(menu2).toBeVisible();
  await expect(menu3).toBeHidden();
  const box1AfterL2 = (await menu1.boundingBox())!;
  expect(Math.abs(box1AfterL2.x - box1.x)).toBeLessThanOrEqual(1);

  await expect(menu2.getByRole("menuitem", { name: "Pi Durable", exact: true })).toBeEnabled();
  await menu2.getByRole("menuitem", { name: "Claude Code", exact: true }).hover();
  await expect(menu3).toBeVisible();
  const box1AfterL3 = (await menu1.boundingBox())!;
  expect(Math.abs(box1AfterL3.x - box1.x)).toBeLessThanOrEqual(1);

  await menu3.getByRole("menuitemradio", { name: "Sonnet 5.5", exact: true }).click();
  await expect(menu1).toBeHidden();
  await expect(trigger.locator("[data-agent-trigger-model]")).toHaveText("Sonnet 5.5");
  await expect(trigger.locator("use").first()).toHaveAttribute("href", /#icon-claude$/);
  await expect(page.locator('[role="tab"][aria-selected="true"] use')).toHaveAttribute("href", /#icon-claude$/);
});

test("Agent tab streams SSE tool steps and CSP-safe Markdown, collapses activity on finish, and supports Stop", async ({ page }) => {
  await transport(page);
  const launched: Array<Record<string, unknown>> = [];
  const controls: Array<Record<string, unknown>> = [];
  const driverId = "11111111-1111-4111-8111-111111111111";
  const agentSessionId = `session-${driverId}`;
  const msgId = "22222222-2222-4222-8222-222222222222";
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    launched.push(route.request().postDataJSON());
    await route.fulfill({
      json: {
        requestId: msgId,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msgId,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route("**/_actions/agents/control", async (route) => {
    controls.push(route.request().postDataJSON());
    await route.fulfill({
      json: {
        requestId: msgId,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msgId,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    const sse = [
      `id: 1\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msgId })}\n\n`,
      `id: 2\nevent: tool_start\ndata: ${JSON.stringify({ v: 1, t: "tool_start", msg: msgId, id: "call-1", kind: "run", label: "Ran cargo test" })}\n\n`,
      `id: 3\nevent: tool_end\ndata: ${JSON.stringify({ v: 1, t: "tool_end", msg: msgId, id: "call-1", ok: true, summary: "Ran cargo test" })}\n\n`,
      `id: 4\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msgId, text: "## Done\n\nAll tests **pass** <script>alert(1)</script>\n\n```rust\nfn ok() {}\n```" })}\n\n`,
      `id: 5\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msgId, state: "completed" })}\n\n`,
    ].join("");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: sse,
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await agentPanel.locator("[data-agent-input]").fill("Run the tests and summarize");
  await agentPanel.locator("[data-agent-send]").click();

  await expect(agentPanel).toHaveAttribute("data-agent-active", "true");
  expect(launched).toHaveLength(1);
  expect(launched[0].agent).toBe("agy");
  expect(launched[0].model).toBe("gemini-4-neon-high");
  expect(launched[0].prompt).toBe("Run the tests and summarize");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveText("Run the tests and summarize");
  await expect(agentPanel.locator(".cw-agent-prose h2")).toHaveText("Done");
  await expect(agentPanel.locator(".cw-agent-prose strong")).toHaveText("pass");
  await expect(agentPanel.locator(".cw-agent-prose script")).toHaveCount(0);
  await expect(agentPanel.locator(".cw-agent-codeblock pre code")).toHaveText("fn ok() {}");
  const activity = agentPanel.locator(".cw-agent-activity");
  await expect(activity).not.toHaveAttribute("open", "");
  await expect(activity.locator(".cw-agent-activity-summary")).toContainText("1 step");
  await expect(agentPanel.locator("[data-agent-menu-trigger]")).toBeDisabled();
  // Follow-up prompt uses /_actions/agents/control.
  await agentPanel.locator("[data-agent-input]").fill("Follow up");
  await agentPanel.locator("[data-agent-send]").click();
  await expect.poll(() => controls.length).toBe(1);
  expect(controls[0].action).toBe("message");
  expect(controls[0].text).toBe("Follow up");
});

test("Reattaching an agent session ignores SSE replay for settled history turns without doubling prose", async ({ page }) => {
  await transport(page);
  const driverId = "33333333-3333-4333-8333-333333333333";
  const agentSessionId = `session-${driverId}`;
  const settledMsgId = "44444444-4444-4444-8444-444444444444";
  const liveMsgId = "55555555-5555-4555-8555-555555555555";
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [],
        sessions: [
          {
            sessionId: agentSessionId,
            driverId,
            launchGeneration: 1,
            name: "Claude Code",
            state: "running",
            workingDir: "/workspace",
          },
        ],
      },
    });
  });
  await page.route(`**/_fragments/agents/${agentSessionId}*`, async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messages: [
          {
            id: settledMsgId,
            text: "Check tests",
            state: "completed",
            result: "All green.",
            error: "",
          },
        ],
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    const sse = [
      // Historical replay of already-settled turn must be ignored completely.
      `id: 10\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: settledMsgId })}\n\n`,
      `id: 20\nevent: tool_start\ndata: ${JSON.stringify({ v: 1, t: "tool_start", msg: settledMsgId, id: "call-old", kind: "run", label: "Stale replay step" })}\n\n`,
      `id: 30\nevent: tool_end\ndata: ${JSON.stringify({ v: 1, t: "tool_end", msg: settledMsgId, id: "call-old", ok: true, summary: "Stale replay step" })}\n\n`,
      `id: 40\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: settledMsgId, text: "All green." })}\n\n`,
      `id: 50\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: settledMsgId, state: "completed" })}\n\n`,
      // Subsequent live turn after reattach streams normally.
      `id: 60\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: liveMsgId })}\n\n`,
      `id: 70\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: liveMsgId, text: "Second turn." })}\n\n`,
      `id: 80\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: liveMsgId, state: "completed" })}\n\n`,
    ].join("");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: sse,
    });
  });

  await openFixture(page);
  // Live agent sessions hydrate directly into the top workspace tab bar on arrival (#7073).
  await expect(page.getByRole("tab", { name: "Claude Code", exact: true })).toHaveAttribute("aria-selected", "true");
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  const assistantTurns = agentPanel.locator(".cw-agent-turn-assistant");
  await expect(assistantTurns).toHaveCount(2);
  await expect(assistantTurns.nth(0).locator(".cw-agent-prose")).toHaveText("All green.");
  await expect(assistantTurns.nth(0).locator(".cw-agent-activity-step")).toHaveCount(0);
  await expect(assistantTurns.nth(0)).not.toContainText("Stale replay step");
  await expect(assistantTurns.nth(1).locator(".cw-agent-prose")).toHaveText("Second turn.");
  await expect(agentPanel.locator("[data-agent-stop]")).toBeHidden();

  // Closing the hydrated tab and reattaching from Tab Home Page also ignores settled SSE replay.
  await page.getByRole("button", { name: "Close Claude Code", exact: true }).click();
  await page.getByRole("button", { name: "New tab", exact: true }).click();
  const home = page.locator("[data-home-tab-panel]:not([hidden])");
  await expect(home.locator("[data-home-reattach]")).toContainText("Claude Code");
  await home.locator("[data-home-reattach]").getByRole("button", { name: "Reattach", exact: true }).click();
  const reattachedPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  const reattachedTurns = reattachedPanel.locator(".cw-agent-turn-assistant");
  await expect(reattachedTurns).toHaveCount(2);
  await expect(reattachedTurns.nth(0).locator(".cw-agent-prose")).toHaveText("All green.");
  await expect(reattachedTurns.nth(0).locator(".cw-agent-activity-step")).toHaveCount(0);
  await expect(reattachedTurns.nth(1).locator(".cw-agent-prose")).toHaveText("Second turn.");
});

test("Agent tab refuses launch without account identity and uses accountId from agent inventory once available", async ({ page }) => {
  const state = await transport(page);
  state.accountId = "account-real";
  let agentInventoryStatus = 401;
  let agentInventoryAccount = "";
  let agentInventoryCalls = 0;
  const launched: Array<Record<string, unknown>> = [];
  const driverId = "66666666-6666-4666-8666-666666666666";
  const agentSessionId = `session-${driverId}`;
  const msgId = "77777777-7777-4777-8777-777777777777";
  await page.route("**/_fragments/agents", async (route) => {
    agentInventoryCalls += 1;
    if (agentInventoryStatus !== 200) {
      await route.fulfill({ status: agentInventoryStatus, json: { error: "sign-in-required" } });
      return;
    }
    await route.fulfill({
      status: 200,
      json: {
        ...(agentInventoryAccount ? { accountId: agentInventoryAccount } : {}),
        supportedAgents: [],
        sessions: [],
      },
    });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    launched.push(route.request().postDataJSON());
    await route.fulfill({
      json: {
        requestId: msgId,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msgId,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: `id: 1\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msgId, state: "completed" })}\n\n`,
    });
  });

  await openFixture(page);
  await expect.poll(() => agentInventoryCalls).toBeGreaterThanOrEqual(1);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await agentPanel.locator("[data-agent-input]").fill("Check status");
  await agentPanel.locator("[data-agent-send]").click();

  await expect(agentPanel.locator("[data-agent-note]")).toHaveText("Session identity is still loading. Refresh the page and try again.");
  expect(launched).toHaveLength(0);

  // Once agent inventory supplies accountId, submitting succeeds with that exact identity.
  agentInventoryStatus = 200;
  agentInventoryAccount = "account-real";
  await agentPanel.locator("[data-agent-send]").click();
  await expect.poll(() => launched.length).toBe(1);
  expect(launched[0].account_id).toBe("account-real");
});

test("Agent tab hydrates reply and settles out of Working when legacy turn_end arrives without deltas (#6715)", async ({ page }) => {
  await transport(page);
  const driverId = "88888888-8888-4888-8888-888888888888";
  const agentSessionId = `session-${driverId}`;
  const msgId = "99999999-9999-4999-8999-999999999999";
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    await route.fulfill({
      json: {
        requestId: driverId,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msgId,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_fragments/agents/${agentSessionId}*`, async (route) => {
    await route.fulfill({
      json: {
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        current: { phase: "idle" },
        messages: [
          {
            id: msgId,
            text: "test are u there?",
            state: "completed",
            result: "Yes, I'm here. What do you want to work on?",
            error: null,
          },
        ],
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    const sse = [
      `id: 10\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msgId, legacy: true })}\n\n`,
      `id: 20\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msgId, state: "completed", legacy: true })}\n\n`,
    ].join("");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: sse,
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await agentPanel.locator("[data-agent-input]").fill("test are u there?");
  await agentPanel.locator("[data-agent-send]").click();

  await expect(agentPanel.locator(".cw-agent-prose")).toContainText("Yes, I'm here. What do you want to work on?");
  await expect(agentPanel.locator(".cw-agent-activity")).toHaveAttribute("data-busy", "false");
  await expect(agentPanel.locator("[data-agent-stop]")).toBeHidden();
});

test("Agent tab reconciles durable turn state on SSE resync instead of hanging at Working (#6715)", async ({ page }) => {
  await transport(page);
  const driverId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const agentSessionId = `session-${driverId}`;
  const msgId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    await route.fulfill({
      json: {
        requestId: driverId,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msgId,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_fragments/agents/${agentSessionId}*`, async (route) => {
    await route.fulfill({
      json: {
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        current: { phase: "idle" },
        messages: [
          {
            id: msgId,
            text: "Summarize status",
            state: "completed",
            result: "Recovered after resync.",
            error: null,
          },
        ],
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    const sse = [
      `id: 10\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msgId })}\n\n`,
      `id: 500\nevent: resync\ndata: ${JSON.stringify({ nextOffset: 500 })}\n\n`,
    ].join("");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: sse,
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await agentPanel.locator("[data-agent-input]").fill("Summarize status");
  await agentPanel.locator("[data-agent-send]").click();

  await expect(agentPanel.locator(".cw-agent-prose")).toContainText("Recovered after resync.");
  await expect(agentPanel.locator(".cw-agent-activity")).toHaveAttribute("data-busy", "false");
  await expect(agentPanel.locator("[data-agent-stop]")).toBeHidden();
});

test("Agent tab appends optimistic user message, clears multi-line composer, and shows Thinking immediately on Return while launch is held (#6859)", { tag: "@mobile" }, async ({ page }) => {
  await transport(page);
  const driverId = "12121212-1212-4121-8121-121212121212";
  const agentSessionId = `session-${driverId}`;
  const serverMsgId = "34343434-3434-4343-8343-343434343434";
  let releaseLaunch!: () => void;
  const launchHeld = new Promise<void>((resolve) => { releaseLaunch = resolve; });
  const launched: Array<Record<string, unknown>> = [];

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    launched.push(route.request().postDataJSON());
    await launchHeld;
    await route.fulfill({
      json: {
        requestId: String(launched[0].request_id),
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: serverMsgId,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });

  let sseAttempts = 0;
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    sseAttempts += 1;
    if (sseAttempts === 1) {
      const sse = [
        "retry: 40\n",
        `id: 1\nevent: user_message\ndata: ${JSON.stringify({ v: 1, t: "user_message", msg: serverMsgId, text: "Line 1\nLine 2\nLine 3" })}\n\n`,
        `id: 2\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: serverMsgId })}\n\n`,
        `id: 3\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: serverMsgId, text: "## " })}\n\n`,
        `id: 4\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: serverMsgId, text: "Summary\n\n```rust title=demo\nfn fast() {}\n```\n\nFirst part" })}\n\n`,
      ].join("");
      await route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
        body: sse,
      });
      return;
    }
    const sse = [
      `id: 5\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: serverMsgId, text: " and trailing delta." })}\n\n`,
      `id: 6\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: serverMsgId, state: "completed" })}\n\n`,
    ].join("");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: sse,
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  const input = agentPanel.locator("[data-agent-input]");
  const singleLineHeight = await input.evaluate((el) => el.getBoundingClientRect().height);

  // IME composition Enter must not prematurely submit.
  await input.fill("Line 1\nLine 2\nLine 3");
  const multiLineHeight = await input.evaluate((el) => el.getBoundingClientRect().height);
  expect(multiLineHeight).toBeGreaterThan(singleLineHeight + 10);
  await input.dispatchEvent("keydown", { key: "Enter", isComposing: true });
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveCount(0);

  // Real Return immediately appends optimistic turn before /launch resolves.
  await input.press("Enter");
  await expect(agentPanel).toHaveAttribute("data-agent-active", "true");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveCount(1);
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveText("Line 1\nLine 2\nLine 3");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveAttribute("data-pending", "true");
  await expect(input).toHaveValue("");
  const resetHeight = await input.evaluate((el) => el.getBoundingClientRect().height);
  expect(resetHeight).toBeLessThanOrEqual(singleLineHeight + 2);
  await expect(input).toBeFocused();

  const assistantTurns = agentPanel.locator(".cw-agent-turn-assistant");
  await expect(assistantTurns).toHaveCount(1);
  await expect(assistantTurns.locator(".cw-agent-activity")).toHaveAttribute("data-busy", "true");
  await expect(assistantTurns.locator(".cw-agent-activity-summary")).toHaveText("Thinking…");

  // Typing while launch is in flight must not re-enable Send and double-launch.
  await input.fill("draft");
  await expect(agentPanel.locator("[data-agent-send]")).toBeDisabled();
  await input.fill("");
  await expect.poll(() => launched.length).toBe(1);

  // Release launch; verify seamless reconciliation with zero duplicate bubbles.
  releaseLaunch();
  await expect(agentPanel.locator(".cw-agent-codeblock pre code")).toHaveText("fn fast() {}");
  // Mark the rendered codeblock DOM node to prove later deltas don't tear it down.
  await agentPanel.locator(".cw-agent-codeblock").evaluate((el) => {
    (el as HTMLElement & { __preserved?: boolean }).__preserved = true;
  });
  await expect(agentPanel.locator(".cw-agent-prose")).toContainText("First part and trailing delta.");
  await expect(assistantTurns.locator(".cw-agent-activity")).toHaveAttribute("data-busy", "false");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveCount(1);
  await expect(agentPanel.locator(".cw-agent-turn-user")).not.toHaveAttribute("data-pending", "true");
  await expect(assistantTurns).toHaveCount(1);
  await expect(assistantTurns.first()).toHaveAttribute("data-agent-turn", serverMsgId);
  const codeBlockPreserved = await agentPanel.locator(".cw-agent-codeblock").evaluate(
    (el) => Boolean((el as HTMLElement & { __preserved?: boolean }).__preserved),
  );
  expect(codeBlockPreserved).toBe(true);
});

test("Agent tab follow-up reconciles cleanly when SSE arrives before control resolves (#6859)", async ({ page }) => {
  await transport(page);
  const driverId = "56565656-5656-4565-8565-565656565656";
  const agentSessionId = `session-${driverId}`;
  const msg1 = "78787878-7878-4787-8787-787878787878";
  const msg2 = "90909090-9090-4909-8909-909090909090";
  let releaseControl!: () => void;
  const controlHeld = new Promise<void>((resolve) => { releaseControl = resolve; });
  let controlSeen = false;
  let sseStage = 0;

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    await route.fulfill({
      json: {
        requestId: msg1,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msg1,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route("**/_actions/agents/control", async (route) => {
    controlSeen = true;
    await controlHeld;
    await route.fulfill({
      json: {
        requestId: msg2,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msg2,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    sseStage += 1;
    if (sseStage === 1) {
      await route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
        body: [
          "retry: 40\n",
          `id: 1\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msg1 })}\n\n`,
          `id: 2\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msg1, text: "First reply." })}\n\n`,
          `id: 3\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msg1, state: "completed" })}\n\n`,
        ].join(""),
      });
      return;
    }
    if (controlSeen) {
      // Simulate SSE turn_start + delta arriving BEFORE /control HTTP returns.
      await route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
        body: [
          "retry: 5000\n",
          `id: 4\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msg2 })}\n\n`,
          `id: 5\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msg2, text: "Streamed before HTTP ack." })}\n\n`,
          `id: 6\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msg2, state: "completed" })}\n\n`,
        ].join(""),
      });
      return;
    }
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: "retry: 40\n: heartbeat\n\n",
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  const input = agentPanel.locator("[data-agent-input]");
  await input.fill("Turn one");
  await input.press("Enter");
  await expect(agentPanel.locator(".cw-agent-prose").first()).toHaveText("First reply.");

  // Submit follow-up while /control is held; SSE streams msg2 first!
  await input.fill("Turn two");
  await input.press("Enter");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveCount(2);
  await expect(agentPanel.locator(".cw-agent-turn-assistant")).toHaveCount(2);
  await expect(agentPanel.locator(".cw-agent-prose").nth(1)).toHaveText("Streamed before HTTP ack.");

  // Now release /control HTTP response and confirm zero duplication.
  releaseControl();
  await expect(agentPanel.locator(".cw-agent-turn-user").nth(1)).not.toHaveAttribute("data-pending", "true");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveCount(2);
  await expect(agentPanel.locator(".cw-agent-turn-assistant")).toHaveCount(2);
  await expect(agentPanel.locator(".cw-agent-turn-assistant").nth(1)).toHaveAttribute("data-agent-turn", msg2);
});

test("Agent tab rolls back optimistic send, restores prompt text, and preserves in-progress drafts on error (#6859)", async ({ page }) => {
  await transport(page);
  const driverId = "abababab-abab-4aba-8aba-abababababab";
  const agentSessionId = `session-${driverId}`;
  const msg1 = "cdcdcdcd-cdcd-4cdc-8cdc-cdcdcdcdcdcd";
  const msg2 = "efefefef-efef-4efe-8efe-efefefefefef";
  let launchShouldFail = true;
  let releaseFailedLaunch!: () => void;
  const failedLaunchHeld = new Promise<void>((resolve) => { releaseFailedLaunch = resolve; });
  let controlShouldFail = true;
  let releaseFailedControl!: () => void;
  const failedControlHeld = new Promise<void>((resolve) => { releaseFailedControl = resolve; });

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    if (launchShouldFail) {
      await failedLaunchHeld;
      await route.fulfill({ status: 503, json: { error: "agents-unavailable" } });
      return;
    }
    await route.fulfill({
      json: {
        requestId: msg1,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msg1,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route("**/_actions/agents/control", async (route) => {
    if (controlShouldFail) {
      await failedControlHeld;
      await route.fulfill({ status: 500, json: { error: "agent-outcome-unknown" } });
      return;
    }
    await route.fulfill({
      json: {
        requestId: msg2,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msg2,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: [
        `id: 1\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msg1 })}\n\n`,
        `id: 2\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msg1, text: "Launch recovered." })}\n\n`,
        `id: 3\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msg1, state: "completed" })}\n\n`,
      ].join(""),
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  const input = agentPanel.locator("[data-agent-input]");
  const note = agentPanel.locator("[data-agent-note]");

  // Part A: Launch fails while composer is empty -> roll back & restore text.
  await input.fill("Check deployment logs");
  await input.press("Enter");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveText("Check deployment logs");
  await expect(input).toHaveValue("");

  releaseFailedLaunch();
  await expect(note).toBeVisible();
  await expect(note).toHaveAttribute("data-tone", "danger");
  await expect(note).toHaveAttribute("role", "alert");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveCount(0);
  await expect(agentPanel.locator(".cw-agent-turn-assistant")).toHaveCount(0);
  await expect(agentPanel).not.toHaveAttribute("data-agent-active", "true");
  await expect(input).toHaveValue("Check deployment logs");
  await expect(input).toBeFocused();
  await expect(agentPanel.locator("[data-agent-send]")).toBeEnabled();

  // Retry immediately by pressing Enter once the endpoint recovers.
  launchShouldFail = false;
  await input.press("Enter");
  await expect(agentPanel.locator(".cw-agent-prose")).toHaveText("Launch recovered.");
  await expect(note).toBeHidden();

  // Part B: Follow-up fails after user started typing a new draft -> keep draft
  // intact and expose an inline Retry action on the failed bubble.
  await input.fill("First follow-up");
  await input.press("Enter");
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveCount(2);
  await input.fill("New draft in progress");
  releaseFailedControl();

  await expect(note).toBeVisible();
  await expect(input).toHaveValue("New draft in progress");
  await expect(agentPanel.locator('.cw-agent-turn-user[data-state="failed"]')).toHaveText("First follow-up");
  controlShouldFail = false;
  await agentPanel.locator(".cw-agent-turn-failed-actions").getByRole("button", { name: "Retry" }).click();
  await expect(agentPanel.locator('.cw-agent-turn-user[data-state="failed"]')).toHaveCount(0);
  await expect(agentPanel.locator(".cw-agent-turn-user")).toHaveCount(2);
  await expect(input).toHaveValue("New draft in progress");
});

test("Agent tab auto-follows large streaming chunks at bottom and stops hijacking scroll once user scrolls up (#6859)", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 640 });
  await transport(page);
  const driverId = "13131313-1313-4131-8131-131313131313";
  const agentSessionId = `session-${driverId}`;
  const msgId = "14141414-1414-4141-8141-141414141414";
  let sseAttempt = 0;
  let releaseSecondChunk!: () => void;
  const secondChunkGate = new Promise<void>((resolve) => { releaseSecondChunk = resolve; });

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    await route.fulfill({
      json: {
        requestId: msgId,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msgId,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    sseAttempt += 1;
    if (sseAttempt === 1) {
      const tallChunk = Array.from({ length: 24 }, (_, idx) => `Paragraph ${idx + 1}: detailed streaming output line to overflow the viewport.`).join("\n\n");
      await route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
        body: [
          "retry: 40\n",
          `id: 1\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msgId })}\n\n`,
          `id: 2\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msgId, text: tallChunk })}\n\n`,
        ].join(""),
      });
      return;
    }
    await secondChunkGate;
    const moreChunk = "\n\n" + Array.from({ length: 8 }, (_, idx) => `Later paragraph ${idx + 1}: arrives after user scrolled up.`).join("\n\n");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: [
        `id: 3\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msgId, text: moreChunk })}\n\n`,
        `id: 4\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msgId, state: "completed" })}\n\n`,
      ].join(""),
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await agentPanel.locator("[data-agent-input]").fill("Stream a long response");
  await agentPanel.locator("[data-agent-input]").press("Enter");

  // Large first chunk (>120px tall) must still keep the thread pinned at bottom.
  await expect(agentPanel.locator(".cw-agent-prose")).toContainText("Paragraph 24");
  const pinnedAfterTallChunk = await agentPanel.evaluate((el) => {
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    return { scrollHeight: el.scrollHeight, clientHeight: el.clientHeight, distance };
  });
  expect(pinnedAfterTallChunk.scrollHeight).toBeGreaterThan(pinnedAfterTallChunk.clientHeight + 200);
  expect(pinnedAfterTallChunk.distance).toBeLessThanOrEqual(4);

  // User scrolls up to read Paragraph 1; subsequent chunks must not yank them back down.
  await agentPanel.evaluate((el) => {
    el.scrollTop = 40;
    el.dispatchEvent(new Event("scroll"));
  });
  releaseSecondChunk();
  await expect(agentPanel.locator(".cw-agent-prose")).toContainText("Later paragraph 8");
  const scrollTopAfterMore = await agentPanel.evaluate((el) => el.scrollTop);
  expect(scrollTopAfterMore).toBeLessThanOrEqual(60);
});

test("Agent tab streams and renders full Markdown suite CSP-safely without innerHTML or snake_case corruption (#6859)", async ({ page }) => {
  await transport(page);
  const cspViolations: string[] = [];
  await page.exposeFunction("__recordCspViolation", (directive: string) => {
    cspViolations.push(directive);
  });
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      (window as unknown as { __recordCspViolation: (d: string) => void }).__recordCspViolation(e.violatedDirective);
    });
  });

  const driverId = "15151515-1515-4151-8151-151515151515";
  const agentSessionId = `session-${driverId}`;
  const msgId = "16161616-1616-4161-8161-161616161616";

  const fullMarkdown = [
    "# H1 Title",
    "## H2 Subtitle",
    "### H3 Section",
    "#### H4 Detail",
    "##### H5 Minor",
    "###### H6 Micro",
    "",
    "Paragraph with **bold**, __alt bold__, *italic*, _alt italic_, ***bold italic***, ~~struck~~, **bold with `inline_code`**, ``double `backtick` span``, and untouched snake_case_identifier.",
    "",
    "Links: [**Docs** `v1`](https://docs.codewire.sh/agents), [HTTP](http://example.com), [Email](mailto:support@codewire.sh), [Blocked JS](javascript:alert(1)), [Blocked Data](data:text/html,<script>alert(1)</script>).",
    "",
    "Raw HTML stays escaped: <script>window.__xss = 1;</script> <img src=x onerror=alert(1)> <iframe src=\"https://evil.example\"></iframe>",
    "",
    "---",
    "",
    "> First quote paragraph with **emphasis**.",
    ">",
    "> Second quote paragraph.",
    "",
    "- [x] Ship optimistic user bubble",
    "- [ ] Verify on Dev",
    "- Regular bullet",
    "  - Nested bullet A",
    "  - Nested bullet B",
    "",
    "1. First step",
    "2) Second step",
    "   1. Nested numbered step",
    "",
    "| Surface | Mechanism | Latency |",
    "| :--- | :--- | ---: |",
    "| Optimistic bubble | `instant` | 10 ms |",
    "| Escaped \\| pipe | **pass** | `a | b` |",
    "",
    "~~~bash",
    "cargo test -p codewire-dashboard-web",
    "~~~",
    "",
    "````markdown",
    "```rust",
    "fn nested_fence() {}",
    "```",
    "````",
  ].join("\n");

  // Split into fine-grained streaming chunks across awkward boundaries ("### ", "| ---", "````", etc.)
  const tokens = fullMarkdown.match(/.{1,14}|\n/g) || [fullMarkdown];

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    await route.fulfill({
      json: {
        requestId: msgId,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msgId,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    const frames = [
      `id: 1\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msgId })}\n\n`,
      ...tokens.map((tok, i) => `id: ${i + 2}\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msgId, text: tok })}\n\n`),
      `id: ${tokens.length + 2}\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msgId, state: "completed" })}\n\n`,
    ];
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: frames.join(""),
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await agentPanel.locator("[data-agent-input]").fill("Render every Markdown feature");
  await agentPanel.locator("[data-agent-input]").press("Enter");

  const prose = agentPanel.locator(".cw-agent-prose");
  await expect(agentPanel.locator(".cw-agent-activity")).toHaveAttribute("data-busy", "false");

  // Headings h1..h6 with strict visual hierarchy (h1 > h2 > h3 > h4 > h5)
  await expect(prose.locator("h1")).toHaveText("H1 Title");
  await expect(prose.locator("h2")).toHaveText("H2 Subtitle");
  await expect(prose.locator("h3")).toHaveText("H3 Section");
  await expect(prose.locator("h4")).toHaveText("H4 Detail");
  await expect(prose.locator("h5")).toHaveText("H5 Minor");
  await expect(prose.locator("h6")).toHaveText("H6 Micro");
  const headingSizes = await prose.evaluate((el) =>
    ["h1", "h2", "h3", "h4", "h5"].map((tag) => parseFloat(getComputedStyle(el.querySelector(tag)!).fontSize)),
  );
  expect(headingSizes[0]).toBeGreaterThan(headingSizes[1]);
  expect(headingSizes[1]).toBeGreaterThan(headingSizes[2]);
  expect(headingSizes[2]).toBeGreaterThan(headingSizes[3]);
  expect(headingSizes[3]).toBeGreaterThan(headingSizes[4]);

  // Inline styles + nested inline code + snake_case preservation
  await expect(prose.locator("strong")).toContainText(["bold", "alt bold", "bold italic", "bold with inline_code", "Docs", "emphasis", "pass"]);
  await expect(prose.locator("em")).toContainText(["italic", "alt italic", "bold italic"]);
  await expect(prose.locator("del")).toHaveText("struck");
  await expect(prose.locator("strong code")).toHaveText("inline_code");
  await expect(prose.locator("p").first()).toContainText("double `backtick` span");
  await expect(prose.locator("p").first()).toContainText("snake_case_identifier");
  await expect(prose.locator("em", { hasText: "case" })).toHaveCount(0);

  // Links: https/http/mailto allowed; javascript: and data: stripped to plain text
  const links = prose.locator("a");
  await expect(links).toHaveCount(3);
  await expect(links.nth(0)).toHaveAttribute("href", "https://docs.codewire.sh/agents");
  await expect(links.nth(0)).toHaveAttribute("target", "_blank");
  await expect(links.nth(0)).toHaveAttribute("rel", "noopener noreferrer");
  await expect(links.nth(0).locator("strong")).toHaveText("Docs");
  await expect(links.nth(0).locator("code")).toHaveText("v1");
  await expect(links.nth(1)).toHaveAttribute("href", "http://example.com/");
  await expect(links.nth(2)).toHaveAttribute("href", "mailto:support@codewire.sh");
  await expect(links.nth(2)).not.toHaveAttribute("target", "_blank");
  await expect(prose).toContainText("Blocked JS");
  await expect(prose).toContainText("Blocked Data");

  // Raw HTML escaped — zero injected elements, zero XSS, zero CSP violations
  await expect(prose.locator("script, img, iframe")).toHaveCount(0);
  const xssRan = await page.evaluate(() => Boolean((window as unknown as { __xss?: number }).__xss));
  expect(xssRan).toBe(false);

  // Horizontal rule & multi-paragraph blockquote
  await expect(prose.locator("hr.cw-agent-hr")).toHaveCount(1);
  await expect(prose.locator("blockquote > p")).toHaveCount(2);
  await expect(prose.locator("blockquote > p").nth(0)).toHaveText("First quote paragraph with emphasis.");
  await expect(prose.locator("blockquote > p").nth(1)).toHaveText("Second quote paragraph.");

  // Task lists & nested lists
  await expect(prose.locator('.cw-agent-task-box[data-checked="true"]')).toHaveCount(1);
  await expect(prose.locator('.cw-agent-task-box[data-checked="false"]')).toHaveCount(1);
  await expect(prose.locator("ul > li > ul > li")).toHaveCount(2);
  await expect(prose.locator("ol > li > ol > li")).toHaveText("Nested numbered step");

  // GFM Table with scope="col", left-aligned text columns, right-aligned metric column, escaped pipe, and inline code pipe
  const table = prose.locator("table.cw-agent-table");
  await expect(table).toBeVisible();
  await expect(table.locator('thead th[scope="col"]')).toHaveCount(3);
  await expect(table.locator("thead th").nth(0)).not.toHaveAttribute("data-align");
  await expect(table.locator("thead th").nth(1)).not.toHaveAttribute("data-align");
  await expect(table.locator("thead th").nth(2)).toHaveAttribute("data-align", "end");
  await expect(table.locator("tbody tr")).toHaveCount(2);
  await expect(table.locator("tbody tr").nth(1).locator("td").nth(0)).toHaveText("Escaped | pipe");
  await expect(table.locator("tbody tr").nth(1).locator("td").nth(2).locator("code")).toHaveText("a | b");

  // Fenced code blocks: ~~~bash and 4-backtick ````markdown containing inner ```rust
  const codeblocks = prose.locator(".cw-agent-codeblock");
  await expect(codeblocks).toHaveCount(2);
  await expect(codeblocks.nth(0).locator(".cw-agent-codeblock-head span")).toHaveText("bash");
  await expect(codeblocks.nth(0).locator("pre code")).toHaveText("cargo test -p codewire-dashboard-web");
  await expect(codeblocks.nth(1).locator(".cw-agent-codeblock-head span")).toHaveText("markdown");
  await expect(codeblocks.nth(1).locator("pre code")).toHaveText("```rust\nfn nested_fence() {}\n```");

  expect(cspViolations).toEqual([]);
});

test("agent chat paginates long history, shows 1 MiB truncation notice, aligns sticky composer, and compacts context", { tag: "@mobile" }, async ({ page }) => {
  const cspViolations: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) {
      cspViolations.push(msg.text());
    }
  });
  await transport(page);
  const driverId = "11111111-1111-4111-8111-111111111111";
  const agentSessionId = `session-${driverId}`;
  const contextSize = 1_000_000;
  const allMessages = Array.from({ length: 55 }, (_, i) => {
    const n = i + 1;
    return {
      id: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
      text: `Turn #${n}: check migration step ${n}`,
      result: n === 54 ? "Partial dump before cap…" : `Completed step #${n}.`,
      state: "completed",
      result_truncated: n === 54,
      usage: { used: Math.min(842_000, 15_000 * n), size: contextSize },
    };
  });
  const compactRequests: string[] = [];

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [{ agent: "agy", steer: false, interrupt: true }],
        sessions: [
          {
            sessionId: agentSessionId,
            driverId,
            launchGeneration: 1,
            name: "Antigravity — Long Thread",
            workingDir: "/workspace",
            state: "running",
          },
        ],
      },
    });
  });
  await page.route(`**/_fragments/agents/${agentSessionId}*`, async (route) => {
    const url = new URL(route.request().url());
    const before = url.searchParams.get("before");
    const limit = Math.max(1, Math.min(20, Number(url.searchParams.get("limit") || 20)));
    const end = before ? Math.max(0, allMessages.findIndex((m) => m.id === before)) : allMessages.length;
    const start = Math.max(0, end - limit);
    const pageMsgs = allMessages.slice(start, end);
    await route.fulfill({
      json: {
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        current: { usage: { used: 842_000, size: contextSize } },
        messages: pageMsgs,
        hasMore: start > 0,
        remainingCount: start,
        totalMessages: allMessages.length,
        oldestMessageId: pageMsgs[0]?.id ?? null,
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    const body = [
      `id: 1\nevent: usage\ndata: ${JSON.stringify({ v: 1, t: "usage", used: 842_000, size: contextSize })}\n\n`,
    ].join("");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body,
    });
  });
  await page.route("**/_actions/agents/control", async (route) => {
    const payload = JSON.parse(route.request().postData() || "{}") as { text?: string; requestId?: string };
    if (payload.text) compactRequests.push(payload.text);
    await route.fulfill({
      json: {
        requestId: payload.requestId || "compact-req",
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        phase: "completed",
        lifecycle: "running",
      },
    });
  });

  await openFixture(page);
  await expect(page.getByRole("tab", { name: "Antigravity — Long Thread", exact: true })).toHaveAttribute("aria-selected", "true");

  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  const contextWrap = agentPanel.locator("[data-agent-context]");
  await expect(contextWrap).toBeVisible();
  await expect(contextWrap).toHaveAttribute("data-tone", "warning");
  await expect(agentPanel.locator("[data-agent-context-meter]")).toHaveText("Context 84% · 842k / 1M");

  // Truncation notice on Turn #54
  const truncatedNotes = agentPanel.locator("[data-agent-truncated]:not([hidden])");
  await expect(truncatedNotes).toHaveCount(1);
  await expect(truncatedNotes.first()).toHaveText("Response truncated at the 1 MiB storage limit.");

  // Thread and sticky bottom composer stay horizontally aligned beside the single scrollbar
  const alignment = await agentPanel.evaluate((el) => {
    const t = el.querySelector(".cw-agent-thread-inner")!.getBoundingClientRect();
    const c = el.querySelector(".cw-agent-composer")!.getBoundingClientRect();
    return { deltaLeft: Math.abs(t.left - c.left), deltaRight: Math.abs(t.right - c.right) };
  });
  expect(alignment.deltaLeft).toBeLessThanOrEqual(1);
  expect(alignment.deltaRight).toBeLessThanOrEqual(1);

  // Scroll to top and load earlier messages (35 -> 15 remaining)
  await agentPanel.evaluate((el) => { el.scrollTop = 0; });
  const loadEarlier = agentPanel.locator("[data-agent-load-earlier]");
  await expect(loadEarlier).toBeVisible();
  await expect(loadEarlier).toHaveText("Load earlier messages (35 remaining)");
  await loadEarlier.click();
  await expect(loadEarlier).toHaveText("Load earlier messages (15 remaining)");

  // Clicking Compact submits /compact via control route
  await agentPanel.locator("[data-agent-compact]").click();
  await expect.poll(() => compactRequests).toContain("/compact");

  expect(cspViolations).toEqual([]);
});

// Status reads the page made, counted as the browser sends them.
function readinessReads(page: Page) {
  const reads: string[] = [];
  page.on("request", (request) => { if (request.url().includes("/_fragments/terminal-readiness")) reads.push(request.url()); });
  return reads;
}


test("status is read on this Sandbox's live events and on resync, never on a timer (#4762)", async ({ page }) => {
  await page.clock.install();
  await transport(page);
  const reads = readinessReads(page);
  await openFixture(page);
  await pauseClock(page);
  await settleReadiness(page);
  const settled = reads.length;
  // A minute with no change, and another Sandbox's change, read nothing.
  await advance(page, 60_000);
  await sendLive(page, "sandbox", "cccccccc-cccc-cccc-cccc-cccccccccccc");
  await settleReadiness(page);
  // This Sandbox's change reads once, and so does a resync.
  await sendLive(page, "sandbox");
  await settleReadiness(page);
  await expect.poll(() => reads.length).toBe(settled + 1);
  await sendLive(page, "resync");
  await settleReadiness(page);
  await expect.poll(() => reads.length).toBe(settled + 2);
  await advance(page, 60_000);
  expect(reads).toHaveLength(settled + 2);
});

test("a change during a status read is read once more after it, not dropped (#4762)", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  const reads = readinessReads(page);
  await openFixture(page);
  await pauseClock(page);
  await settleReadiness(page);
  const settled = reads.length;
  let release!: () => void;
  state.statusGate = new Promise<void>((resolve) => { release = resolve; });
  await sendLive(page, "sandbox");
  await expect.poll(() => reads.length).toBe(settled + 1);
  // Two more changes while that read waits ask for one read after it.
  await sendLive(page, "sandbox");
  await sendLive(page, "sandbox");
  state.statusGate = Promise.resolve();
  release();
  await expect.poll(() => reads.length).toBe(settled + 2);
  await settleReadiness(page);
  await advance(page, 60_000);
  expect(reads).toHaveLength(settled + 2);
});

test("a failed status read is retried after 5 s, then 10 s, until a read succeeds (#4762)", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  const reads = readinessReads(page);
  await openFixture(page);
  await pauseClock(page);
  await settleReadiness(page);
  const settled = reads.length;
  state.statusAvailable = false;
  await sendLive(page, "sandbox");
  await settleReadiness(page);
  await expect(page.locator("[data-sandbox-observation-status]")).toContainText("status is unavailable");
  await advance(page, 4_999);
  expect(reads).toHaveLength(settled + 1);
  await advance(page, 1);
  await expect.poll(() => reads.length).toBe(settled + 2);
  await advance(page, 9_999);
  expect(reads).toHaveLength(settled + 2);
  state.statusAvailable = true;
  await advance(page, 1);
  await expect.poll(() => reads.length).toBe(settled + 3);
  await expect(page.locator("[data-sandbox-observation-status]")).not.toContainText("status is unavailable");
  // Read again, the Sandbox needs no more retries.
  await advance(page, 60_000);
  expect(reads).toHaveLength(settled + 3);
});

async function routeActionBanner(page: Page, code: string, text: string) {
  await page.route("**/reference/fixtures/terminal-tabs.html", async (route) => {
    const response = await route.fetch();
    const html = (await response.text()).replace(
      '<p class="cw-alert cw-alert--banner" role="status" id="fixture-lifecycle-message" data-sandbox-action-message="" hidden>Sandbox start accepted. Waiting for its observed state.</p>',
      `<p class="cw-alert cw-alert--banner" role="status" id="fixture-lifecycle-message" data-sandbox-action-message="${code}">${text}</p>`,
    );
    await route.fulfill({ response, body: html });
  });
}

test("Sandbox stop requested banner dismisses promptly while stopping (#6952)", async ({ page }) => {
  // pauseAt installs the clock itself from the epoch; a separate install() starts
  // real-time ticking and races pauseAt(fixed) ("Cannot fast-forward to the past").
  await page.clock.pauseAt(new Date("2026-12-02T22:00:00Z"));
  const state = await transport(page);
  state.running = false;
  state.detail = {
    state: "stopping", desiredState: "stopped", tone: "warning", lastEvent: "just now",
    resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
    startEligible: false, stopEligible: false, deleteEligible: true,
    deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: true,
  };
  state.notice = { kind: "banner", text: "This Sandbox is stopping.", tone: "info", action: "", label: "", dismissible: false, graphic: "" };
  await routeActionBanner(page, "environment-stopping", "Sandbox stop requested.");
  await gotoFixture(page);
  await settleReadiness(page);
  const banner = page.locator("[data-sandbox-action-message]");
  await expect(banner).toBeVisible();
  await expect(banner).toHaveText("Sandbox stop requested.");
  await advance(page, 3_499);
  await expect(banner).toBeVisible();
  await advance(page, 1);
  await expect(banner).toBeHidden();
});

test("Sandbox stop and hibernate banners clear immediately once settled (#6952)", async ({ page }) => {
  await page.clock.pauseAt(new Date("2026-12-02T22:00:00Z"));
  const state = await transport(page);
  state.running = false;
  state.detail = {
    state: "stopping", desiredState: "stopped", tone: "warning", lastEvent: "just now",
    resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
    startEligible: false, stopEligible: false, deleteEligible: true,
    deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: true,
  };
  state.notice = { kind: "banner", text: "This Sandbox is stopping.", tone: "info", action: "", label: "", dismissible: false, graphic: "" };
  await routeActionBanner(page, "environment-stopping", "Sandbox stop requested.");
  await gotoFixture(page);
  await settleReadiness(page);
  const banner = page.locator("[data-sandbox-action-message]");
  await expect(banner).toBeVisible();
  await advance(page, 500);
  await expect(banner).toBeVisible();

  // Transition to stopped well before the auto-dismiss timer expires: banner clears immediately.
  state.detail = { ...state.detail, state: "stopped", tone: "neutral", startEligible: true, pending: false };
  state.notice = { kind: "message", text: "Stopped just now · Files saved", tone: "neutral", action: "start", label: "Start Sandbox", dismissible: false, graphic: "stopped" };
  await sendLive(page, "sandbox");
  await settleReadiness(page);
  await expect(banner).toBeHidden();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("stopped");
  await expect(page.locator("[data-sandbox-notice-text]")).toHaveText("Stopped just now · Files saved");
  await expect(page.locator('[data-sandbox-notice-action="start"]')).toContainText("Start Sandbox");

  // Sibling hibernate request banner also clears immediately once hibernated.
  await page.unroute("**/reference/fixtures/terminal-tabs.html");
  state.detail = { ...state.detail, state: "stopping", tone: "warning", startEligible: false, pending: true };
  state.notice = { kind: "none", text: "", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" };
  await routeActionBanner(page, "environment-hibernating", "Sandbox hibernate requested. Processes and files are being saved and will restore on Start.");
  await gotoFixture(page);
  await settleReadiness(page);
  await expect(banner).toBeVisible();
  state.detail = { ...state.detail, state: "stopped", tone: "neutral", startEligible: true, pending: false };
  state.lifecycle = {
    stateLabel: "hibernated", suspended: false, hibernated: true, hibernating: false, stopping: false,
    sleepMode: "hibernated", hibernatedMeta: "Hibernated just now · Processes and files saved", waking: false,
    suspendEligible: false, resumeEligible: false, hibernateEligible: false, snapshotEligible: true, forkEligible: true,
  };
  state.notice = { kind: "none", text: "", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" };
  await sendLive(page, "sandbox");
  await settleReadiness(page);
  await expect(banner).toBeHidden();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("hibernated");
  await expect(page.locator("[data-sleep-wake]")).toBeVisible();
});

test("in-place Stop shows centered Stopping… with zero duplicate banners and settles to Start Sandbox + Stopped meta (#7010)", async ({ page }) => {
  const state = await transport(page);
  let stopRequests = 0;
  let releaseStop!: () => void;
  const stopHeld = new Promise<void>((resolve) => { releaseStop = resolve; });
  await page.route("**/_actions/sandboxes/stop", async (route) => {
    expect(route.request().headers()["accept"]).toContain("application/json");
    stopRequests += 1;
    await stopHeld;
    state.running = false;
    state.detail = {
      state: "stopping", desiredState: "stopped", tone: "warning", lastEvent: "just now",
      resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
      startEligible: false, stopEligible: false, deleteEligible: false,
      deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: true,
    };
    state.lifecycle = {
      stateLabel: "stopping", suspended: false, hibernated: false, hibernating: false, stopping: true,
      sleepMode: "", hibernatedMeta: "", waking: false,
      suspendEligible: false, resumeEligible: false, hibernateEligible: false, snapshotEligible: false, forkEligible: true,
    };
    state.notice = { kind: "message", text: "Stopping…", tone: "neutral", action: "", label: "", dismissible: false, graphic: "stopping" };
    await route.fulfill({ status: 200, json: { status: "stopping" } });
  });
  await gotoFixture(page);
  await settleReadiness(page);
  const stopMenu = await openMenu(page, "More actions");
  await stopMenu.locator('[data-dialog-open="sandbox-stop"]').click();
  await page.locator('#sandbox-stop [data-sandbox-action="stop"]').click();

  // In-flight: centered Stopping… immediately, zero "unavailable" or action banners.
  await expect(page.locator("[data-sandbox-state]")).toHaveText("stopping");
  await expect(page.locator("[data-sandbox-notice]")).toHaveAttribute("data-graphic", "stopping");
  await expect(page.locator("[data-sandbox-notice-text]")).toHaveText("Stopping…");
  await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
  await expect(page.locator("[data-sandbox-action-message]")).toBeHidden();

  releaseStop();
  await settleReadiness(page);
  expect(stopRequests).toBe(1);
  await expect(page.locator("[data-sandbox-notice-text]")).toHaveText("Stopping…");
  await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();

  // Settles cleanly into stopped.
  state.detail = { ...state.detail!, state: "stopped", tone: "neutral", startEligible: true, deleteEligible: true, pending: false };
  state.lifecycle = { ...state.lifecycle!, stateLabel: "stopped", stopping: false, snapshotEligible: true };
  state.notice = { kind: "message", text: "Stopped just now · Files saved", tone: "neutral", action: "start", label: "Start Sandbox", dismissible: false, graphic: "stopped" };
  await sendLive(page, "sandbox");
  await settleReadiness(page);
  await expect(page.locator("[data-sandbox-state]")).toHaveText("stopped");
  await expect(page.locator("[data-sandbox-notice-text]")).toHaveText("Stopped just now · Files saved");
  await expect(page.locator('[data-sandbox-notice-action="start"]')).toBeVisible();
  await expect(page.locator('[data-sandbox-notice-action="start"]')).toContainText("Start Sandbox");
});

test("in-place Hibernate uses Cryo-Frost, transitions atomically to Wake Sandbox, and wakes with Waking your Sandbox (#7010)", async ({ page }) => {
  const state = await transport(page);
  let hibernateRequests = 0;
  let startRequests = 0;
  let releaseWake!: () => void;
  const wakeHeld = new Promise<void>((resolve) => { releaseWake = resolve; });
  await page.route("**/_actions/sandboxes/hibernate", async (route) => {
    expect(route.request().headers()["accept"]).toContain("application/json");
    hibernateRequests += 1;
    state.running = false;
    state.detail = {
      state: "stopping", desiredState: "stopped", tone: "warning", lastEvent: "just now",
      resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
      startEligible: false, stopEligible: false, deleteEligible: false,
      deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: true,
    };
    state.lifecycle = {
      stateLabel: "hibernating", suspended: false, hibernated: false, hibernating: true, stopping: false,
      sleepMode: "hibernating", hibernatedMeta: "", waking: false,
      suspendEligible: false, resumeEligible: false, hibernateEligible: false, snapshotEligible: false, forkEligible: true,
    };
    state.notice = { kind: "none", text: "", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" };
    await route.fulfill({ status: 200, json: { status: "hibernating" } });
  });
  await page.route("**/_actions/sandboxes/start", async (route) => {
    expect(route.request().headers()["accept"]).toContain("application/json");
    startRequests += 1;
    await wakeHeld;
    state.detail = {
      state: "starting", desiredState: "started", tone: "warning", lastEvent: "just now",
      resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
      startEligible: false, stopEligible: false, deleteEligible: true,
      deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: true,
    };
    state.lifecycle = {
      stateLabel: "starting", suspended: false, hibernated: false, hibernating: false, stopping: false,
      sleepMode: "", hibernatedMeta: "", waking: true,
      suspendEligible: false, resumeEligible: false, hibernateEligible: false, snapshotEligible: false, forkEligible: true,
    };
    state.notice = { kind: "setup", text: "This Sandbox is starting. Terminals open when it is ready.", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" };
    await route.fulfill({ status: 200, json: { status: "starting" } });
  });

  await gotoFixture(page);
  await settleReadiness(page);
  await page.locator("[data-sandbox-menu] > summary").click();
  await page.locator('[data-dialog-open="sandbox-hibernate"]').click();
  await page.locator('#sandbox-hibernate [data-sandbox-action="hibernate"]').click();

  await expect(page.locator("[data-sandbox-state]")).toHaveText("hibernating");
  await expect(page.locator("[data-suspend-overlay]")).toBeVisible();
  await expect(page.locator("[data-sleep-progress]")).toBeVisible();
  await expect(page.locator("[data-sleep-progress-label]")).toHaveText("Hibernating…");
  await expect(page.locator("[data-suspend-meta]")).toHaveText("Saving memory and processes to disk.");
  await expect(page.locator("[data-sandbox-notice]")).toBeHidden();
  await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
  expect(hibernateRequests).toBe(1);

  // Atomic settlement directly into hibernated (no intermediate stopped state).
  state.detail = { ...state.detail!, state: "stopped", tone: "neutral", startEligible: true, deleteEligible: true, pending: false };
  state.lifecycle = {
    stateLabel: "hibernated", suspended: false, hibernated: true, hibernating: false, stopping: false,
    sleepMode: "hibernated", hibernatedMeta: "Hibernated just now · Processes and files saved", waking: false,
    suspendEligible: false, resumeEligible: false, hibernateEligible: false, snapshotEligible: true, forkEligible: true,
  };
  await sendLive(page, "sandbox");
  await settleReadiness(page);
  const wakeBtn = page.locator("[data-sleep-wake]");
  await expect(page.locator("[data-sandbox-state]")).toHaveText("hibernated");
  await expect(wakeBtn).toBeVisible();
  await expect(wakeBtn).toHaveText("Wake Sandbox");
  await expect(page.locator("[data-suspend-meta]")).toHaveText("Hibernated just now · Processes and files saved");
  await expect(page.locator("[data-sandbox-notice]")).toBeHidden();

  // Click Wake Sandbox via keyboard: focus stays on button while request is held.
  await wakeBtn.focus();
  await page.keyboard.press("Enter");
  await expect(wakeBtn).toHaveAttribute("aria-disabled", "true");
  await expect(wakeBtn).toHaveText("Waking…");
  await expect(wakeBtn).toBeFocused();

  releaseWake();
  await settleReadiness(page);
  expect(startRequests).toBe(1);
  await expect(page.locator("[data-suspend-overlay]")).toBeHidden();
  await expect(page.locator("[data-setup-progress]")).toBeVisible();
  await expect(page.locator("#setup-progress-title")).toHaveText("Waking your Sandbox");
});

test("Agent tab supports Pi Durable icon/pill, follow-up queue with cancel, Continue, and Fork (#6882)", async ({ page }) => {
  await transport(page);
  const launched: Array<Record<string, unknown>> = [];
  const controls: Array<Record<string, unknown>> = [];
  const driverId = "33333333-3333-4333-8333-333333333333";
  const agentSessionId = `session-${driverId}`;
  const msg1 = "44444444-4444-4444-8444-444444444444";
  let sseBodies = [
    [
      "retry: 50\n",
      `event: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msg1 })}\n\n`,
      `event: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msg1, text: "Partial durable output" })}\n\n`,
    ].join(""),
  ];
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [{ agent: "pi", steer: true, interrupt: true }],
        sessions: [],
      },
    });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    const body = route.request().postDataJSON();
    launched.push(body);
    await route.fulfill({
      json: {
        requestId: msg1,
        sessionId: agentSessionId,
        driverId,
        agent: body.agent,
        model: body.model,
        launchGeneration: 1,
        phase: "completed",
        lifecycle: "running",
        messageId: msg1,
      },
    });
  });
  const forkedDriverId = "55555555-5555-4555-8555-555555555555";
  const forkedSessionId = `session-${forkedDriverId}`;
  let queuedOneId = "";
  await page.route("**/_actions/agents/control", async (route) => {
    const body = route.request().postDataJSON();
    controls.push(body);
    const reqId = body.request_id || body.requestId;
    if (body.action === "message" && body.text === "Follow-up one") {
      queuedOneId = reqId;
    } else if (body.action === "interrupt") {
      sseBodies.push(
        `retry: 50\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msg1, state: "interrupted" })}\n\n`,
      );
    } else if (body.action === "continue") {
      const msgCont = reqId;
      sseBodies.push(
        [
          "retry: 50\n",
          `event: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msgCont })}\n\n`,
          `event: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msgCont, text: "Resumed durable output." })}\n\n`,
          `event: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msgCont, state: "completed" })}\n\n`,
          `event: inbox\ndata: ${JSON.stringify({ v: 1, t: "inbox", items: [] })}\n\n`,
          `event: user_message\ndata: ${JSON.stringify({ v: 1, t: "user_message", msg: queuedOneId, text: "Follow-up one" })}\n\n`,
          `event: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: queuedOneId })}\n\n`,
          `event: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: queuedOneId, text: "Dequeued follow-up answer." })}\n\n`,
          `event: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: queuedOneId, state: "completed" })}\n\n`,
        ].join(""),
      );
    } else if (body.action === "fork") {
      await route.fulfill({
        json: {
          requestId: reqId,
          sessionId: forkedSessionId,
          driverId: forkedDriverId,
          launchGeneration: 1,
          phase: "completed",
          state: "running",
          name: "Pi Durable (fork)",
        },
      });
      return;
    }
    await route.fulfill({
      json: {
        requestId: reqId,
        messageId: reqId,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        phase: "completed",
        state: "running",
      },
    });
  });
  await page.route(`**/_fragments/agents/${forkedSessionId}**`, async (route) => {
    await route.fulfill({
      json: {
        sessionId: forkedSessionId,
        driverId: forkedDriverId,
        launchGeneration: 1,
        current: {
          config: { agent: "pi", model: "claude-opus-5-5", name: "Pi Durable (fork)" },
          driver: { phase: "idle" },
        },
        messages: [
          {
            id: msg1,
            action: "prompt",
            text: "Audit the durable journal",
            state: "completed",
            result: "Turn 1 hydrated transcript.",
          },
        ],
        hasMore: false,
        remainingCount: 0,
        totalMessages: 1,
      },
    });
  });
  await page.route(`**/_events/agents/${forkedSessionId}**`, async (route) => {
    await route.fulfill({
      status: 200,
      headers: { "content-type": "text/event-stream", "cache-control": "no-cache" },
      body: "retry: 50\n: keepalive\n\n",
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}**`, async (route) => {
    const body = sseBodies.shift() ?? "retry: 50\n: keepalive\n\n";
    await route.fulfill({
      status: 200,
      headers: { "content-type": "text/event-stream", "cache-control": "no-cache" },
      body,
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");

  // Select Pi Durable -> GPT-6.1 Sol, then Opus 5.5 to prove cross-provider multi-model picker + Pi icon.
  const trigger = agentPanel.locator("[data-agent-menu-trigger]");
  await trigger.click();
  const menu1 = agentPanel.locator("[data-agent-menu-root]");
  const menu2 = agentPanel.locator("[data-agent-menu-l2]");
  await menu1.locator('[data-agent-menu-cat="agent"]').hover();
  await menu2.getByRole("menuitem", { name: "Pi Durable", exact: true }).hover();
  await agentPanel.locator(".cw-agent-menu-models").getByRole("menuitemradio", { name: "GPT-6.1 Sol", exact: true }).click();
  await expect(trigger.locator("[data-agent-trigger-model]")).toHaveText("Pi Durable · GPT-6.1 Sol");
  await expect(trigger.locator("use").first()).toHaveAttribute("href", /#icon-pi$/);

  await trigger.click();
  await menu1.locator('[data-agent-menu-cat="agent"]').hover();
  await menu2.getByRole("menuitem", { name: "Pi Durable", exact: true }).hover();
  await agentPanel.locator(".cw-agent-menu-models").getByRole("menuitemradio", { name: "Opus 5.5", exact: true }).click();
  await expect(trigger.locator("[data-agent-trigger-model]")).toHaveText("Pi Durable · Opus 5.5");
  await expect(trigger.locator("use").first()).toHaveAttribute("href", /#icon-pi$/);
  await expect(page.locator('[role="tab"][aria-selected="true"] use')).toHaveAttribute("href", /#icon-pi$/);

  // Send Turn 1 and verify launch payload targets agent: "pi".
  const input = agentPanel.locator("[data-agent-input]");
  await input.fill("Audit the durable journal");
  await input.press("Enter");
  await expect.poll(() => launched.length).toBe(1);
  expect(launched[0].agent).toBe("pi");
  await expect(agentPanel.locator(".cw-agent-prose").first()).toContainText("Partial durable output");

  // Queue two follow-up prompts while Turn 1 is still active.
  await input.fill("Follow-up one");
  await input.press("Enter");
  await input.fill("Follow-up two");
  await input.press("Enter");
  const queue = agentPanel.locator(".cw-agent-queue");
  await expect(queue).toBeVisible();
  await expect(queue.locator(".cw-agent-queue-head")).toContainText("Queued · 2");

  // Cancel the second queued item.
  await queue.locator(".cw-agent-queue-cancel").nth(1).click();
  await expect(queue.locator(".cw-agent-queue-head")).toContainText("Queued · 1");
  await expect.poll(() => controls.some((c) => c.action === "cancel_queued")).toBe(true);

  // Stop the active turn, verify Continue appears, click Continue, and watch Follow-up one auto-dequeue.
  await agentPanel.locator("[data-agent-stop]").click();
  await expect.poll(() => controls.some((c) => c.action === "interrupt")).toBe(true);

  const continueBtn = agentPanel.locator("[data-agent-continue]").first();
  await expect(continueBtn).toBeVisible();
  await continueBtn.click();
  await expect.poll(() => controls.some((c) => c.action === "continue")).toBe(true);
  await expect(agentPanel.locator(".cw-agent-prose").nth(1)).toContainText("Resumed durable output.");
  await expect(queue).toBeHidden();
  await expect(agentPanel.locator(".cw-agent-turn-user")).toContainText(["Audit the durable journal", "Follow-up one"]);
  await expect(agentPanel.locator(".cw-agent-prose").last()).toContainText("Dequeued follow-up answer.");

  // Fork from Turn 1 and verify a second Agent tab opens hydrated with Turn 1's transcript.
  const tabsBeforeFork = await page.locator('[role="tab"]').count();
  const forkBtn = agentPanel.locator("[data-agent-fork]").first();
  await expect(forkBtn).toBeVisible();
  await forkBtn.click();
  await expect.poll(() => controls.some((c) => c.action === "fork")).toBe(true);
  await expect(page.locator('[role="tab"]')).toHaveCount(tabsBeforeFork + 1);
  const forkedPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await expect(forkedPanel.locator(".cw-agent-prose").first()).toContainText("Turn 1 hydrated transcript.");
  await expect(forkedPanel.locator(".cw-agent-turn-user")).toHaveCount(1);
});

test("Agent tab composer attaches images, supports image-only turns, and renders reattached thumbnails @mobile", async ({ page }) => {
  await transport(page);
  const driverId = "66666666-6666-4666-8666-666666666666";
  const agentSessionId = `session-${driverId}`;
  const msg1 = "77777777-7777-4777-8777-777777777777";
  const att1Id = "88888888-8888-4888-8888-888888888888";
  const att2Id = "99999999-9999-4999-8999-999999999999";
  const attDir = "/home/codewire/.cache/codewire/agent-attachments";
  const tinyPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "base64",
  );
  const uploads: Array<Record<string, unknown>> = [];
  const launched: Array<Record<string, unknown>> = [];
  const controls: Array<Record<string, unknown>> = [];
  let uploadSeq = 0;

  await page.route("**/_fragments/agents", async (route) => {
    const sessions = launched.length > 0
      ? [
          {
            sessionId: agentSessionId,
            driverId,
            launchGeneration: 1,
            name: "Claude Code",
            state: "running",
            workingDir: "/workspace/my-repo",
          },
        ]
      : [];
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [
          { agent: "claude", version: "2.1.332", steer: false, interrupt: true, attachments: true },
          { agent: "codex", version: "0.172.0", steer: true, interrupt: true, attachments: true },
          { agent: "agy", version: "1.5.24", steer: false, interrupt: true, attachments: true },
          { agent: "pi", version: "1.7.0", steer: true, interrupt: true, attachments: true },
        ],
        sessions,
      },
    });
  });
  await page.route("**/_actions/agents/attachments", async (route) => {
    const body = route.request().postDataJSON();
    uploads.push(body);
    uploadSeq += 1;
    const id = uploadSeq === 1 ? att1Id : att2Id;
    const filename = `${id}.png`;
    await route.fulfill({
      json: {
        path: `${attDir}/${filename}`,
        filename,
        mediaType: "image/png",
        name: body.name || filename,
        size: tinyPng.length,
        previewUrl: `/acme/00000000-0000-4000-8000-000000000001/_fragments/agents/attachments/${filename}`,
      },
    });
  });
  await page.route("**/_fragments/agents/attachments/*", async (route) => {
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "image/png", "Cache-Control": "no-store" },
      body: tinyPng,
    });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    launched.push(route.request().postDataJSON());
    await route.fulfill({
      json: {
        requestId: msg1,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msg1,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route("**/_actions/agents/control", async (route) => {
    controls.push(route.request().postDataJSON());
    await route.fulfill({
      json: {
        requestId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    const sse = [
      `id: 1\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msg1 })}\n\n`,
      `id: 2\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msg1, text: "I can see the red pixel." })}\n\n`,
      `id: 3\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msg1, state: "completed" })}\n\n`,
    ].join("");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: sse,
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");

  // Dead lock and /workspace controls must not exist.
  await expect(agentPanel.locator('button[aria-label="Sandbox credentials"]')).toHaveCount(0);
  await expect(agentPanel.locator("[data-agent-project]")).toHaveCount(0);

  // Reject a non-image file with an inline error.
  const fileInput = agentPanel.locator("[data-agent-file-input]");
  await fileInput.setInputFiles({
    name: "notes.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("not an image"),
  });
  await expect(agentPanel.locator("[data-agent-note]")).toContainText("PNG, JPEG, WebP, and GIF");
  await expect(agentPanel.locator("[data-agent-attachments]")).toBeHidden();

  // Attach two PNGs, verify thumbnails appear, then remove the second one.
  await fileInput.setInputFiles([
    { name: "screen.png", mimeType: "image/png", buffer: tinyPng },
    { name: "extra.png", mimeType: "image/png", buffer: tinyPng },
  ]);
  await expect.poll(() => uploads.length).toBe(2);
  await expect(agentPanel.locator(".cw-agent-attachment")).toHaveCount(2);
  await agentPanel.locator('.cw-agent-attachment-remove[aria-label="Remove extra.png"]').click();
  await expect(agentPanel.locator(".cw-agent-attachment")).toHaveCount(1);

  // Send an image-only turn (empty text) and verify empty working_dir + attachments payload.
  await expect(agentPanel.locator("[data-agent-send]")).toBeEnabled();
  await agentPanel.locator("[data-agent-send]").click();
  await expect.poll(() => launched.length).toBe(1);
  expect(launched[0].working_dir).toBe("");
  expect(launched[0].prompt).toBe("");
  expect(launched[0].attachments).toEqual([
    { path: `${attDir}/${att1Id}.png`, media_type: "image/png", name: "screen.png" },
  ]);
  await expect(agentPanel.locator(".cw-agent-turn-user .cw-agent-turn-user-image")).toHaveCount(1);
  await expect(agentPanel.locator(".cw-agent-prose")).toContainText("I can see the red pixel.");
  await expect(agentPanel.locator("[data-agent-attachments]")).toBeHidden();

  // Follow-up turn with both image and text sends attachments on /_actions/agents/control.
  await fileInput.setInputFiles({ name: "followup.png", mimeType: "image/png", buffer: tinyPng });
  await expect.poll(() => uploads.length).toBe(3);
  await agentPanel.locator("[data-agent-input]").fill("Compare with this screenshot");
  await agentPanel.locator("[data-agent-send]").click();
  await expect.poll(() => controls.length).toBe(1);
  expect(controls[0].action).toBe("message");
  expect(controls[0].text).toBe("Compare with this screenshot");
  expect(controls[0].attachments).toEqual([
    { path: `${attDir}/${att2Id}.png`, media_type: "image/png", name: "followup.png" },
  ]);
  await expect(agentPanel.locator(".cw-agent-turn-user .cw-agent-turn-user-image")).toHaveCount(2);

  // Reattaching a session with persisted attachments renders images via /_fragments/agents/attachments/<filename>.
  await page.route(`**/_fragments/agents/${agentSessionId}*`, async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messages: [
          {
            id: msg1,
            text: "",
            attachments: [
              { path: `${attDir}/${att1Id}.png`, media_type: "image/png", name: "screen.png" },
            ],
            state: "completed",
            result: "Reattached image description.",
            error: "",
          },
        ],
      },
    });
  });
  // Close the active tab, open a Tab Home Page, and reattach from Running in this Sandbox.
  await page.locator('[data-agent-remove-tab]').click();
  await page.getByRole("button", { name: "New tab", exact: true }).click();
  const reattachBtn = page.locator("[data-home-reattach-list] button").first();
  await expect(reattachBtn).toBeVisible();
  await reattachBtn.click();
  const reattachedPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  const reattachedImg = reattachedPanel.locator(".cw-agent-turn-user .cw-agent-turn-user-image").first();
  await expect(reattachedImg).toBeVisible();
  await expect(reattachedImg).toHaveAttribute(
    "src",
    new RegExp(`/_fragments/agents/attachments/${att1Id}\\.png$`),
  );
  await expect(reattachedPanel.locator(".cw-agent-prose")).toContainText("Reattached image description.");
});

test("Agent tab composer refuses image attachments fail-closed on older Sandbox runtimes", async ({ page }) => {
  await transport(page);
  const tinyPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "base64",
  );
  let uploadCalls = 0;
  let launchCalls = 0;

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [
          { agent: "claude", version: "2.1.332", steer: false, interrupt: true, attachments: false },
          { agent: "codex", version: "0.172.0", steer: true, interrupt: true, attachments: false },
        ],
        sessions: [],
      },
    });
  });
  await page.route("**/_actions/agents/attachments", async (route) => {
    uploadCalls += 1;
    await route.fulfill({ status: 500, json: { error: "should-not-upload" } });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    launchCalls += 1;
    await route.fulfill({ status: 409, json: { error: "agent-attachments-unsupported" } });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");

  await agentPanel.locator("[data-agent-file-input]").setInputFiles({
    name: "screenshot.png",
    mimeType: "image/png",
    buffer: tinyPng,
  });

  const note = agentPanel.locator("[data-agent-note]");
  await expect(note).toBeVisible();
  await expect(note).toHaveAttribute("data-tone", "danger");
  await expect(note.locator(".cw-agent-note-text")).toHaveText(
    "This Sandbox is running an older runtime and doesn’t support all features yet.",
  );
  await expect(note).not.toContainText("Recreate this Sandbox");
  await expect(agentPanel.locator("[data-agent-attachments]")).toBeHidden();
  expect(uploadCalls).toBe(0);
  expect(launchCalls).toBe(0);

  const restartBtn = note.locator("[data-agent-restart-upgrade]");
  await expect(restartBtn).toBeVisible();
  await expect(restartBtn).toHaveText("Restart to upgrade");
});

test("agent attachments unsupported offers 1-click Restart to upgrade that runs Stop then Start while preserving focus", async ({ page }) => {
  await transport(page);
  const tinyPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==",
    "base64",
  );
  let phase: "running-old" | "stopping" | "stopped" | "starting" | "running-new" = "running-old";
  let restartBody = "";
  let startBody = "";
  let releaseRestart: (() => void) | null = null;
  const restartHeld = new Promise<void>((resolve) => { releaseRestart = resolve; });

  const readinessFor = (state: typeof phase) => {
    const running = state === "running-old" || state === "running-new";
    const stopped = state === "stopped";
    const stopping = state === "stopping";
    const starting = state === "starting";
    return {
      environmentId: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
      running,
      setupComplete: running,
      setupRunning: false,
      setupFailed: false,
      notice: { kind: "none", text: "", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" },
      lifecycle: {
        stateLabel: stopping ? "stopping" : starting ? "starting" : stopped ? "stopped" : "running",
        suspended: false,
        hibernated: false,
        hibernating: false,
        stopping,
        waking: false,
        sleepMode: "",
        hibernatedMeta: "",
        suspendEligible: running,
        resumeEligible: false,
        hibernateEligible: running,
        snapshotEligible: stopped,
        forkEligible: true,
      },
      detail: {
        state: stopping ? "stopping" : starting ? "starting" : stopped ? "stopped" : "running",
        desiredState: stopping || stopped ? "stopped" : "started",
        tone: running ? "success" : "neutral",
        lastEvent: "just now",
        resources: "1 vCPU · 2 GiB · 10 GiB",
        deletionState: "unscheduled",
        shutdownAt: null,
        cpuMillicores: 1000,
        memoryMib: 2048,
        diskGib: 10,
        startEligible: stopped,
        stopEligible: running,
        deleteEligible: true,
        actionsAllowed: true,
        pending: stopping || starting,
      },
    };
  };

  await page.route("**/_fragments/terminal-readiness*", async (route) => {
    await route.fulfill({ json: readinessFor(phase) });
  });
  await page.route("**/_fragments/agents", async (route) => {
    const upgraded = phase === "running-new";
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [
          { agent: "claude", version: "2.1.332", steer: false, interrupt: true, attachments: upgraded },
          { agent: "codex", version: "0.172.0", steer: true, interrupt: true, attachments: upgraded },
        ],
        sessions: [],
      },
    });
  });
  await page.route("**/fixture-org/_actions/sandboxes/restart", async (route) => {
    restartBody = route.request().postData() || "";
    await restartHeld;
    phase = "stopping";
    await route.fulfill({ status: 200, json: { status: "restarting", phase: "stopping" } });
  });
  await page.route("**/fixture-org/_actions/sandboxes/start", async (route) => {
    startBody = route.request().postData() || "";
    phase = "starting";
    await route.fulfill({ status: 200, json: { status: "starting" } });
  });

  await openFixture(page);
  await expect(page.locator("[data-sandbox-observation]")).toHaveAttribute("data-observation-available", "true");
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");

  await agentPanel.locator("[data-agent-file-input]").setInputFiles({
    name: "screenshot.png",
    mimeType: "image/png",
    buffer: tinyPng,
  });

  const note = agentPanel.locator("[data-agent-note]");
  const restartBtn = note.locator("[data-agent-restart-upgrade]");
  await expect(restartBtn).toBeVisible();
  await restartBtn.focus();
  await page.keyboard.press("Enter");

  // While the restart request is held, keyboard focus stays on the button.
  await expect(restartBtn).toHaveAttribute("aria-disabled", "true");
  await expect(restartBtn).toHaveAttribute("aria-busy", "true");
  await expect(restartBtn).toHaveText("Restarting…");
  await expect(restartBtn).toBeFocused();
  await expect(page.locator("[data-sandbox-state]")).toHaveText("restarting…");

  // Release restart -> Sandbox transitions stopping -> stopped via live SSE -> Start fires automatically.
  releaseRestart!();
  await expect.poll(() => restartBody).toContain("_csrf=synthetic-fixture-csrf");
  expect(restartBody).toContain("environment_id=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");

  phase = "stopped";
  await page.evaluate(() => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", {
      detail: { environment: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb" },
    }));
  });
  await expect.poll(() => startBody).toContain("_csrf=synthetic-fixture-csrf");
  expect(startBody).toContain("environment_id=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");

  // Once the upgraded Sandbox is running again, agent inventory refreshes and clears the stale note.
  phase = "running-new";
  await page.evaluate(() => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", {
      detail: { environment: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb" },
    }));
  });
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await expect(note).toBeHidden();
});

test("agent attachments Restart to upgrade recovers cleanly and keeps focus when restart fails", async ({ page }) => {
  await transport(page);
  const tinyPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==",
    "base64",
  );
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [
          { agent: "claude", version: "2.1.332", steer: false, interrupt: true, attachments: false },
          { agent: "codex", version: "0.172.0", steer: true, interrupt: true, attachments: false },
        ],
        sessions: [],
      },
    });
  });
  await page.route("**/fixture-org/_actions/sandboxes/restart", async (route) => {
    await route.fulfill({ status: 502, json: { error: "unavailable", message: "The Sandbox service is temporarily unavailable." } });
  });

  await openFixture(page);
  await expect(page.locator("[data-sandbox-observation]")).toHaveAttribute("data-observation-available", "true");
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");

  await agentPanel.locator("[data-agent-file-input]").setInputFiles({
    name: "screenshot.png",
    mimeType: "image/png",
    buffer: tinyPng,
  });

  const note = agentPanel.locator("[data-agent-note]");
  const restartBtn = note.locator("[data-agent-restart-upgrade]");
  await restartBtn.focus();
  await page.keyboard.press("Enter");

  await expect(restartBtn).toHaveAttribute("aria-disabled", "false");
  await expect(restartBtn).toHaveText("Restart to upgrade");
  await expect(restartBtn).toBeFocused();
  await expect(note).toContainText("The Sandbox service is temporarily unavailable.");
});

test("Restart to upgrade clears stale capabilities, retries transient 503 after wake, clears the warning, and allows uploading an image", async ({ page }) => {
  await transport(page);
  const tinyPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "base64",
  );
  const attId = "88888888-8888-4888-8888-888888888888";
  const attDir = "/home/codewire/.cache/codewire/agent-attachments";
  let phase: "running-old" | "stopping" | "stopped" | "starting" | "running-new" = "running-old";
  let restartCalls = 0;
  let startCalls = 0;
  let postRestartAgentCalls = 0;
  let uploadCalls = 0;

  const readinessFor = (state: typeof phase) => {
    const running = state === "running-old" || state === "running-new";
    const stopped = state === "stopped";
    const stopping = state === "stopping";
    const starting = state === "starting";
    return {
      environmentId: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
      running,
      setupComplete: running,
      setupRunning: false,
      setupFailed: false,
      notice: { kind: "none", text: "", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" },
      lifecycle: {
        stateLabel: stopping ? "stopping" : starting ? "starting" : stopped ? "stopped" : "running",
        suspended: false,
        hibernated: false,
        hibernating: false,
        stopping,
        waking: false,
        sleepMode: "",
        hibernatedMeta: "",
        suspendEligible: running,
        resumeEligible: false,
        hibernateEligible: running,
        snapshotEligible: stopped,
        forkEligible: true,
      },
      detail: {
        state: stopping ? "stopping" : starting ? "starting" : stopped ? "stopped" : "running",
        desiredState: stopping || stopped ? "stopped" : "started",
        tone: running ? "success" : "neutral",
        lastEvent: "just now",
        resources: "1 vCPU · 2 GiB · 10 GiB",
        deletionState: "unscheduled",
        shutdownAt: null,
        cpuMillicores: 1000,
        memoryMib: 2048,
        diskGib: 10,
        startEligible: stopped,
        stopEligible: running,
        deleteEligible: true,
        actionsAllowed: true,
        pending: stopping || starting,
      },
    };
  };

  await page.route("**/_fragments/terminal-readiness*", async (route) => {
    await route.fulfill({ json: readinessFor(phase) });
  });
  await page.route("**/_fragments/agents", async (route) => {
    if (phase === "running-new") {
      postRestartAgentCalls += 1;
      if (postRestartAgentCalls === 1) {
        await route.fulfill({ status: 503, json: { error: "agents-unavailable" } });
        return;
      }
    }
    const upgraded = phase === "running-new";
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [
          { agent: "agy", version: "1.5.24", steer: false, interrupt: true, attachments: upgraded },
          { agent: "claude", version: "2.1.332", steer: false, interrupt: true, attachments: upgraded },
          { agent: "codex", version: "0.172.0", steer: true, interrupt: true, attachments: upgraded },
        ],
        sessions: [],
      },
    });
  });
  await page.route("**/_actions/agents/attachments", async (route) => {
    uploadCalls += 1;
    await route.fulfill({
      json: {
        path: `${attDir}/${attId}.png`,
        filename: `${attId}.png`,
        mediaType: "image/png",
        name: "after-upgrade.png",
        size: tinyPng.length,
        previewUrl: `/fixture-org/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/_fragments/agents/attachments/${attId}.png`,
      },
    });
  });
  await page.route("**/fixture-org/_actions/sandboxes/restart", async (route) => {
    restartCalls += 1;
    phase = "stopping";
    await route.fulfill({ status: 200, json: { status: "restarting", phase: "stopping" } });
  });
  await page.route("**/fixture-org/_actions/sandboxes/start", async (route) => {
    startCalls += 1;
    phase = "starting";
    await route.fulfill({ status: 200, json: { status: "starting" } });
  });

  await openFixture(page);
  await expect(page.locator("[data-sandbox-observation]")).toHaveAttribute("data-observation-available", "true");
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");

  // Pre-upgrade refusal shows the Restart to upgrade button.
  await agentPanel.locator("[data-agent-file-input]").setInputFiles({
    name: "before-upgrade.png",
    mimeType: "image/png",
    buffer: tinyPng,
  });
  const note = agentPanel.locator("[data-agent-note]");
  const restartBtn = note.locator("[data-agent-restart-upgrade]");
  await expect(restartBtn).toBeVisible();
  await restartBtn.click();
  await expect.poll(() => restartCalls).toBe(1);

  phase = "stopped";
  await page.evaluate(() => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", {
      detail: { environment: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb" },
    }));
  });
  await expect.poll(() => startCalls).toBe(1);

  // Sandbox comes back up; first /_fragments/agents hits a transient 503 while
  // the new daemon finishes binding, retry succeeds, and the warning clears.
  phase = "running-new";
  await page.evaluate(() => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", {
      detail: { environment: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb" },
    }));
  });
  await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
  await expect.poll(() => postRestartAgentCalls).toBeGreaterThanOrEqual(2);
  await expect(note).toBeHidden();

  // Attaching an image now succeeds instead of reusing pre-restart attachments: false.
  await agentPanel.locator("[data-agent-file-input]").setInputFiles({
    name: "after-upgrade.png",
    mimeType: "image/png",
    buffer: tinyPng,
  });
  await expect.poll(() => uploadCalls).toBe(1);
  await expect(agentPanel.locator(".cw-agent-attachment")).toHaveCount(1);
  await expect(note).toBeHidden();
});

test("when daemon is upgraded and only Pi workspace image lacks attachments, does not show a looping Restart to upgrade button", async ({ page }) => {
  await transport(page);
  const tinyPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "base64",
  );

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [
          { agent: "agy", version: "1.5.24", steer: false, interrupt: true, attachments: true },
          { agent: "claude", version: "2.1.332", steer: false, interrupt: true, attachments: true },
          { agent: "codex", version: "0.172.0", steer: true, interrupt: true, attachments: true },
          { agent: "pi", version: "1.7.0", steer: true, interrupt: true, attachments: false },
        ],
        sessions: [],
      },
    });
  });

  await openFixture(page);
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");

  // Select Pi Durable from the agent picker.
  await agentPanel.locator("[data-agent-menu-trigger]").click();
  await agentPanel.locator('[data-agent-menu-cat="agent"]').hover();
  await agentPanel.locator('[data-agent-menu-l2] button', { hasText: "Pi Durable" }).hover();
  await agentPanel.locator('[data-agent-menu-l2] [role="menuitemradio"]').first().click();

  await agentPanel.locator("[data-agent-file-input]").setInputFiles({
    name: "pi-old-disk.png",
    mimeType: "image/png",
    buffer: tinyPng,
  });

  const note = agentPanel.locator("[data-agent-note]");
  await expect(note).toBeVisible();
  await expect(note).toContainText("workspace image");
  await expect(note.locator("[data-agent-restart-upgrade]")).toHaveCount(0);
});

test("navigating to Sandbox root hydrates all live agent and terminal tabs and never drops them to New tab (#7073)", async ({ page }) => {
  const state = await transport(page);
  const driver1 = "11111111-1111-4111-8111-111111111111";
  const driver2 = "22222222-2222-4222-8222-222222222222";
  const agent1Id = `session-${driver1}`;
  const agent2Id = `session-${driver2}`;
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [],
        sessions: [
          { sessionId: agent1Id, driverId: driver1, launchGeneration: 1, name: "", state: "running", workingDir: "/workspace" },
          { sessionId: agent2Id, driverId: driver2, launchGeneration: 1, name: "Claude Code", state: "running", workingDir: "/workspace" },
        ],
      },
    });
  });
  await page.route(`**/_fragments/agents/${agent1Id}*`, async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        sessionId: agent1Id,
        driverId: driver1,
        launchGeneration: 1,
        messages: [{ id: "m1", text: "First prompt", state: "completed", result: "Agent one reply.", error: "" }],
      },
    });
  });
  await page.route(`**/_fragments/agents/${agent2Id}*`, async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        sessionId: agent2Id,
        driverId: driver2,
        launchGeneration: 1,
        messages: [{ id: "m2", text: "Second prompt", state: "completed", result: "Claude reply.", error: "" }],
      },
    });
  });
  for (const id of [agent1Id, agent2Id]) {
    await page.route(`**/_events/agents/${id}`, async (route) => {
      await route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
        body: ": heartbeat\n\n",
      });
    });
  }

  // Root Sandbox URL with live agent sessions and zero terminals hydrates all live agents and never falls back to New tab.
  await openFixture(page);
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Agent 1", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("tab", { name: "Claude Code", exact: true })).toBeVisible();
  await expect(page.locator("[data-agent-tab-panel]:not([hidden]) .cw-agent-prose")).toHaveText("Agent one reply.");

  await page.getByRole("tab", { name: "Claude Code", exact: true }).click();
  await expect(page.locator("[data-agent-tab-panel]:not([hidden]) .cw-agent-prose")).toHaveText("Claude reply.");

  // Reloading with both live terminals and live agents hydrates all of them into the top tab bar.
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await reloadFixture(page);
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Terminal 1", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Agent 1", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Claude Code", exact: true })).toBeVisible();

  // Navigating with ?open=agent:<id> keeps all live tabs and focuses the requested agent session.
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN!;
  await page.goto(`${origin}/reference/fixtures/terminal-tabs.html?open=agent:${agent2Id}`);
  await settleStartup(page);
  await expect(page.getByRole("tab", { name: "Terminal 1", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Agent 1", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Claude Code", exact: true })).toHaveAttribute("aria-selected", "true");
});

test("clicking the active Sandbox title in the sidebar preserves open session tabs without reloading (#7073)", { tag: "@mobile" }, async ({ page }) => {
  await transport(page);
  const driver1 = "33333333-3333-4333-8333-333333333333";
  const agent1Id = `session-${driver1}`;
  await page.route("**/reference/fixtures/terminal-tabs.html", async (route) => {
    const response = await route.fetch();
    const body = (await response.text())
      .replaceAll('data-rail-sandbox-id="00000000-0000-0000-0000-000000000001"', `data-rail-sandbox-id="${environment}"`)
      .replaceAll('data-rail-sandbox-name="quiet-mesa"', 'data-rail-sandbox-name="still-creek"')
      .replaceAll('href="#quiet-mesa"', `href="/fixture-org/${environment}/"`)
      .replaceAll(">quiet-mesa<", ">still-creek<");
    await route.fulfill({ response, body });
  });
  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [],
        sessions: [
          { sessionId: agent1Id, driverId: driver1, launchGeneration: 1, name: "", state: "running", workingDir: "/workspace" },
        ],
      },
    });
  });
  await page.route(`**/_fragments/agents/${agent1Id}*`, async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        sessionId: agent1Id,
        driverId: driver1,
        launchGeneration: 1,
        messages: [{ id: "m1", text: "Hello", state: "completed", result: "Still running.", error: "" }],
      },
    });
  });
  await page.route(`**/_events/agents/${agent1Id}`, async (route) => {
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: ": heartbeat\n\n",
    });
  });

  await openFixture(page);
  await expect(page.getByRole("tab", { name: "Agent 1", exact: true })).toHaveAttribute("aria-selected", "true");

  // Open an additional New agent draft tab with unsent text to verify neither live nor draft tabs vanish.
  await page.getByRole("button", { name: "New tab", exact: true }).click();
  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const draftInput = page.locator("[data-agent-tab-panel]:not([hidden]) [data-agent-input]");
  await draftInput.fill("Keep this draft alive");

  await page.evaluate(() => { (window as unknown as { __cwNoReload?: boolean }).__cwNoReload = true; });

  const isMobile = (page.viewportSize()?.width ?? 1440) < 640;
  if (isMobile) {
    await page.getByRole("button", { name: "Toggle sidebar" }).click();
    await page.locator(`.cw-mobile-drawer .cw-rail-item[data-rail-sandbox-id="${environment}"] .cw-rail-row`).click();
    await expect(page.locator("[data-dashboard-app]")).toHaveAttribute("data-mobile-open", "false");
  } else {
    await page.locator(`.cw-sidebar-slot .cw-rail-item[data-rail-sandbox-id="${environment}"] .cw-rail-row`).click();
  }

  expect(await page.evaluate(() => (window as unknown as { __cwNoReload?: boolean }).__cwNoReload)).toBe(true);
  await expect(page.getByRole("tab", { name: "New tab", exact: true })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Agent 1", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "New agent", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(draftInput).toHaveValue("Keep this draft alive");
});

test("Agent Chat turn displays animated working '...' dots in the left sidebar and clears them on turn_end (#7076)", async ({ page }) => {
  await transport(page);
  const driverId = "66666666-6666-4666-8666-666666666666";
  const agentSessionId = `session-${driverId}`;
  const msg1Id = "77777777-7777-4777-8777-777777777777";
  const msg2Id = "88888888-8888-4888-8888-888888888888";
  let releaseFirstSse: (() => void) | null = null;
  let releaseFollowUpControl: (() => void) | null = null;
  let sseCalls = 0;

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({ json: { accountId: "account-a", supportedAgents: [], sessions: [] } });
  });
  await page.route("**/_fragments/sidebar-sessions", async (route) => {
    await route.fulfill({
      json: { accountId: "account-a", environmentId: environment, active: true, sessions: [] },
    });
  });
  await page.route("**/_actions/agents/launch", async (route) => {
    await route.fulfill({
      json: {
        requestId: msg1Id,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msg1Id,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route("**/_actions/agents/control", async (route) => {
    await new Promise<void>((resolve) => { releaseFollowUpControl = resolve; });
    await route.fulfill({
      json: {
        requestId: msg2Id,
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        messageId: msg2Id,
        phase: "completed",
        state: "running",
        reason: "",
      },
    });
  });
  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    sseCalls += 1;
    if (sseCalls === 1) {
      await new Promise<void>((resolve) => { releaseFirstSse = resolve; });
      const sse = [
        `id: 1\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msg1Id })}\n\n`,
        `id: 2\nevent: tool_start\ndata: ${JSON.stringify({ v: 1, t: "tool_start", msg: msg1Id, id: "call-1", kind: "run", label: "Running tests" })}\n\n`,
        `id: 3\nevent: tool_end\ndata: ${JSON.stringify({ v: 1, t: "tool_end", msg: msg1Id, id: "call-1", ok: true, summary: "Running tests" })}\n\n`,
        `id: 4\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msg1Id, text: "All checks pass." })}\n\n`,
        `id: 5\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msg1Id, state: "completed" })}\n\n`,
      ].join("");
      await route.fulfill({
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
        body: sse,
      });
      return;
    }
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: ": heartbeat\n\n",
    });
  });

  await openFixture(page);

  // Mount the matching production sidebar-sessions container for this Sandbox
  // in the desktop sidebar so dashboard.js renders nested session pills.
  await page.evaluate((envId) => {
    const section = document.querySelector<HTMLElement>(".cw-sidebar-slot .cw-console-sandboxes");
    if (section) section.dataset.railSlug = "fixture-org";
    const list = document.querySelector<HTMLElement>(".cw-sidebar-slot .cw-rail-list");
    if (!list) return;
    const li = document.createElement("li");
    li.className = "cw-rail-item";
    li.dataset.railSandboxId = envId;
    li.dataset.railSandboxName = "Fixture Sandbox";
    li.dataset.railSandboxState = "running";
    li.dataset.railSandboxSuspended = "false";
    li.dataset.railSandboxHibernated = "false";
    li.dataset.railSandboxDeleting = "false";
    li.dataset.railExpanded = "true";
    const ul = document.createElement("ul");
    ul.className = "cw-rail-sessions";
    ul.dataset.railSessions = "";
    ul.hidden = true;
    li.append(ul);
    list.prepend(li);
  }, environment);

  await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="agent"]').click();
  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  await agentPanel.locator("[data-agent-input]").fill("Check sidebar status");
  await agentPanel.locator("[data-agent-send]").click();

  // While the launched Agent Chat turn is working, the left sidebar session pill
  // immediately renders data-session-state="working" and animated '...' dots.
  const sidebarSession = page.locator(`.cw-sidebar-slot .cw-rail-session[data-session-id="${agentSessionId}"]`);
  await expect(sidebarSession).toBeVisible();
  await expect(sidebarSession).toHaveAttribute("data-session-state", "working");
  await expect(sidebarSession.locator(".cw-rail-working-dots")).toBeVisible();
  await expect(sidebarSession.locator(".cw-rail-working-dots > span")).toHaveCount(3);
  await expect.poll(() => releaseFirstSse !== null).toBe(true);

  // When SSE emits turn_end, the working dots clear cleanly without refresh.
  releaseFirstSse!();
  await expect(agentPanel.locator(".cw-agent-prose")).toContainText("All checks pass.");
  await expect(sidebarSession).toHaveAttribute("data-session-state", "idle");
  await expect(sidebarSession.locator(".cw-rail-working-dots")).toHaveCount(0);

  // Sending a follow-up prompt immediately restores the working '...' indicator
  // even before the control POST finishes.
  await agentPanel.locator("[data-agent-input]").fill("Run a follow-up check");
  await agentPanel.locator("[data-agent-send]").click();
  await expect(sidebarSession).toHaveAttribute("data-session-state", "working");
  await expect(sidebarSession.locator(".cw-rail-working-dots")).toBeVisible();
  await expect.poll(() => releaseFollowUpControl !== null).toBe(true);
  releaseFollowUpControl!();
});

test("Reopening an Agent Chat session via deep link restores all user text messages and image attachments (#7077)", async ({ page }) => {
  await transport(page);
  const tinyPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "base64",
  );
  const driverId = "12121212-1212-4121-8121-121212121212";
  const agentSessionId = `session-${driverId}`;
  const msg1 = "13131313-1313-4131-8131-131313131313";
  const msg2 = "14141414-1414-4141-8141-141414141414";
  const msg3 = "15151515-1515-4151-8151-151515151515";
  const msgInterrupt = "16161616-1616-4161-8161-161616161616";
  const msgCancel = "17171717-1717-4171-8171-171717171717";
  const att1Id = "18181818-1818-4181-8181-181818181818";
  const att2Id = "19191919-1919-4191-8191-191919191919";
  const attDir = "/home/codewire/.cache/codewire/agent-attachments";
  const previewRequests: string[] = [];

  await page.route("**/_fragments/agents", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        supportedAgents: [
          { agent: "claude", version: "2.1.332", steer: false, interrupt: true, attachments: true },
        ],
        sessions: [
          {
            sessionId: agentSessionId,
            driverId,
            launchGeneration: 1,
            name: "",
            state: "running",
            workingDir: "/workspace",
          },
        ],
      },
    });
  });

  await page.route(`**/_fragments/agents/${agentSessionId}*`, async (route) => {
    await route.fulfill({
      json: {
        sessionId: agentSessionId,
        driverId,
        launchGeneration: 1,
        current: {
          config: { agent: "claude", model: "claude-sonnet-5-5" },
        },
        messages: [
          {
            id: msg1,
            action: "prompt",
            text: "",
            attachments: [
              { path: `${attDir}/${att1Id}.png`, media_type: "image/png", name: "first.png" },
            ],
            state: "completed",
            result: "I see the first screenshot.",
            error: null,
          },
          {
            id: msg2,
            action: "message",
            text: "Compare this second shot",
            attachments: [
              { path: `${attDir}/${att2Id}.png`, media_type: "image/png", name: "second.png" },
            ],
            state: "completed",
            result: "Both screenshots match.",
            error: null,
          },
          // Defense-in-depth: wrapped daemon envelope shape still hydrates cleanly.
          {
            record: {
              id: msg3,
              action: "message",
              text: "Thanks, ship it",
              state: "completed",
              result: "Shipped!",
              error: null,
            },
            session: { session_id: agentSessionId, state: "running" },
          },
          // Non-conversational control records must not render as bubbles or empty turns.
          {
            id: msgInterrupt,
            action: "interrupt",
            text: "",
            state: "completed",
            result: null,
            error: null,
          },
          {
            id: msgCancel,
            action: "cancel_queued",
            text: "99999999-9999-4999-8999-999999999999",
            state: "completed",
            result: null,
            error: null,
          },
        ],
      },
    });
  });

  await page.route("**/_fragments/agents/attachments/*", async (route) => {
    const filename = new URL(route.request().url()).pathname.split("/").pop() || "";
    previewRequests.push(filename);
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "image/png", "Cache-Control": "no-store" },
      body: tinyPng,
    });
  });

  await page.route(`**/_events/agents/${agentSessionId}`, async (route) => {
    const sse = [
      `id: 10\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msg1 })}\n\n`,
      `id: 20\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msg1, text: "I see the first screenshot." })}\n\n`,
      `id: 30\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msg1, state: "completed" })}\n\n`,
      `id: 40\nevent: turn_start\ndata: ${JSON.stringify({ v: 1, t: "turn_start", msg: msg2 })}\n\n`,
      `id: 50\nevent: delta\ndata: ${JSON.stringify({ v: 1, t: "delta", msg: msg2, text: "Both screenshots match." })}\n\n`,
      `id: 60\nevent: turn_end\ndata: ${JSON.stringify({ v: 1, t: "turn_end", msg: msg2, state: "completed" })}\n\n`,
    ].join("");
    await route.fulfill({
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store" },
      body: sse,
    });
  });

  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/terminal-tabs.html?open=agent:${agentSessionId}`);
  await settleStartup(page);

  const agentPanel = page.locator("[data-agent-tab-panel]:not([hidden])");
  const userBubbles = agentPanel.locator(".cw-agent-turn-user");
  const assistantTurns = agentPanel.locator(".cw-agent-turn-assistant");

  await expect(userBubbles).toHaveCount(3);
  await expect(userBubbles.nth(0).locator(".cw-agent-turn-user-image")).toHaveAttribute(
    "src",
    new RegExp(`/_fragments/agents/attachments/${att1Id}\\.png$`),
  );
  await expect(userBubbles.nth(1).locator(".cw-agent-turn-user-image")).toHaveAttribute(
    "src",
    new RegExp(`/_fragments/agents/attachments/${att2Id}\\.png$`),
  );
  await expect(userBubbles.nth(1)).toContainText("Compare this second shot");
  await expect(userBubbles.nth(2)).toHaveText("Thanks, ship it");
  await expect(agentPanel).not.toContainText("99999999-9999-4999-8999-999999999999");

  await expect(assistantTurns).toHaveCount(3);
  await expect(assistantTurns.nth(0).locator(".cw-agent-prose")).toHaveText("I see the first screenshot.");
  await expect(assistantTurns.nth(1).locator(".cw-agent-prose")).toHaveText("Both screenshots match.");
  await expect(assistantTurns.nth(2).locator(".cw-agent-prose")).toHaveText("Shipped!");
  await expect.poll(() => previewRequests.includes(`${att1Id}.png`) && previewRequests.includes(`${att2Id}.png`)).toBe(true);
});

test("tab pills keep concentric padding, align first tab icon and CPU with the back-arrow left rail, and space footer metrics uniformly on one line with TTL", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: width > 1024 ? 900 : 844 });
    await page.goto(`${origin}/reference/fixtures/sandbox-metrics.html`);
    const bar = page.locator(".cw-workspace-statusbar");
    await expect(bar.locator("[data-metrics-strip]")).toBeVisible();
    await expect(bar.locator("[data-workspace-specs]")).toBeVisible();
    await expect(bar.locator("[data-sandbox-region]")).toHaveText("EU-WEST");
    await expect(bar.locator("[data-sandbox-resources]")).toHaveText("2 vCPU · 4 GiB · 20 GiB");
    await expect(bar.locator("[data-sandbox-latency]")).toHaveText("· 24 ms");
    await expect(bar).toContainText("TTL");
    await expect(bar).not.toContainText("Auto-delete");
    await expect(bar).not.toContainText("Time to live");
    await expect(bar.locator(".cw-workspace-fact-id")).toHaveCount(0);
    await expect(bar).not.toContainText("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");

    // Even with a healthy Connected live region present in the DOM, CPU leads the status bar on the left rail.
    const connBox = await bar.locator(".cw-terminal-connection").boundingBox();
    expect(connBox!.width, `${width}: healthy Connected stays visually collapsed`).toBeLessThanOrEqual(1);

    await expectOnAnchorLines(page, `workspace left rail at ${width}`, ".cw-workspace", "var(--cw-workspace-gutter)", [
      { selector: ".cw-terminal-back > .cw-icon", at: "start" },
      { selector: ".cw-terminal-tab-item .cw-terminal-tab > .cw-icon", at: "start" },
      { selector: ".cw-metrics-strip [data-metric-item='cpu']", at: "start" },
    ]);

    const geometry = await page.evaluate(() => {
      const pill = document.querySelector(".cw-terminal-tab-item")!;
      const pillStyle = getComputedStyle(pill);
      const pillRect = pill.getBoundingClientRect();
      const tabIcon = pill.querySelector(".cw-terminal-tab > .cw-icon")!.getBoundingClientRect();
      const tabClose = pill.querySelector(".cw-terminal-tab-close")!.getBoundingClientRect();
      const backIcon = document.querySelector(".cw-terminal-back > .cw-icon")!.getBoundingClientRect();

      const strip = document.querySelector(".cw-metrics-strip")!;
      const stripStyle = getComputedStyle(strip);
      const barRect = document.querySelector(".cw-workspace-statusbar")!.getBoundingClientRect();
      const visible = (el: Element | null) => el && el.getClientRects().length > 0 ? el.getBoundingClientRect() : null;
      const items = [
        visible(document.querySelector("[data-metric-item='cpu']")),
        visible(document.querySelector("[data-metric-item='memory']")),
        visible(document.querySelector("[data-metric-item='disk']")),
        visible(document.querySelector("[data-metric-item='network']")),
        ...[...document.querySelectorAll(".cw-workspace-facts > div")].map(visible),
      ].filter((r): r is DOMRect => r !== null);

      const sameRowGaps: number[] = [];
      for (let i = 1; i < items.length; i += 1) {
        if (Math.abs(items[i].top - items[i - 1].top) <= 2) {
          sameRowGaps.push(items[i].left - items[i - 1].right);
        }
      }
      const tops = [
        ...items.map((r) => r.top),
        ...[visible(document.querySelector(".cw-workspace-statusbar [data-workspace-specs]"))].filter((r): r is DOMRect => r !== null).map((r) => r.top),
      ];

      return {
        padTop: parseFloat(pillStyle.paddingTop),
        padRight: parseFloat(pillStyle.paddingRight),
        padBottom: parseFloat(pillStyle.paddingBottom),
        padLeft: parseFloat(pillStyle.paddingLeft),
        iconInsetTop: tabIcon.top - pillRect.top,
        iconInsetBottom: pillRect.bottom - tabIcon.bottom,
        iconInsetLeft: tabIcon.left - pillRect.left,
        closeInsetTop: tabClose.top - pillRect.top,
        closeInsetBottom: pillRect.bottom - tabClose.bottom,
        closeInsetRight: pillRect.right - tabClose.right,
        backArrowLeft: backIcon.left,
        backArrowCenterX: backIcon.left + backIcon.width / 2,
        firstTabIconLeft: tabIcon.left,
        firstTabIconCenterX: tabIcon.left + tabIcon.width / 2,
        cpuLeft: items[0].left,
        stripPadLeft: parseFloat(stripStyle.paddingLeft),
        stripPadRight: parseFloat(stripStyle.paddingRight),
        barHeight: barRect.height,
        topSpread: Math.max(...tops) - Math.min(...tops),
        sameRowGaps,
        overflowX: document.documentElement.scrollWidth - innerWidth,
      };
    });

    // (a) Concentric equal padding on all 4 sides of the tab pill and around its leading icon & close button.
    expect(Math.abs(geometry.padLeft - geometry.padTop), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.padRight - geometry.padTop), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.padBottom - geometry.padTop), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.iconInsetLeft - geometry.iconInsetTop), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.iconInsetBottom - geometry.iconInsetTop), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.closeInsetRight - geometry.closeInsetTop), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.closeInsetBottom - geometry.closeInsetTop), `${width}`).toBeLessThanOrEqual(1);

    // (b) Back arrow and first tab icon share one vertical centre line, and align flush with CPU on the workspace gutter.
    expect(Math.abs(geometry.backArrowCenterX - geometry.firstTabIconCenterX), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.backArrowLeft - geometry.firstTabIconLeft), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.firstTabIconLeft - geometry.cpuLeft), `${width}`).toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.backArrowLeft - geometry.cpuLeft), `${width}`).toBeLessThanOrEqual(1);

    // (c) Zero extra horizontal padding on metrics strip, single line on desktop, and uniform horizontal gaps.
    expect(geometry.stripPadLeft, `${width}`).toBe(0);
    expect(geometry.stripPadRight, `${width}`).toBe(0);
    if (width > 1024) {
      expect(geometry.topSpread, "all footer metrics and facts sit on one line").toBeLessThanOrEqual(2);
      expect(geometry.barHeight, "single-line footer bar height").toBeLessThan(36);
    }
    expect(geometry.sameRowGaps.length, `${width}`).toBeGreaterThanOrEqual(width > 1024 ? 5 : 3);
    const minGap = Math.min(...geometry.sameRowGaps);
    const maxGap = Math.max(...geometry.sameRowGaps);
    expect(maxGap - minGap, `${width}: gaps=${JSON.stringify(geometry.sameRowGaps)}`).toBeLessThanOrEqual(1);
    expect(geometry.overflowX, `${width}`).toBeLessThanOrEqual(0);
  }
});

test("the bottom status bar shows compact resources, region and live RTT latency synced with the Info popover (#8000)", async ({ page }) => {
  await page.clock.pauseAt(new Date("2026-12-02T22:00:00Z"));
  const state = await transport(page);
  state.sessions = [{ sessionId: sessionId(1), state: "running" }];
  await openFixture(page);
  await expect.poll(() => state.connections.length).toBe(1);
  const conn = state.connections[0];
  const bar = page.locator(".cw-workspace-statusbar");
  const barSpecs = bar.locator("[data-workspace-specs]");
  const barRegion = bar.locator("[data-sandbox-region]");
  const barResources = bar.locator("[data-sandbox-resources]");
  const barLatency = bar.locator("[data-sandbox-latency]");
  const infoLatency = page.locator("#sandbox-details-card [data-sandbox-latency]");

  await expect(barSpecs).toBeVisible();
  await expect(barRegion).toHaveText("EU-WEST");
  await expect(barResources).toHaveText("1 vCPU · 2 GiB · 10 GiB");
  await expect(barLatency).toBeHidden();
  await expect(infoLatency).toBeHidden();

  const waitForPing = async (id: number) => {
    await expect.poll(() => conn.frames.some((frame) => frame.type === "ping" && frame.id === id)).toBe(true);
  };

  // Good RTT (< 100 ms) updates both bottom status bar and Info popover.
  await waitForPing(1);
  await page.clock.runFor(20);
  conn.route.send(JSON.stringify({ type: "pong", id: 1 }));
  await expect(barLatency).toBeVisible();
  await expect(barLatency).toHaveText("· 20 ms");
  await expect(barLatency).toHaveAttribute("data-tone", "good");
  await expect(barLatency).toHaveAttribute("aria-label", "Latency 20 milliseconds");
  await expect(infoLatency).toHaveText("· 20 ms");
  await expect(infoLatency).toHaveAttribute("data-tone", "good");

  // Desktop and mobile responsive checks: specs + live latency stay visible without horizontal overflow or crowding the terminal.
  for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    await expect(barSpecs).toBeVisible();
    await expect(barRegion).toBeVisible();
    await expect(barResources).toBeVisible();
    await expect(barLatency).toBeVisible();
    expect((await page.locator("[data-terminal-root]").boundingBox())!.height, `${viewport.width}`).toBeGreaterThanOrEqual(180);
    const overflowX = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    expect(overflowX, `${viewport.width}`).toBeLessThanOrEqual(0);
  }
  await page.setViewportSize({ width: 1440, height: 900 });

  // Opening the Info popover shows the matching live latency readout.
  await page.locator("[data-sandbox-info-trigger]").click();
  await expect(infoLatency).toBeVisible();
  await expect(infoLatency).toHaveText("· 20 ms");
  await page.keyboard.press("Escape");

  // Warning RTT (100..249 ms)
  await page.clock.runFor(2980);
  await waitForPing(2);
  await page.clock.runFor(140);
  conn.route.send(JSON.stringify({ type: "pong", id: 2 }));
  await expect(barLatency).toHaveAttribute("data-tone", "warning");
  await expect(barLatency).toHaveText("· 140 ms");
  await expect(barLatency).toHaveAttribute("aria-label", "Latency 140 milliseconds");
  expect(await barLatency.evaluate((el) => getComputedStyle(el).color)).toBe(await tokenColor(page, "--warning"));
  await expect(infoLatency).toHaveText("· 140 ms");
  await expect(infoLatency).toHaveAttribute("data-tone", "warning");

  // Danger RTT (>= 250 ms)
  await page.clock.runFor(2860);
  await waitForPing(3);
  await page.clock.runFor(280);
  conn.route.send(JSON.stringify({ type: "pong", id: 3 }));
  await expect(barLatency).toHaveAttribute("data-tone", "danger");
  await expect(barLatency).toHaveText("· 280 ms");
  await expect(barLatency).toHaveAttribute("aria-label", "Latency 280 milliseconds");
  expect(await barLatency.evaluate((el) => getComputedStyle(el).color)).toBe(await tokenColor(page, "--destructive"));
  await expect(infoLatency).toHaveText("· 280 ms");
  await expect(infoLatency).toHaveAttribute("data-tone", "danger");

  // Transport disconnect clears and hides both latency readouts.
  conn.route.close({ code: 1011, reason: "upstream restarted" });
  await expect(barLatency).toBeHidden();
  await expect(infoLatency).toBeHidden();
});

test("metrics popover puts 15m/1h/6h top-left, diagonal expand arrows top-right, omits bottom row, and aligns all four chart baselines", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: width > 1024 ? 900 : 844 });
    await page.goto(`${origin}/reference/fixtures/sandbox-metrics.html`);
    await page.locator("[data-metrics-strip]").click();

    const popover = page.locator("#sandbox-metrics-card");
    await expect(popover).toBeVisible();
    await expect(popover.locator(".cw-metrics-title")).toHaveCount(0);
    await expect(popover.locator(".cw-metrics-popover-foot")).toHaveCount(0);
    const ranges = popover.locator(".cw-metrics-ranges");
    const expandBtn = popover.getByRole("button", { name: "Expand usage window", exact: true });
    await expect(ranges).toBeVisible();
    await expect(expandBtn).toBeVisible();
    await expect(expandBtn.locator("svg use")).toHaveAttribute("href", /#icon-expand$/);

    const headLayout = await page.evaluate(() => {
      const r = document.querySelector("#sandbox-metrics-card .cw-metrics-ranges")!.getBoundingClientRect();
      const e = document.querySelector("#sandbox-metrics-card .cw-metrics-expand")!.getBoundingClientRect();
      return {
        rangesLeft: r.left,
        rangesRight: r.right,
        expandLeft: e.left,
        centerDeltaY: Math.abs((r.top + r.height / 2) - (e.top + e.height / 2)),
      };
    });
    expect(headLayout.expandLeft, `${width}: expand arrows sit in upper-right`).toBeGreaterThan(headLayout.rangesRight);
    expect(headLayout.centerDeltaY, `${width}: ranges and expand share header midline`).toBeLessThanOrEqual(1);

    const measureCards = (rootSelector: string) =>
      page.evaluate((selector) => {
        const cards = [...document.querySelectorAll(`${selector} [data-metric-card]`)];
        return cards.map((card) => {
          const cardRect = card.getBoundingClientRect();
          const headRect = card.querySelector(".cw-metric-card-head")!.getBoundingClientRect();
          const svgRect = card.querySelector("svg[data-metric-chart]")!.getBoundingClientRect();
          const footRect = card.querySelector(".cw-metric-card-foot")!.getBoundingClientRect();
          const baseline = card.querySelector("[data-metric-chart-baseline]");
          const baseRect = baseline ? baseline.getBoundingClientRect() : null;
          return {
            metric: (card as HTMLElement).dataset.metricCard,
            cardH: cardRect.height,
            headH: headRect.height,
            footH: footRect.height,
            svgBottom: svgRect.bottom,
            footTop: footRect.top,
            hasBaseline: Boolean(baseline),
            baselineY: baseRect ? baseRect.top : null,
            baselineFromBottom: baseRect ? cardRect.bottom - baseRect.top : null,
          };
        });
      }, rootSelector);

    await expect.poll(async () => (await measureCards("#sandbox-metrics-card")).every((c) => c.hasBaseline)).toBe(true);
    const popCards = await measureCards("#sandbox-metrics-card");
    expect(popCards).toHaveLength(4);
    for (const card of popCards) {
      expect(card.hasBaseline, `${width} ${card.metric}`).toBe(true);
      expect(card.footTop, `${width} ${card.metric} footer below chart`).toBeGreaterThanOrEqual(card.svgBottom - 0.5);
    }
    const popOffsets = popCards.map((c) => c.baselineFromBottom!);
    expect(Math.max(...popOffsets) - Math.min(...popOffsets), `${width} popover offsets`).toBeLessThanOrEqual(1);
    const popHeights = popCards.map((c) => c.cardH);
    expect(Math.max(...popHeights) - Math.min(...popHeights), `${width} popover card heights`).toBeLessThanOrEqual(1);
    if (width > 1024) {
      expect(Math.abs(popCards[0].baselineY! - popCards[1].baselineY!), "CPU === Memory baseline Y").toBeLessThanOrEqual(1);
      expect(Math.abs(popCards[2].baselineY! - popCards[3].baselineY!), "Disk === Network baseline Y").toBeLessThanOrEqual(1);

      // Clicking the upper-right expand arrows opens the floating usage window with aligned baselines too.
      await expandBtn.click();
      const floatWin = page.locator("[data-metrics-float]");
      await expect(floatWin).toBeVisible();
      await expect.poll(async () => (await measureCards("[data-metrics-float]")).every((c) => c.hasBaseline)).toBe(true);
      const floatCards = await measureCards("[data-metrics-float]");
      expect(floatCards).toHaveLength(4);
      for (const card of floatCards) {
        expect(card.footTop, `float ${card.metric} footer below chart`).toBeGreaterThanOrEqual(card.svgBottom - 0.5);
      }
      const floatOffsets = floatCards.map((c) => c.baselineFromBottom!);
      expect(Math.max(...floatOffsets) - Math.min(...floatOffsets), "float offsets").toBeLessThanOrEqual(1);
      expect(Math.abs(floatCards[0].baselineY! - floatCards[1].baselineY!), "float CPU === Memory baseline Y").toBeLessThanOrEqual(1);
      expect(Math.abs(floatCards[2].baselineY! - floatCards[3].baselineY!), "float Disk === Network baseline Y").toBeLessThanOrEqual(1);
    }
  }
});

// #5115 (`mesh-sandbox-network`): the Mesh Network line in Sandbox details shows
// attached, joining, every failure reason, revoked, and detached states, and
// updates in place from `codewire:live:sandbox` with zero polling.
test("Sandbox details Mesh Network line updates live across attachment states without reload", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const state = await transport(page);
  state.meshNetwork = "team · attached";

  await page.goto(`${origin}/reference/fixtures/terminal-tabs.html`);
  await settleStartup(page);

  const meshLines = page.locator("[data-sandbox-mesh-network]");
  await expect(meshLines).toHaveCount(1);
  await expect(meshLines).toHaveText(["team · attached"]);

  const readsBefore = state.readinessReads;
  await page.waitForTimeout(300);
  expect(state.readinessReads).toBe(readsBefore);

  const states = [
    "team · joining",
    "team · not joined: Mesh is unreachable; it retries",
    "team · not joined: the network does not exist",
    "team · not joined: its creator is not a member of the network",
    "team · not joined: another node in the network has its name",
    "team · not joined: Mesh refused it",
    "team · revoked by a network owner",
  ];
  for (const label of states) {
    state.meshNetwork = label;
    await page.evaluate((envId) => {
      document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: envId } }));
    }, environment);
    await expect(meshLines).toHaveText([label]);
  }

  state.meshNetwork = null;
  await page.evaluate((envId) => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: envId } }));
  }, environment);
  await expect(meshLines).toHaveText([
    "Not on a Mesh Network · Mesh Networks",
  ]);
  await page.locator(".cw-workspace-title h1 > button.cw-workspace-title-trigger").click();
  const cardLink = page.locator("#sandbox-details-card [data-sandbox-mesh-network]").getByRole("link", { name: "Mesh Networks", exact: true });
  await expect(cardLink).toBeVisible();
  await expect(cardLink).toHaveAttribute("href", "/docs/agents/mesh");
  await page.keyboard.press("Escape");

  await page.locator("[data-sandbox-info-trigger]").click();
  await expect(cardLink).toBeVisible();
  await expect(cardLink).toHaveAttribute("href", "/docs/agents/mesh");
});

test("More actions Edit stays enabled after readiness settles and hides when actionsAllowed is false", async ({ page }) => {
  const state = await transport(page);
  await openFixture(page);
  await settleReadiness(page);

  const editItem = await sandboxAction(page, "Edit");
  await expect(editItem).toBeVisible();
  await expect(editItem).toBeEnabled();
  await editItem.click();
  await expect(page.locator("#sandbox-ports")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("#sandbox-ports")).toBeHidden();

  state.detail = {
    state: "running",
    desiredState: "started",
    tone: "success",
    lastEvent: "just now",
    resources: "1 vCPU · 2 GiB · 10 GiB",
    cpuMillicores: 1000,
    memoryMib: 2048,
    diskGib: 10,
    startEligible: false,
    stopEligible: false,
    deleteEligible: true,
    deletionState: "unscheduled",
    shutdownAt: null,
    actionsAllowed: false,
    pending: false,
  };
  await sandboxChanged(page);
  await expect(await sandboxAction(page, "Edit")).toBeHidden();
});

test("speculative local echo predicts under high latency, reconciles on echo, and suppresses passwords and alt-screen (#8025)", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await openFixture(page);
  await automaticTerminal(page, state);
  await expect.poll(() => state.connections[0]?.frames.length || 0).toBeGreaterThan(0);

  // Render an initial shell prompt and wait for it to settle.
  let offset = 0n;
  offset = output(state.connections[0], "$ ", offset);
  await expect(page.getByRole("tabpanel")).toContainText("$ ");

  await page.clock.pauseAt(new Date(Date.now() + 1000));
  const input = page.getByRole("textbox", { name: "Terminal input" });
  await input.focus();

  const overlay = page.locator(".cw-local-echo-overlay");

  // First printable character on a fresh epoch is sent unpredicted (password-safe probe).
  await page.keyboard.insertText("l");
  await expect(overlay).toBeHidden();
  await page.clock.runFor(90);
  // Server echoes the probe after 90ms -> advance clock so xterm's rAF write
  // callback commits the echo, confirms the epoch, and engages local echo (>= 50ms SRTT).
  offset = output(state.connections[0], "l", offset);
  await page.clock.runFor(20);
  await expect(page.getByRole("tabpanel")).toContainText("$ l");

  // Next characters appear immediately in the non-mutating overlay before any server echo.
  await page.keyboard.insertText("s");
  await expect(overlay).toBeVisible();
  await expect(overlay.locator(".cw-local-echo-text")).toHaveText("s");

  // Once the server echoes "s", the overlay reconciles and hides cleanly.
  offset = output(state.connections[0], "s", offset);
  await page.clock.runFor(20);
  await expect(overlay).toBeHidden();
  await expect(page.getByRole("tabpanel")).toContainText("$ ls");

  // Pressing Enter bumps the epoch; subsequent un-echoed typing (password prompt) stays hidden.
  await page.keyboard.insertText("\r");
  offset = output(state.connections[0], "\r\nPassword: ", offset);
  await page.clock.runFor(20);
  await expect(page.getByRole("tabpanel")).toContainText("Password:");
  for (const ch of "secret") await page.keyboard.insertText(ch);
  await expect(overlay).toBeHidden();

  // Entering alternate screen (e.g. vim/tmux) suppresses prediction even if characters echo.
  offset = output(state.connections[0], "\x1b[?1049h", offset);
  await page.clock.runFor(20);
  await page.keyboard.insertText("i");
  await expect(overlay).toBeHidden();
  offset = output(state.connections[0], "\x1b[?1049l", offset);
  await page.clock.runFor(20);
});
