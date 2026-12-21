import { readFileSync } from "node:fs";
import { expectCreateDraftSaved } from "./helpers/create-draft";
import { artifactScreenshot, expect, pauseClock, test, type Page } from "./helpers/fixture-test";

const HTMX_SCRIPT = readFileSync(
  new URL("../../../crates/codewire-dashboard-web/assets/htmx-2.0.10.min.js", import.meta.url),
  "utf8",
);

// The Sandbox rail is rendered in the desktop sidebar and again in the mobile
// drawer. Only the copy on screen refreshes (#3395), and only when the live
// stream says a Sandbox changed or asks for a resync, coalesced over a second
// (#4762). Each refresh is the `sandbox-rail-refresh` event htmx answers with
// one request.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });

async function openRails(page: Page, viewport: { width: number; height: number }, loading: boolean) {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize(viewport);
  await page.addInitScript((loading) => {
    const refreshes: string[] = [];
    Object.assign(window, { railRefreshes: refreshes });
    document.addEventListener("sandbox-rail-refresh", (event) => {
      const rail = event.target as Element;
      refreshes.push(rail.closest(".cw-mobile-drawer") ? "drawer" : rail.closest(".cw-sidebar-slot") ? "sidebar" : "other");
    }, true);
    // An organization page renders its rail loading; the fixture renders it
    // filled. This runs before dashboard.js reads the rails.
    if (loading) {
      document.addEventListener("DOMContentLoaded", () => {
        document.querySelectorAll<HTMLElement>("[data-sandbox-rail]").forEach((rail) => {
          rail.dataset.railLoading = "true";
        });
      });
    }
  }, loading);
  await page.clock.install();
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  await expect(page.locator("[data-sandbox-rail]")).toHaveCount(2);
}

const refreshes = (page: Page) =>
  page.evaluate(() => (window as unknown as { railRefreshes: string[] }).railRefreshes.slice());

const live = (page: Page, kind: "sandbox" | "resync") =>
  page.evaluate((kind) => document.body.dispatchEvent(new CustomEvent(`codewire:live:${kind}`, {
    detail: kind === "sandbox" ? { organization: "org_fixture", environment: "00000000-0000-0000-0000-000000000001" } : {},
  })), kind);

test("a loading rail refreshes once, then only when a Sandbox changes", async ({ page }) => {
  await openRails(page, { width: 1440, height: 900 }, true);
  await expect.poll(() => refreshes(page)).toEqual(["sidebar"]);
  // No timer: a minute passes without a request.
  await page.clock.runFor(60_000);
  expect(await refreshes(page)).toEqual(["sidebar"]);
  // A change refreshes at once. Changes within the next second ride on one
  // refresh a second after it, so the rail still ends on the last of them.
  await pauseClock(page);
  await live(page, "sandbox");
  await expect.poll(() => refreshes(page)).toEqual(["sidebar", "sidebar"]);
  await live(page, "sandbox");
  await live(page, "sandbox");
  await page.clock.runFor(900);
  expect(await refreshes(page)).toEqual(["sidebar", "sidebar"]);
  await page.clock.runFor(100);
  await expect.poll(() => refreshes(page)).toEqual(["sidebar", "sidebar", "sidebar"]);
  await page.clock.runFor(60_000);
  expect(await refreshes(page)).toEqual(["sidebar", "sidebar", "sidebar"]);
});

test("through a long change the rail refreshes about once a second and ends after its last change (#4762)", async ({ page }) => {
  await openRails(page, { width: 1440, height: 900 }, false);
  await pauseClock(page);
  // A change every 300 ms for three seconds, as a Sandbox's start sends.
  for (let i = 0; i < 10; i += 1) {
    await live(page, "sandbox");
    if (i === 0) expect(await refreshes(page)).toEqual(["sidebar"]);
    await page.clock.runFor(300);
  }
  // At once, then at 1, 2 and 3 s: the last covers the change at 2.7 s.
  expect(await refreshes(page)).toHaveLength(4);
  await page.clock.runFor(60_000);
  expect(await refreshes(page)).toHaveLength(4);
});

test("a rendered rail makes no request until the stream asks", async ({ page }) => {
  await openRails(page, { width: 1440, height: 900 }, false);
  await page.clock.runFor(60_000);
  expect(await refreshes(page)).toEqual([]);
  await live(page, "resync");
  await page.clock.runFor(1_000);
  await expect.poll(() => refreshes(page)).toEqual(["sidebar"]);
});

test("on a phone only the open drawer's rail refreshes", async ({ page }) => {
  await openRails(page, { width: 390, height: 844 }, true);
  await page.clock.runFor(10_000);
  expect(await refreshes(page)).toEqual([]);
  await page.getByRole("button", { name: "Toggle sidebar" }).click();
  await expect.poll(() => refreshes(page)).toEqual(["drawer"]);
  // The overlay shows beside the drawer; click the part the drawer leaves uncovered.
  await page.locator(".cw-mobile-overlay").click({ position: { x: 385, y: 400 } });
  await expect(page.locator(".cw-mobile-drawer")).toBeHidden();
  // A change while the drawer is closed refreshes nothing now, and the
  // drawer catches up when it opens.
  await live(page, "sandbox");
  await page.clock.runFor(1_000);
  expect(await refreshes(page)).toEqual(["drawer"]);
  await page.getByRole("button", { name: "Toggle sidebar" }).click();
  await expect.poll(() => refreshes(page)).toEqual(["drawer", "drawer"]);
});

// The rail's tools (owner, 2026-11-10): sort newest or oldest first and show
// one status, on both rails, again after a refresh replaces the list, and
// remembered by this browser.
test("the rail's sort and status filter hold on both rails and through a refresh", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  const sidebar = page.locator(".cw-sidebar-slot");
  const shown = (scope: string) => page.locator(scope).evaluate((root) =>
    Array.from(root.querySelectorAll<HTMLElement>(".cw-rail-list > li"))
      .filter((item) => !item.hidden)
      .map((item) => item.querySelector(".cw-rail-name")?.textContent ?? ""));
  const served = await sidebar.locator(".cw-rail-list").innerHTML();
  const newest = await shown(".cw-sidebar-slot");

  await sidebar.getByRole("button", { name: "Sort: newest first" }).click();
  await expect(sidebar.getByRole("button", { name: "Sort: oldest first" })).toBeVisible();
  expect(await shown(".cw-sidebar-slot")).toEqual([...newest].reverse());
  expect(await shown(".cw-mobile-drawer")).toEqual([...newest].reverse());

  await sidebar.locator(".cw-rail-filter > summary").click();
  await sidebar.getByRole("button", { name: "Running" }).click();
  await expect(sidebar.locator(".cw-rail-filter > summary")).toHaveAttribute("aria-label", "Filter by status: running");
  const running = await shown(".cw-sidebar-slot");
  expect(running.length).toBeGreaterThan(0);
  expect(running.length).toBeLessThan(newest.length);

  // A refresh swaps in the server's list again; the choice applies to it.
  await page.evaluate((html) => {
    const rail = document.querySelector<HTMLElement>(".cw-sidebar-slot [data-sandbox-rail]")!;
    rail.querySelector(".cw-rail-list")!.innerHTML = html;
    rail.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
  }, served);
  expect(await shown(".cw-sidebar-slot")).toEqual(running);

  await page.reload();
  await expect(sidebar.getByRole("button", { name: "Sort: oldest first" })).toBeVisible();
  expect(await shown(".cw-sidebar-slot")).toEqual(running);
});

test("the sidebar more menu reveals state-aware lifecycle actions, flips upward near the bottom, and defers live refreshes while open", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1280, height: 820 });
  await page.addInitScript(() => {
    const refreshes: string[] = [];
    Object.assign(window, { railRefreshes: refreshes });
    document.addEventListener("sandbox-rail-refresh", () => { refreshes.push("refresh"); }, true);
  });
  await page.goto(`${origin}/reference/fixtures/sidebar-more-menu.html`);
  const sidebar = page.locator(".cw-sidebar-slot");
  const popover = page.locator("#rail-menu-popover");

  // Right anchor-line parity: the more button centres on the same line as the
  // rail's expand icon.
  const anchorDelta = await page.evaluate(() => {
    const root = document.querySelector(".cw-sidebar-slot .cw-console-sidebar")!;
    const expand = root.querySelector("[aria-label='View all sandboxes'] .cw-icon")!.getBoundingClientRect();
    const more = root.querySelector(".cw-rail-more")!.getBoundingClientRect();
    return Math.abs((more.left + more.width / 2) - (expand.left + expand.width / 2));
  });
  expect(anchorDelta).toBeLessThanOrEqual(1);

  // Rail rows namespace their attributes under data-rail-sandbox-* so they
  // never collide with the workspace header's [data-sandbox-state] pill.
  await expect(page.locator("[data-sandbox-state]")).toHaveCount(0);

  // Running sandbox: Suspend, Hibernate, Stop, Edit, Delete.
  const runningRow = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="sonica-music-platform-revolution"]');
  await runningRow.hover();
  const runningMore = runningRow.locator(".cw-rail-more");
  await runningMore.click();
  await expect(popover).toBeVisible();
  await expect(runningMore).toHaveAttribute("aria-expanded", "true");
  expect(await popover.locator("[role='menuitem']").allTextContents()).toEqual(["SuspendS", "HibernateH", "Stop", "EditE", "DeleteD"]);

  // Live updates while the menu is open are deferred until it closes (#5383).
  await live(page, "sandbox");
  expect(await refreshes(page)).toEqual([]);

  // Arrow-key navigation and Escape returning focus to the trigger.
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await expect(popover.getByRole("menuitem", { name: /Hibernate/ })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(popover).toBeHidden();
  await expect(runningMore).toBeFocused();
  await expect.poll(() => refreshes(page)).toEqual(["refresh"]);

  // Clicking the same trigger twice opens then closes cleanly.
  await runningMore.click();
  await expect(popover).toBeVisible();
  await runningMore.click();
  await expect(popover).toBeHidden();

  // Hibernated/stopped sandbox: Start, Edit, Delete.
  const hibernatedRow = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="frost-atelier-workspace"]');
  await hibernatedRow.hover();
  await hibernatedRow.locator(".cw-rail-more").click();
  expect(await popover.locator("[role='menuitem']").allTextContents()).toEqual(["StartS", "EditE", "DeleteD"]);
  await page.keyboard.press("Escape");

  // Starting sandbox: disabled in-progress status + Delete.
  const startingRow = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="nova-build-pipeline"]');
  await startingRow.hover();
  await startingRow.locator(".cw-rail-more").click();
  await expect(popover.locator("[role='menuitem']").first()).toHaveAttribute("aria-disabled", "true");
  await expect(popover.locator("[role='menuitem']").first()).toContainText("Starting…");
  await page.keyboard.press("Escape");

  // Near bottom of viewport: menu flips upward and never clips.
  await page.evaluate(() => {
    const dock = document.querySelector<HTMLElement>(".cw-sidebar-slot .cw-sidebar-dock");
    if (dock) dock.hidden = true;
  });
  await page.setViewportSize({ width: 1280, height: 420 });
  const bottomRow = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="bottom-edge-flip-test"]');
  await bottomRow.scrollIntoViewIfNeeded();
  await bottomRow.hover();
  await bottomRow.locator(".cw-rail-more").click();
  await expect(popover).toHaveAttribute("data-placement", "top");
  const box = await popover.boundingBox();
  expect(box).not.toBeNull();
  expect(box!.y).toBeGreaterThanOrEqual(0);
  expect(box!.y + box!.height).toBeLessThanOrEqual(420);

  // Single-key shortcut 'd' opens the Delete confirmation dialog.
  await page.keyboard.press("d");
  const dialog = page.locator("[data-rail-confirm-dialog]");
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Delete bottom-edge-flip-test?");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
});

test("the sidebar more menu works in the phone drawer and Escape closes only the popover", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${origin}/reference/fixtures/sidebar-more-menu.html`);
  await page.getByRole("button", { name: "Toggle sidebar" }).click();
  const drawer = page.locator(".cw-mobile-drawer");
  const row = drawer.locator('.cw-rail-item[data-rail-sandbox-name="sonica-music-platform-revolution"]');
  await row.hover();
  await row.locator(".cw-rail-more").click();
  const popover = page.locator("#rail-menu-popover");
  await expect(popover).toBeVisible();
  // In the 390px phone drawer the three-dots trigger sits near the right edge,
  // so there is not enough room on the right and the menu flips to the left.
  await expect(popover).toHaveAttribute("data-align", "end");
  const mobileMetrics = await page.evaluate(async () => {
    const btn = document.querySelector(".cw-mobile-drawer .cw-rail-item[data-rail-sandbox-name='sonica-music-platform-revolution'] .cw-rail-more")!;
    const pop = document.querySelector("#rail-menu-popover")!;
    await Promise.all(pop.getAnimations().map((animation) => animation.finished));
    return {
      btn: btn.getBoundingClientRect().toJSON(),
      pop: pop.getBoundingClientRect().toJSON(),
    };
  });
  expect(Math.abs(mobileMetrics.pop.right - mobileMetrics.btn.right)).toBeLessThanOrEqual(2);
  expect(mobileMetrics.pop.left).toBeGreaterThanOrEqual(8);
  expect(mobileMetrics.pop.right).toBeLessThanOrEqual(390 - 8);
  await page.keyboard.press("Escape");
  await expect(popover).toBeHidden();
  await expect(page.locator("[data-dashboard-app]")).toHaveAttribute("data-mobile-open", "true");
});

test("desktop sidebar renders per-Sandbox sessions, concentric pill chrome, attention filter, collapsed rail badges, and aligned tabs (#7039)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  const sidebar = page.locator(".cw-sidebar-slot");
  const coreItem = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="codewire-core"]');
  const mesaItem = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="quiet-mesa"]');
  const suspendedItem = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="amber-loop"]');

  // Expanded running Sandbox shows 4 sessions: working agent shows live activity,
  // blocked agent shows title, idle terminal shows title, connected desktop shows title.
  const coreSessions = coreItem.locator(".cw-rail-session");
  await expect(coreSessions).toHaveCount(4);
  await expect(coreSessions.nth(0).locator(".cw-rail-session-label")).toHaveText("Editing dashboard.css");
  await expect(coreSessions.nth(0).locator(".cw-rail-working-dots")).toBeVisible();
  await expect(coreSessions.nth(1).locator(".cw-rail-session-label")).toHaveText("Review migration PR");
  await expect(coreSessions.nth(1).locator(".cw-rail-session-dot")).toBeVisible();
  await expect(coreSessions.nth(2).locator(".cw-rail-session-label")).toHaveText("Terminal 1");
  await expect(coreSessions.nth(3).locator(".cw-rail-session-label")).toHaveText("Desktop");

  // Collapsed Sandbox rolls up unread dot + count without showing child rows.
  await expect(mesaItem.locator("[data-rail-sessions]")).toBeHidden();
  await expect(mesaItem.locator("[data-rail-session-count]")).toHaveText("1");
  await expect(mesaItem.locator("[data-rail-rollup-unread]")).toBeVisible();

  // Suspended Sandbox renders zero sessions.
  await expect(suspendedItem.locator(".cw-rail-session")).toHaveCount(0);

  // Hovering a session row swaps indicator for a single circular close button
  // vertically centered inside the 30px pill.
  const firstSession = coreSessions.nth(0);
  await firstSession.hover();
  const closeBtn = firstSession.locator("[data-rail-session-close]");
  await expect(closeBtn).toBeVisible();
  const pillMetrics = await firstSession.evaluate((li) => {
    const row = li.querySelector(".cw-rail-session-row")!.getBoundingClientRect();
    const close = li.querySelector("[data-rail-session-close]")!.getBoundingClientRect();
    return {
      rowHeight: row.height,
      closeWidth: close.width,
      closeHeight: close.height,
      centerDeltaY: Math.abs((row.top + row.height / 2) - (close.top + close.height / 2)),
    };
  });
  expect(pillMetrics.rowHeight).toBeCloseTo(32, 0);
  expect(pillMetrics.closeWidth).toBeCloseTo(22, 0);
  expect(pillMetrics.closeHeight).toBeCloseTo(22, 0);
  expect(pillMetrics.centerDeltaY).toBeLessThanOrEqual(1);

  // Attention Eye filter keeps only working / blocked / unread items.
  const eyeBtn = sidebar.locator("[data-rail-attention]").first();
  await expect(eyeBtn.locator("[data-rail-attention-dot]")).toBeVisible();
  await eyeBtn.click();
  await expect(eyeBtn).toHaveAttribute("aria-pressed", "true");
  await expect(coreItem.locator(".cw-rail-session")).toHaveCount(2);
  await expect(suspendedItem).toBeHidden();
  await eyeBtn.click();
  await expect(coreItem.locator(".cw-rail-session")).toHaveCount(4);

  // Collapsing the sidebar to 58px renders per-sandbox buttons with unread badges.
  await sidebar.locator("[data-sidebar-close]").click();
  await expect(sidebar.locator("[data-sidebar-collapsed-rail]")).toBeVisible();
  await expect(sidebar.locator(".cw-collapsed-sandbox-btn")).toHaveCount(4);
  await expect(sidebar.locator(".cw-collapsed-sandbox-badge").first()).toBeVisible();
  // Clicking the active Sandbox in the collapsed rail dispatches focus-sandbox without navigating away (#7073).
  await page.evaluate(() => {
    const w = window as unknown as { __focusSandboxEvents?: string[] };
    w.__focusSandboxEvents = [];
    document.addEventListener("codewire:workspace:focus-sandbox", (event) => {
      w.__focusSandboxEvents!.push((event as CustomEvent<{ environmentId: string }>).detail.environmentId);
    });
  });
  await sidebar.locator('.cw-collapsed-sandbox-btn[data-rail-sandbox-id="00000000-0000-0000-0000-000000000001"]').click();
  expect(await page.evaluate(() => (window as unknown as { __focusSandboxEvents?: string[] }).__focusSandboxEvents))
    .toEqual(["00000000-0000-0000-0000-000000000001"]);
  await sidebar.locator("[data-sidebar-expand]").click();

  // Workspace header & pill tabs & sidebar horizontal/vertical through-lines & footer avatar geometry checks.
  const geometry = await page.evaluate(() => {
    const brandRow = document.querySelector(".cw-sidebar-slot .cw-console-brand-row")!.getBoundingClientRect();
    const meshScope = document.querySelector(".cw-sidebar-slot .cw-mesh-dropdown > summary")!.getBoundingClientRect();
    const wsHeader = document.querySelector(".cw-workspace-header")!.getBoundingClientRect();
    const wsHeaderStyle = getComputedStyle(document.querySelector(".cw-workspace-header")!);
    const backIcon = document.querySelector(".cw-terminal-back > .cw-icon")!.getBoundingClientRect();
    const tabBarStyle = getComputedStyle(document.querySelector(".cw-terminal-tabs-bar")!);
    const firstTab = document.querySelector(".cw-terminal-tab-item")!.getBoundingClientRect();
    const firstTabIcon = document.querySelector(".cw-terminal-tab .cw-icon")!.getBoundingClientRect();
    const firstTabClose = document.querySelector(".cw-terminal-tab-close")!.getBoundingClientRect();
    const textOnlyBtn = [...document.querySelectorAll(".cw-terminal-tab")].find((b) => !b.querySelector(":scope > .cw-icon"))!;
    const textOnlyTab = textOnlyBtn.closest(".cw-terminal-tab-item")!.getBoundingClientRect();
    const textOnlyLabel = textOnlyBtn.querySelector(".cw-terminal-tab-label")!.getBoundingClientRect();
    const agentIcon = document.querySelector(".cw-agent-session-header-icon")!.getBoundingClientRect();
    const agentTitle = document.querySelector(".cw-agent-session-header-title")!.getBoundingClientRect();
    const footer = document.querySelector(".cw-sidebar-slot .cw-console-footer")!.getBoundingClientRect();
    const avatar = document.querySelector(".cw-sidebar-slot .cw-console-footer .cw-org-initial")!.getBoundingClientRect();
    return {
      headerCenterDeltaY: Math.abs((brandRow.top + brandRow.height / 2) - (wsHeader.top + wsHeader.height / 2)),
      meshToTabCenterDeltaY: Math.abs((meshScope.top + meshScope.height / 2) - (firstTab.top + firstTab.height / 2)),
      backToTabIconCenterDeltaX: Math.abs((backIcon.left + backIcon.width / 2) - (firstTabIcon.left + firstTabIcon.width / 2)),
      wsHeaderPadTop: parseFloat(wsHeaderStyle.paddingTop),
      wsHeaderPadRight: parseFloat(wsHeaderStyle.paddingRight),
      wsHeaderPadBottom: parseFloat(wsHeaderStyle.paddingBottom),
      wsHeaderPadLeft: parseFloat(wsHeaderStyle.paddingLeft),
      tabBarPadTop: parseFloat(tabBarStyle.paddingTop),
      tabBarPadRight: parseFloat(tabBarStyle.paddingRight),
      tabBarPadBottom: parseFloat(tabBarStyle.paddingBottom),
      tabBarPadLeft: parseFloat(tabBarStyle.paddingLeft),
      tabIconInsetLeft: firstTabIcon.left - firstTab.left,
      tabIconInsetTop: firstTabIcon.top - firstTab.top,
      textOnlyTabInsetLeft: textOnlyLabel.left - textOnlyTab.left,
      tabCloseInsetRight: firstTab.right - firstTabClose.right,
      tabCloseInsetTop: firstTabClose.top - firstTab.top,
      agentIconCenterDeltaY: Math.abs((agentIcon.top + agentIcon.height / 2) - (agentTitle.top + agentTitle.height / 2)),
      footerTopGap: avatar.top - footer.top,
      footerBottomGap: footer.bottom - avatar.bottom,
      footerLeftGap: avatar.left - footer.left,
    };
  });
  expect(geometry.headerCenterDeltaY).toBeLessThanOrEqual(1);
  expect(geometry.meshToTabCenterDeltaY, "All networks selector and Sandbox tabs share one horizontal centre line").toBeLessThanOrEqual(1);
  expect(geometry.backToTabIconCenterDeltaX, "Sandbox back arrow and first tab icon share one vertical centre line").toBeLessThanOrEqual(1);
  expect(geometry.wsHeaderPadTop).toBe(geometry.wsHeaderPadBottom);
  expect(geometry.wsHeaderPadTop).toBe(geometry.wsHeaderPadLeft);
  expect(geometry.wsHeaderPadTop).toBe(geometry.wsHeaderPadRight);
  expect(geometry.tabBarPadTop).toBe(geometry.tabBarPadBottom);
  expect(geometry.tabBarPadTop).toBe(geometry.tabBarPadLeft);
  expect(geometry.tabBarPadTop).toBe(geometry.tabBarPadRight);
  expect(Math.abs(geometry.tabIconInsetLeft - geometry.tabIconInsetTop)).toBeLessThanOrEqual(1);
  expect(Math.abs(geometry.textOnlyTabInsetLeft - 8 * Math.PI / 2)).toBeLessThanOrEqual(0.75);
  expect(Math.abs(geometry.tabCloseInsetRight - 5)).toBeLessThanOrEqual(1);
  expect(Math.abs(geometry.tabCloseInsetTop - 5)).toBeLessThanOrEqual(1);
  expect(geometry.agentIconCenterDeltaY).toBeLessThanOrEqual(2);
  expect(Math.abs(geometry.footerTopGap - geometry.footerBottomGap)).toBeLessThanOrEqual(1.5);
  expect(Math.abs(geometry.footerTopGap - geometry.footerLeftGap)).toBeLessThanOrEqual(1.5);
});

test("mobile drawer shows grouped session cards, touch targets, floating dock, and unread badge", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  // Unread dot shows on mobile menu trigger before opening.
  const mobileToggle = page.locator("[data-sidebar-toggle]");
  await expect(mobileToggle).toHaveAttribute("data-has-unread", "true");

  await mobileToggle.click();
  const drawer = page.locator(".cw-mobile-drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer.locator("[data-mobile-dock]")).toBeVisible();
  await expect(drawer.locator(".cw-rail-session")).toHaveCount(4);

  // Touch target >= 44px and zero horizontal overflow at 390px.
  const mobileMetrics = await page.evaluate(() => {
    const row = document.querySelector(".cw-mobile-drawer .cw-rail-session-row")!.getBoundingClientRect();
    return {
      rowHeight: row.height,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
    };
  });
  expect(mobileMetrics.rowHeight).toBeGreaterThanOrEqual(44);
  expect(mobileMetrics.overflowX).toBeLessThanOrEqual(0);
});

test("sidebar '+' new session menu and '...' more menu anchor directly to their trigger buttons without viewport centering (#7072)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  const sidebar = page.locator(".cw-sidebar-slot");
  const coreItem = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="codewire-core"]');
  const plusBtn = coreItem.locator("[data-rail-new-session]");
  const moreBtn = coreItem.locator("[data-rail-more]");
  const plusPopover = page.locator("#rail-new-session-popover");
  const morePopover = page.locator("#rail-menu-popover");

  // Open '+' menu on desktop and verify it anchors adjacent to the '+' trigger,
  // not centered in the viewport.
  await coreItem.locator(".cw-rail-sandbox-head").hover();
  await plusBtn.click();
  await expect(plusPopover).toBeVisible();
  await expect(plusBtn).toHaveAttribute("aria-expanded", "true");
  expect(await plusPopover.locator("[role='menuitem']").allTextContents()).toEqual([
    "New Agent",
    "New Terminal",
    "Open Desktop",
  ]);

  const plusMetrics = await page.evaluate(async () => {
    const btn = document.querySelector(".cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name='codewire-core'] [data-rail-new-session]")!;
    const pop = document.querySelector("#rail-new-session-popover")!;
    await Promise.all(pop.getAnimations().map((animation) => animation.finished));
    const style = getComputedStyle(pop);
    return {
      btn: btn.getBoundingClientRect().toJSON(),
      pop: pop.getBoundingClientRect().toJSON(),
      position: style.position,
      marginTop: style.marginTop,
      marginLeft: style.marginLeft,
    };
  });
  expect(plusMetrics.position).toBe("fixed");
  expect(plusMetrics.marginTop).toBe("0px");
  expect(plusMetrics.marginLeft).toBe("0px");
  expect(Math.abs(plusMetrics.pop.left - plusMetrics.btn.left)).toBeLessThanOrEqual(2);
  expect(Math.abs(plusMetrics.pop.top - (plusMetrics.btn.bottom + 4))).toBeLessThanOrEqual(2);
  expect(plusMetrics.pop.left).toBeGreaterThanOrEqual(8);
  expect(plusMetrics.pop.right).toBeLessThanOrEqual(1440 - 8);
  expect(plusMetrics.pop.bottom).toBeLessThanOrEqual(900 - 8);

  // Clicking '+' again toggles the menu closed cleanly.
  await plusBtn.click();
  await expect(plusPopover).toBeHidden();
  await expect(plusBtn).toHaveAttribute("aria-expanded", "false");

  // Arrow-key navigation and Escape returning focus to '+'.
  await plusBtn.click();
  await expect(plusPopover).toBeVisible();
  await page.keyboard.press("ArrowDown");
  await expect(plusPopover.getByRole("menuitem", { name: "New Agent" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(plusPopover).toBeHidden();
  await expect(plusBtn).toBeFocused();

  // Verify '...' menu on the same row opens down and to the right by default.
  await coreItem.locator(".cw-rail-sandbox-head").hover();
  await moreBtn.click();
  await expect(morePopover).toBeVisible();
  await expect(morePopover).toHaveAttribute("data-placement", "bottom");
  await expect(morePopover).toHaveAttribute("data-align", "start");
  const moreMetrics = await page.evaluate(async () => {
    const btn = document.querySelector(".cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name='codewire-core'] [data-rail-more]")!;
    const pop = document.querySelector("#rail-menu-popover")!;
    await Promise.all(pop.getAnimations().map((animation) => animation.finished));
    return {
      btn: btn.getBoundingClientRect().toJSON(),
      pop: pop.getBoundingClientRect().toJSON(),
    };
  });
  expect(Math.abs(moreMetrics.pop.top - (moreMetrics.btn.bottom + 4))).toBeLessThanOrEqual(2);
  expect(Math.abs(moreMetrics.pop.left - moreMetrics.btn.left)).toBeLessThanOrEqual(2);
  expect(moreMetrics.pop.left).toBeGreaterThanOrEqual(8);
  expect(moreMetrics.pop.right).toBeLessThanOrEqual(1440 - 8);
  await page.keyboard.press("Escape");
  await expect(morePopover).toBeHidden();

  // Near bottom of viewport: '+' menu flips upward above the trigger and stays inside viewport.
  const mesaItem = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="quiet-mesa"]');
  const mesaPlusBtn = mesaItem.locator("[data-rail-new-session]");
  await page.evaluate(() => {
    const dock = document.querySelector<HTMLElement>(".cw-sidebar-slot .cw-sidebar-dock");
    if (dock) dock.hidden = true;
  });
  const mesaRect = await mesaItem.locator(".cw-rail-sandbox-head").boundingBox();
  expect(mesaRect).not.toBeNull();
  const shortHeight = Math.ceil(mesaRect!.y + mesaRect!.height + 80);
  await page.setViewportSize({ width: 1440, height: shortHeight });
  await mesaItem.locator(".cw-rail-sandbox-head").hover();
  await mesaPlusBtn.click();
  await expect(plusPopover).toBeVisible();
  await expect(plusPopover).toHaveAttribute("data-placement", "top");
  const flipMetrics = await page.evaluate(async () => {
    const btn = document.querySelector(".cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name='quiet-mesa'] [data-rail-new-session]")!;
    const pop = document.querySelector("#rail-new-session-popover")!;
    await Promise.all(pop.getAnimations().map((animation) => animation.finished));
    return {
      btn: btn.getBoundingClientRect().toJSON(),
      pop: pop.getBoundingClientRect().toJSON(),
    };
  });
  expect(Math.abs(flipMetrics.btn.top - (flipMetrics.pop.bottom + 4))).toBeLessThanOrEqual(2);
  expect(flipMetrics.pop.top).toBeGreaterThanOrEqual(8);
  expect(flipMetrics.pop.bottom).toBeLessThanOrEqual(shortHeight - 8);
  await page.keyboard.press("Escape");
  await expect(plusPopover).toBeHidden();

  // Mobile drawer (390x844): '+' menu stays anchored to '+' and clamped inside viewport,
  // and Escape closes only the popover without dismissing the drawer.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Toggle sidebar" }).click();
  const drawer = page.locator(".cw-mobile-drawer");
  const mobileRow = drawer.locator('.cw-rail-item[data-rail-sandbox-name="codewire-core"] .cw-rail-sandbox-head');
  await mobileRow.hover();
  const mobilePlus = mobileRow.locator("[data-rail-new-session]");
  await mobilePlus.click();
  await expect(plusPopover).toBeVisible();
  const mobileMetrics = await page.evaluate(async () => {
    const btn = document.querySelector(".cw-mobile-drawer .cw-rail-item[data-rail-sandbox-name='codewire-core'] [data-rail-new-session]")!;
    const pop = document.querySelector("#rail-new-session-popover")!;
    await Promise.all(pop.getAnimations().map((animation) => animation.finished));
    return {
      btn: btn.getBoundingClientRect().toJSON(),
      pop: pop.getBoundingClientRect().toJSON(),
    };
  });
  expect(Math.abs(mobileMetrics.pop.top - (mobileMetrics.btn.bottom + 4))).toBeLessThanOrEqual(2);
  expect(mobileMetrics.pop.left).toBeLessThanOrEqual(mobileMetrics.btn.right);
  expect(mobileMetrics.pop.right).toBeGreaterThanOrEqual(mobileMetrics.btn.left);
  expect(mobileMetrics.pop.left).toBeGreaterThanOrEqual(8);
  expect(mobileMetrics.pop.right).toBeLessThanOrEqual(390 - 8);
  await page.keyboard.press("Escape");
  await expect(plusPopover).toBeHidden();
  await expect(page.locator("[data-dashboard-app]")).toHaveAttribute("data-mobile-open", "true");
});

test("sidebar Sandbox and session pills keep tight concentric padding and transparent resting background (#7072)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  const sidebar = page.locator(".cw-sidebar-slot");
  const coreItem = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="codewire-core"]');
  const coreHead = coreItem.locator(".cw-rail-sandbox-head");
  const firstSession = coreItem.locator(".cw-rail-session").first();

  // Move mouse away from sidebar so every pill is truly at rest.
  await page.mouse.move(900, 450);

  // Mark the first session active ([aria-current="page"]) and verify resting
  // background stays transparent on both Sandbox headers and active sessions,
  // with optical pi/2 text inset on text-leading Sandbox headers and symmetric
  // concentric padding on icon rows.
  const restMetrics = await page.evaluate(() => {
    const sbRow = document.querySelector(".cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name='codewire-core'] > .cw-rail-sandbox-head > .cw-rail-row")!;
    const sbName = sbRow.querySelector(".cw-rail-name")!;
    const sbActions = document.querySelector(".cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name='codewire-core'] > .cw-rail-sandbox-head > .cw-rail-actions")!;
    const sessRow = document.querySelector(".cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name='codewire-core'] .cw-rail-session-row")!;
    sessRow.setAttribute("aria-current", "page");
    const sessIcon = sessRow.querySelector(".cw-rail-session-icon")!;
    const sessClose = document.querySelector(".cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name='codewire-core'] .cw-rail-session-close")!;
    const sbStyle = getComputedStyle(sbRow);
    const sessStyle = getComputedStyle(sessRow);
    const sbRect = sbRow.getBoundingClientRect();
    const sessRect = sessRow.getBoundingClientRect();
    const closeRect = sessClose.getBoundingClientRect();
    const actionsRect = sbActions.getBoundingClientRect();
    return {
      sbBg: sbStyle.backgroundColor,
      sbPadLeft: parseFloat(sbStyle.paddingLeft),
      sbPadRight: sbStyle.paddingRight,
      sbTextInsetLeft: sbName.getBoundingClientRect().left - sbRect.left,
      sessBg: sessStyle.backgroundColor,
      sessPadLeft: sessStyle.paddingLeft,
      sessPadRight: sessStyle.paddingRight,
      sessIconInsetLeft: sessIcon.getBoundingClientRect().left - sessRect.left,
      sessIconInsetTop: sessIcon.getBoundingClientRect().top - sessRect.top,
      closeRightInset: sessRect.right - closeRect.right,
      closeTopInset: closeRect.top - sessRect.top,
      actionsRightInset: sbRect.right - actionsRect.right,
    };
  });
  expect(restMetrics.sbBg).toBe("rgba(0, 0, 0, 0)");
  expect(restMetrics.sessBg).toBe("rgba(0, 0, 0, 0)");
  expect(Math.abs(restMetrics.sbPadLeft - 8)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(restMetrics.sbTextInsetLeft - 8)).toBeLessThanOrEqual(0.75);
  expect(restMetrics.sbPadRight).toBe("5px");
  expect(restMetrics.sessPadLeft).toBe("7px");
  expect(restMetrics.sessPadRight).toBe("5px");
  expect(Math.abs(restMetrics.sessIconInsetLeft - restMetrics.sessIconInsetTop)).toBeLessThanOrEqual(1);
  expect(Math.abs(restMetrics.closeRightInset - 5)).toBeLessThanOrEqual(1);
  expect(Math.abs(restMetrics.closeTopInset - 5)).toBeLessThanOrEqual(1);
  expect(Math.abs(restMetrics.actionsRightInset - 5)).toBeLessThanOrEqual(1);

  // Hovering a Sandbox row shows its pill fill; clicking the chevron and moving
  // the mouse away returns the pill to a transparent resting background (never
  // stuck via :focus-within).
  await coreHead.hover();
  await expect.poll(() =>
    coreHead.locator(".cw-rail-row").evaluate((el) => getComputedStyle(el).backgroundColor),
  ).not.toBe("rgba(0, 0, 0, 0)");
  await coreHead.locator("[data-rail-toggle]").click();
  await page.mouse.move(900, 450);
  await expect.poll(() =>
    coreHead.locator(".cw-rail-row").evaluate((el) => getComputedStyle(el).backgroundColor),
  ).toBe("rgba(0, 0, 0, 0)");

  // Expand back, hover a session row to verify hover fill, then move away and
  // confirm it returns to transparent.
  await coreHead.hover();
  await coreHead.locator("[data-rail-toggle]").click();
  await firstSession.hover();
  await expect.poll(() =>
    firstSession.locator(".cw-rail-session-row").evaluate((el) => getComputedStyle(el).backgroundColor),
  ).not.toBe("rgba(0, 0, 0, 0)");
  await page.mouse.move(900, 450);
  await expect.poll(() =>
    firstSession.locator(".cw-rail-session-row").evaluate((el) => getComputedStyle(el).backgroundColor),
  ).toBe("rgba(0, 0, 0, 0)");

  // Trimmed single-line labels in sidebar pills, workspace tab pills, and the
  // agent session header clip only sideways (`overflow-x: clip; overflow-y: visible`)
  // so lowercase descenders (g, j, p, q, y) are never sliced at the baseline.
  const descenderOverflow = await page.evaluate(() => {
    const selectors = [
      ".cw-sidebar-slot .cw-rail-name",
      ".cw-sidebar-slot .cw-rail-session-label",
      ".cw-terminal-tab-label",
      ".cw-agent-session-header-title",
    ];
    return selectors.map((selector) => {
      const node = document.querySelector(selector);
      if (!node) return { selector, missing: true };
      const style = getComputedStyle(node);
      return {
        selector,
        missing: false,
        overflowX: style.overflowX,
        overflowY: style.overflowY,
      };
    });
  });
  for (const entry of descenderOverflow) {
    expect(entry.missing, `${entry.selector} should exist`).toBe(false);
    expect(entry.overflowX, `${entry.selector} overflow-x`).toBe("clip");
    expect(entry.overflowY, `${entry.selector} overflow-y`).toBe("visible");
  }
});

test("managed Agent Chat working dots render on initial load and clear live on session events without refresh (#7076)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });

  const envId = "00000000-0000-0000-0000-000000000001";
  const agentSessionId = "session-00000000-0000-0000-0000-000000000901";
  let agentState: "working" | "idle" | "error" = "working";
  let fetchCount = 0;
  let holdNextFetch = false;
  let releaseHeldFetch: (() => void) | null = null;

  // Serve the sidebar-sessions fixture with static seeding disabled so dashboard.js
  // performs live /_fragments/sidebar-sessions fetches.
  await page.route("**/reference/fixtures/sidebar-sessions.html", async (route) => {
    const response = await route.fetch();
    const html = (await response.text())
      .replaceAll(' data-rail-static-sessions="true"', "")
      .replaceAll(/ data-rail-sessions-seed='[^']*'/g, "");
    await route.fulfill({ response, body: html });
  });

  await page.route(`**/personal/${envId}/_fragments/sidebar-sessions`, async (route) => {
    fetchCount += 1;
    const snapshotState = agentState;
    if (holdNextFetch) {
      holdNextFetch = false;
      await new Promise<void>((resolve) => { releaseHeldFetch = resolve; });
    }
    await route.fulfill({
      json: {
        accountId: "account-a",
        environmentId: envId,
        active: true,
        sessions: [
          {
            id: agentSessionId,
            kind: "agent",
            app: "claude",
            title: "Fix sidebar working dots",
            state: snapshotState,
            driverId: "00000000-0000-0000-0000-000000000901",
            launchGeneration: 1,
          },
        ],
      },
    });
  });

  await page.route("**/personal/00000000-0000-0000-0000-000000000002/_fragments/sidebar-sessions", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        environmentId: "00000000-0000-0000-0000-000000000002",
        active: true,
        sessions: [],
      },
    });
  });

  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  const sidebar = page.locator(".cw-sidebar-slot");
  const sessionRow = sidebar.locator(`.cw-rail-session[data-session-id="${agentSessionId}"]`);

  // Initial load reflects active Agent Chat working state with animated '...' dots.
  await expect(sessionRow).toBeVisible();
  await expect(sessionRow).toHaveAttribute("data-session-state", "working");
  await expect(sessionRow.locator(".cw-rail-working-dots")).toBeVisible();
  await expect(sessionRow.locator(".cw-rail-working-dots > span")).toHaveCount(3);

  // LiveSession event transitions cleanly back to idle without page refresh.
  agentState = "idle";
  await page.evaluate((environment) => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:session", {
      detail: { organization: "org_fixture", environment },
    }));
  }, envId);

  await expect(sessionRow).toHaveAttribute("data-session-state", "idle");
  await expect(sessionRow.locator(".cw-rail-working-dots")).toHaveCount(0);

  // A session event arriving while a sidebar fetch is already in flight triggers
  // one coalesced follow-up fetch so the final idle state is never dropped.
  agentState = "working";
  holdNextFetch = true;
  await page.evaluate((environment) => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:session", {
      detail: { organization: "org_fixture", environment },
    }));
  }, envId);
  await expect.poll(() => releaseHeldFetch !== null).toBe(true);

  agentState = "idle";
  await page.evaluate((environment) => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:session", {
      detail: { organization: "org_fixture", environment },
    }));
  }, envId);
  const countBeforeRelease = fetchCount;
  releaseHeldFetch!();
  await expect.poll(() => fetchCount).toBe(countBeforeRelease + 1);
  await expect(sessionRow).toHaveAttribute("data-session-state", "idle");
  await expect(sessionRow.locator(".cw-rail-working-dots")).toHaveCount(0);
});

test("sidebar Sandbox and session labels keep descenders unclipped with identical vertical metrics when collapsed, expanded, hovered, focused, or on touch mobile", async ({ page, browser }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  const sidebar = page.locator(".cw-sidebar-slot");
  const coreItem = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="codewire-core"]');
  const coreHead = coreItem.locator(".cw-rail-sandbox-head");
  const coreNameSelector = '.cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name="codewire-core"] .cw-rail-name';
  const sessionLabelSelector = '.cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name="codewire-core"] .cw-rail-session-label';

  // Use a label composed entirely of lowercase descenders ("ggjpqy") on both
  // the Sandbox row and its first session row.
  await page.evaluate(() => {
    const sbName = document.querySelector('.cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name="codewire-core"] .cw-rail-name');
    if (sbName) sbName.textContent = "ggjpqy";
    const sessLabel = document.querySelector('.cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name="codewire-core"] .cw-rail-session-label');
    if (sessLabel) sessLabel.textContent = "ggjpqy";
  });

  const measureLabel = (targetPage: Page, selector: string) =>
    targetPage.evaluate((sel) => {
      const label = document.querySelector<HTMLElement>(sel)!;
      const row = label.closest<HTMLElement>(".cw-rail-row, .cw-rail-session-row")!;
      const labelRect = label.getBoundingClientRect();
      const rowRect = row.getBoundingClientRect();
      const range = document.createRange();
      range.selectNodeContents(label);
      const textRect = range.getBoundingClientRect();
      const style = getComputedStyle(label);
      return {
        rowHeight: rowRect.height,
        labelTop: labelRect.top,
        labelBottom: labelRect.bottom,
        labelHeight: labelRect.height,
        textTop: textRect.top,
        textBottom: textRect.bottom,
        textHeight: textRect.height,
        textOffsetInRow: textRect.top - rowRect.top,
        maskImage: style.maskImage,
        overflowX: style.overflowX,
        overflowY: style.overflowY,
      };
    }, selector);

  // Sample rendered pixels below the alphabetic baseline (bottom 25% of the
  // glyph range) inside the row's CSS-pixel screenshot to prove descenders
  // actually paint rather than being sliced off by mask-image's border-box clip.
  let shotIndex = 0;
  const measureDescenderInk = async (targetPage: Page, selector: string) => {
    shotIndex += 1;
    const region = await targetPage.evaluate((sel) => {
      const el = document.querySelector<HTMLElement>(sel)!;
      const row = el.closest<HTMLElement>(".cw-rail-row, .cw-rail-session-row")!;
      const rowRect = row.getBoundingClientRect();
      const range = document.createRange();
      range.selectNodeContents(el);
      const tr = range.getBoundingClientRect();
      return {
        x: Math.max(0, Math.floor(tr.left - rowRect.left)),
        y: Math.max(0, Math.floor(tr.top - rowRect.top)),
        width: Math.max(20, Math.ceil(tr.width)),
        height: Math.ceil(tr.height),
      };
    }, selector);
    const rowLocator = targetPage.locator(selector).first().locator("..");
    const path = await artifactScreenshot(rowLocator, `descender-check-${shotIndex}.png`);
    const b64 = readFileSync(path).toString("base64");
    return targetPage.evaluate(async ({ encoded, box }) => {
      const img = new Image();
      img.src = `data:image/png;base64,${encoded}`;
      await img.decode();
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext("2d")!;
      ctx.drawImage(img, 0, 0);
      const { data, width, height } = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const bgR = data[0];
      const bgG = data[1];
      const bgB = data[2];
      const xStart = Math.min(width, box.x);
      const xEnd = Math.min(width, box.x + box.width);
      const yStart = Math.min(height, box.y + Math.floor(box.height * 0.72));
      const yEnd = Math.min(height, box.y + box.height + 1);
      let ink = 0;
      for (let y = yStart; y < yEnd; y += 1) {
        for (let x = xStart; x < xEnd; x += 1) {
          const idx = (y * width + x) * 4;
          const delta = Math.abs(data[idx] - bgR) + Math.abs(data[idx + 1] - bgG) + Math.abs(data[idx + 2] - bgB);
          if (delta > 40) ink += 1;
        }
      }
      return ink;
    }, { encoded: b64, box: region });
  };

  // 1. Expanded resting
  await page.mouse.move(900, 450);
  await expect(coreItem).toHaveAttribute("data-rail-expanded", "true");
  const expandedResting = await measureLabel(page, coreNameSelector);
  const expandedRestingInk = await measureDescenderInk(page, coreNameSelector);
  expect(expandedResting.labelTop).toBeLessThanOrEqual(expandedResting.textTop);
  expect(expandedResting.labelBottom).toBeGreaterThanOrEqual(expandedResting.textBottom);
  expect(expandedResting.overflowX).toBe("clip");
  expect(expandedResting.overflowY).toBe("visible");
  expect(expandedRestingInk).toBeGreaterThan(20);

  // 2. Expanded hovered (fade mask active)
  await coreHead.hover();
  const expandedHovered = await measureLabel(page, coreNameSelector);
  const expandedHoveredInk = await measureDescenderInk(page, coreNameSelector);
  expect(expandedHovered.maskImage).not.toBe("none");
  expect(expandedHovered.labelTop).toBeLessThanOrEqual(expandedHovered.textTop);
  expect(expandedHovered.labelBottom).toBeGreaterThanOrEqual(expandedHovered.textBottom);
  expect(expandedHoveredInk).toBeGreaterThan(20);

  // 3. Collapsed hovered (right after clicking chevron)
  await coreHead.locator("[data-rail-toggle]").click();
  await expect(coreItem).toHaveAttribute("data-rail-expanded", "false");
  const collapsedHovered = await measureLabel(page, coreNameSelector);
  const collapsedHoveredInk = await measureDescenderInk(page, coreNameSelector);
  expect(collapsedHovered.maskImage).not.toBe("none");
  expect(collapsedHovered.labelTop).toBeLessThanOrEqual(collapsedHovered.textTop);
  expect(collapsedHovered.labelBottom).toBeGreaterThanOrEqual(collapsedHovered.textBottom);
  expect(collapsedHoveredInk).toBeGreaterThan(20);

  // 4. Collapsed resting
  await page.mouse.move(900, 450);
  const collapsedResting = await measureLabel(page, coreNameSelector);
  const collapsedRestingInk = await measureDescenderInk(page, coreNameSelector);
  expect(collapsedResting.labelTop).toBeLessThanOrEqual(collapsedResting.textTop);
  expect(collapsedResting.labelBottom).toBeGreaterThanOrEqual(collapsedResting.textBottom);
  expect(collapsedRestingInk).toBeGreaterThan(20);

  // Vertical text metrics must stay identical across expanded/collapsed and
  // resting/hovered transitions (zero shift, identical row height).
  for (const state of [expandedHovered, collapsedHovered, collapsedResting]) {
    expect(state.rowHeight).toBeCloseTo(expandedResting.rowHeight, 1);
    expect(state.textHeight).toBeCloseTo(expandedResting.textHeight, 1);
    expect(state.textOffsetInRow).toBeCloseTo(expandedResting.textOffsetInRow, 1);
    expect(state.labelHeight).toBeCloseTo(expandedResting.labelHeight, 1);
  }

  // 5. Re-expand and verify hovered session label (also uses fade mask) keeps descenders.
  await coreHead.hover();
  await coreHead.locator("[data-rail-toggle]").click();
  await expect(coreItem).toHaveAttribute("data-rail-expanded", "true");
  await page.evaluate(() => {
    const sessLabel = document.querySelector('.cw-sidebar-slot .cw-rail-item[data-rail-sandbox-name="codewire-core"] .cw-rail-session-label');
    if (sessLabel) sessLabel.textContent = "ggjpqy";
  });
  await coreItem.locator(".cw-rail-session").first().hover();
  const sessionHovered = await measureLabel(page, sessionLabelSelector);
  const sessionHoveredInk = await measureDescenderInk(page, sessionLabelSelector);
  expect(sessionHovered.maskImage).not.toBe("none");
  expect(sessionHovered.labelTop).toBeLessThanOrEqual(sessionHovered.textTop);
  expect(sessionHovered.labelBottom).toBeGreaterThanOrEqual(sessionHovered.textBottom);
  expect(sessionHoveredInk).toBeGreaterThan(20);

  // 6. Mobile touch drawer (pointer: coarse applies fade mask unconditionally):
  // verify zero descender clipping in both expanded and collapsed states.
  const mobileContext = await browser.newContext({
    viewport: { width: 390, height: 844 },
    hasTouch: true,
    isMobile: true,
  });
  try {
    const mobilePage = await mobileContext.newPage();
    await mobilePage.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);
    await mobilePage.evaluate(() => {
      const sbName = document.querySelector('.cw-mobile-drawer .cw-rail-item[data-rail-sandbox-name="codewire-core"] .cw-rail-name');
      if (sbName) sbName.textContent = "ggjpqy";
    });
    await mobilePage.getByRole("button", { name: "Toggle sidebar" }).click();
    await expect(mobilePage.locator(".cw-mobile-drawer")).toBeVisible();
    const mobileNameSelector = '.cw-mobile-drawer .cw-rail-item[data-rail-sandbox-name="codewire-core"] .cw-rail-name';

    const mobileExpanded = await measureLabel(mobilePage, mobileNameSelector);
    const mobileExpandedInk = await measureDescenderInk(mobilePage, mobileNameSelector);
    expect(mobileExpanded.maskImage).not.toBe("none");
    expect(mobileExpanded.labelTop).toBeLessThanOrEqual(mobileExpanded.textTop);
    expect(mobileExpanded.labelBottom).toBeGreaterThanOrEqual(mobileExpanded.textBottom);
    expect(mobileExpandedInk).toBeGreaterThan(20);

    await mobilePage.locator('.cw-mobile-drawer .cw-rail-item[data-rail-sandbox-name="codewire-core"] [data-rail-toggle]').click();
    await expect(mobilePage.locator('.cw-mobile-drawer .cw-rail-item[data-rail-sandbox-name="codewire-core"]')).toHaveAttribute("data-rail-expanded", "false");
    const mobileCollapsed = await measureLabel(mobilePage, mobileNameSelector);
    const mobileCollapsedInk = await measureDescenderInk(mobilePage, mobileNameSelector);
    expect(mobileCollapsed.maskImage).not.toBe("none");
    expect(mobileCollapsed.labelTop).toBeLessThanOrEqual(mobileCollapsed.textTop);
    expect(mobileCollapsed.labelBottom).toBeGreaterThanOrEqual(mobileCollapsed.textBottom);
    expect(mobileCollapsed.textHeight).toBeCloseTo(mobileExpanded.textHeight, 1);
    expect(mobileCollapsed.textOffsetInRow).toBeCloseTo(mobileExpanded.textOffsetInRow, 1);
    expect(mobileCollapsedInk).toBeGreaterThan(20);
  } finally {
    await mobileContext.close();
  }

  // 7. Symmetric 24px sidebar anchors (left and right), concentric 32px pill
  // padding, VM ex-alphabetic vs session cap-alphabetic alignment, expanded VM
  // bottom spacing, and account menu icon-to-text alignment.
  await page.locator(".cw-sidebar-slot .cw-account-menu > summary").click();
  const polish = await page.evaluate(() => {
    const sb = document.querySelector(".cw-sidebar-slot .cw-console-sidebar")!;
    const sbR = sb.getBoundingClientRect();
    const centerFromLeft = (sel: string) => {
      const r = sb.querySelector(sel)!.getBoundingClientRect();
      return r.left + r.width / 2 - sbR.left;
    };
    const centerFromRight = (sel: string) => {
      const r = sb.querySelector(sel)!.getBoundingClientRect();
      return sbR.right - (r.left + r.width / 2);
    };
    const leftCenters = [
      "[data-sidebar-close] .cw-icon",
      ".cw-mesh-dropdown > summary > .cw-icon:first-child",
      ".cw-rail-create-link > .cw-icon",
      ".cw-rail-session-icon",
      ".cw-sidebar-dock > .cw-dock-btn:first-child > .cw-icon",
      ".cw-account-menu .cw-org-initial",
    ].map(centerFromLeft);
    const rightCenters = [
      ".cw-org-chevron",
      ".cw-mesh-dropdown > summary > .cw-chevron-sm",
      "[aria-label='View all sandboxes'] .cw-icon",
      ".cw-rail-item:nth-child(1) .cw-rail-dot",
      ".cw-rail-session-close .cw-icon",
      ".cw-sidebar-dock > .cw-dock-btn:last-child > .cw-icon",
      ".cw-account-chevrons",
    ].map(centerFromRight);
    const sessRow = sb.querySelector(".cw-rail-session-row")!.getBoundingClientRect();
    const sessIcon = sb.querySelector(".cw-rail-session-icon")!.getBoundingClientRect();
    const expandedSessions = sb.querySelector('.cw-rail-item[data-rail-sandbox-name="codewire-core"] > .cw-rail-sessions')!;
    const vmNameStyle = getComputedStyle(sb.querySelector(".cw-rail-name")!);
    const sessionLabelStyle = getComputedStyle(sb.querySelector(".cw-rail-session-label")!);
    const accountPanel = sb.querySelector(".cw-account-menu .cw-menu-panel")!;
    const menuItems = Array.from(accountPanel.querySelectorAll<HTMLElement>(".cw-menu-item")).map((row) => {
      const span = row.querySelector("span")!;
      return getComputedStyle(span).textBoxEdge;
    });
    return {
      leftCenters,
      rightCenters,
      sessIconPadLeft: sessIcon.left - sessRow.left,
      sessIconPadTop: sessIcon.top - sessRow.top,
      expandedMarginBottom: parseFloat(getComputedStyle(expandedSessions).marginBottom),
      vmTextBoxEdge: vmNameStyle.textBoxEdge,
      sessionTextBoxEdge: sessionLabelStyle.textBoxEdge,
      menuItemEdges: menuItems,
      themeValue: accountPanel.querySelector("[data-theme-value]")?.textContent?.trim() ?? "",
      hasSeparator: Boolean(accountPanel.querySelector(".cw-menu-separator")),
    };
  });
  for (const x of [...polish.leftCenters, ...polish.rightCenters]) {
    expect(Math.abs(x - 24)).toBeLessThanOrEqual(1);
  }
  expect(Math.abs(polish.sessIconPadLeft - polish.sessIconPadTop)).toBeLessThanOrEqual(0.5);
  expect(polish.expandedMarginBottom).toBeGreaterThanOrEqual(8);
  expect(polish.vmTextBoxEdge).toBe("cap alphabetic");
  expect(polish.sessionTextBoxEdge).toBe("cap alphabetic");
  expect(polish.menuItemEdges.length).toBeGreaterThanOrEqual(8);
  expect(new Set(polish.menuItemEdges)).toEqual(new Set(["cap alphabetic"]));
  expect(polish.themeValue).toBe("System");
  expect(polish.hasSeparator).toBe(true);
});

test("mobile menu toggle surfaces live unread badge before opening the drawer (#7039)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 390, height: 844 });

  const envId = "00000000-0000-0000-0000-000000000001";
  let fetchCount = 0;

  await page.route("**/reference/fixtures/sidebar-sessions.html", async (route) => {
    const response = await route.fetch();
    const html = (await response.text())
      .replaceAll(' data-rail-static-sessions="true"', "")
      .replaceAll(/ data-rail-sessions-seed='[^']*'/g, "");
    await route.fulfill({ response, body: html });
  });

  await page.route(`**/personal/${envId}/_fragments/sidebar-sessions`, async (route) => {
    fetchCount += 1;
    await route.fulfill({
      json: {
        accountId: "account-a",
        environmentId: envId,
        active: true,
        sessions: [
          {
            id: "session-00000000-0000-0000-0000-000000000902",
            kind: "terminal",
            app: "claude",
            title: "Approval needed",
            state: "blocked",
          },
        ],
      },
    });
  });

  await page.route("**/personal/00000000-0000-0000-0000-000000000002/_fragments/sidebar-sessions", async (route) => {
    await route.fulfill({
      json: {
        accountId: "account-a",
        environmentId: "00000000-0000-0000-0000-000000000002",
        active: true,
        sessions: [],
      },
    });
  });

  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  // With the mobile drawer closed, both expanded rails have zero layout rects,
  // yet live sidebar-sessions must still sync once per running Sandbox so the
  // mobile toggle's unread dot lights up before the drawer opens.
  await expect(page.locator("[data-sidebar-toggle]")).toHaveAttribute("data-has-unread", "true");
  expect(fetchCount).toBe(1);
});

test("tailscale popover aligns columns without overflow or blue border, and Edit Sandbox unifies Credentials, Resources, and fixed close headers", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  // 1. Tailscale popover: bare icon (no square tile box), aligned value column, zero overflow.
  const tsTrigger = page.locator("[data-ts-hover-trigger]");
  await expect(tsTrigger.locator(".cw-ts-tile")).toHaveCount(0);
  await expect(tsTrigger.locator(".cw-ts-mark")).toBeVisible();
  await tsTrigger.click();
  const tsCard = page.locator("[data-ts-hover-card]");
  await expect(tsCard).toBeVisible();
  await expect(tsCard.locator(".cw-ts-tile")).toHaveCount(0);
  await expect(tsCard.locator(".cw-ts-mark")).toBeVisible();
  const tsMetrics = await tsCard.evaluate((card) => {
    const cardRect = card.getBoundingClientRect();
    const rows = [...card.querySelectorAll("dl dd")].map((dd) => {
      const btn = dd.querySelector(".cw-ts-copy-value") as HTMLElement | null;
      const textNode = (btn?.firstElementChild as HTMLElement | null) || (dd as HTMLElement);
      const ddRect = dd.getBoundingClientRect();
      const textRect = textNode.getBoundingClientRect();
      const padLeft = btn ? parseFloat(getComputedStyle(btn).paddingLeft) : parseFloat(getComputedStyle(dd).paddingLeft);
      return {
        textLeft: btn ? textRect.left : ddRect.left + padLeft,
        rightOverflow: ddRect.right - cardRect.right,
      };
    });
    return { rows };
  });
  const baseLeft = tsMetrics.rows[0].textLeft;
  for (const row of tsMetrics.rows) {
    expect(Math.abs(row.textLeft - baseLeft)).toBeLessThanOrEqual(1);
    expect(row.rightOverflow).toBeLessThanOrEqual(0.5);
  }
  await page.keyboard.press("Escape");

  // 2. Sidebar ••• menu opens Edit Sandbox directly.
  const firstHead = page.locator(".cw-sidebar-slot .cw-rail-item").first().locator(".cw-rail-sandbox-head");
  await firstHead.hover();
  await firstHead.locator(".cw-rail-more").click();
  await page.locator("#rail-menu-popover").getByRole("menuitem", { name: /^Edit/ }).click();

  const editDialog = page.locator("#sandbox-ports");
  await expect(editDialog).toBeVisible();
  await expect(editDialog.locator(".cw-dialog-header [data-workspace-settings-title]")).toHaveText("Edit Machine");
  await expect(editDialog.locator(".cw-dialog-header .cw-dialog-close")).toBeVisible();
  await expect(editDialog.locator("footer.cw-dialog-actions")).toHaveCount(0);

  // Edit Sandbox matches Create Sandbox: top pill bar for Resources & Privacy,
  // full-bleed hairline-divided rows with icons (no card boxes), and radio Profile list.
  const editRowGapDelta = await editDialog.evaluate((dialog) => {
    const bar = dialog.querySelector("[data-launch-bar]");
    const list = dialog.querySelector("[data-workspace-settings-list]");
    const resources = bar?.querySelector('[data-workspace-detail-open="resources"]');
    const privacy = bar?.querySelector('[data-workspace-detail-open="privacy"]');
    const network = list?.querySelector('[data-workspace-detail-open="network"]');
    const networkStyle = network ? getComputedStyle(network) : null;
    const resourcesSvg = resources?.querySelector("svg")?.getBoundingClientRect();
    const privacySvg = privacy?.querySelector("svg")?.getBoundingClientRect();
    return {
      hasBar: Boolean(bar && resources && privacy),
      hasList: Boolean(list && network),
      networkBorderLeft: networkStyle ? parseFloat(networkStyle.borderLeftWidth) : -1,
      networkBorderRadius: networkStyle ? parseFloat(networkStyle.borderTopLeftRadius) : -1,
      networkHasLeadingIcon: Boolean(network?.querySelector(":scope > svg.cw-icon")),
      iconSizeDelta: resourcesSvg && privacySvg ? Math.abs(resourcesSvg.width - privacySvg.width) : 99,
      width: dialog.getBoundingClientRect().width,
    };
  });
  expect(editRowGapDelta.hasBar).toBe(true);
  expect(editRowGapDelta.hasList).toBe(true);
  expect(editRowGapDelta.networkBorderLeft).toBe(0);
  expect(editRowGapDelta.networkBorderRadius).toBe(0);
  expect(editRowGapDelta.networkHasLeadingIcon).toBe(true);
  expect(editRowGapDelta.iconSizeDelta).toBeLessThanOrEqual(1);

  // Drill into Credentials & secrets: fixed header updates, inline subheader stays hidden,
  // radio Profile list matches Create Sandbox, restart checkbox sits with Save sources.
  await editDialog.locator('[data-workspace-detail-open="sources"]').click();
  await expect(editDialog.locator("[data-workspace-settings-title]")).toHaveText("Credentials & secrets");
  await expect(editDialog.locator("[data-workspace-back]")).toBeVisible();
  await expect(editDialog.locator('[data-workspace-detail="sources"] .cw-sandbox-subpage-header')).toBeHidden();
  await expect(editDialog.locator('[data-workspace-detail="sources"] [name="credential_profile"]')).toBeHidden();
  await expect(editDialog.locator('[data-workspace-detail="sources"] input[name="profile_choice"]').first()).toBeVisible();
  await expect(editDialog.locator('[data-workspace-detail="sources"] footer.cw-sandbox-inline-actions [name="allow_restart"]')).toBeVisible();
  // Escape on a subpage navigates back to overview (matching Create Sandbox).
  await page.keyboard.press("Escape");
  await expect(editDialog).toBeVisible();
  await expect(editDialog.locator("[data-workspace-settings-overview]")).toBeVisible();

  // Drill into Resources (unified Resize in 3-column horizontal grid matching Create Sandbox).
  await editDialog.locator('[data-workspace-detail-open="resources"]').click();
  await expect(editDialog.locator("[data-workspace-settings-title]")).toHaveText("Resources");
  await expect(editDialog.locator('[data-workspace-detail="resources"] [name="cpu_millicores"]')).toBeVisible();
  const resizeColumnsAligned = await editDialog.evaluate((dialog) => {
    const cpu = dialog.querySelector('[data-workspace-detail="resources"] [name="cpu_millicores"]')?.getBoundingClientRect();
    const mem = dialog.querySelector('[data-workspace-detail="resources"] [name="memory_mb"]')?.getBoundingClientRect();
    const disk = dialog.querySelector('[data-workspace-detail="resources"] [name="disk_gb"]')?.getBoundingClientRect();
    return Boolean(cpu && mem && disk && Math.abs(cpu.top - mem.top) <= 1 && Math.abs(mem.top - disk.top) <= 1 && cpu.right < mem.left && mem.right < disk.left);
  });
  expect(resizeColumnsAligned).toBe(true);
  await editDialog.locator(".cw-dialog-header .cw-dialog-close").click();
  await expect(editDialog).toBeHidden();

  // 3. Create Sandbox quick-launch fixture: same width as Edit Sandbox, starts Empty, single-row pills, direct Sources/Privacy/Resources/Isolation drill-ins without Close/Done.
  await page.goto(`${origin}/reference/fixtures/create-sandbox-repository-picker.html`);
  const createCard = page.locator("#environment-create-card");
  await expect(createCard.locator('input[name="start_from"][value="empty"]')).toBeChecked();
  await expect(createCard.locator("#create-repositories-title")).toBeHidden();
  await expect(createCard.locator("#environment-preset")).toBeHidden();
  await expect(createCard.locator('[data-drawer-close]')).toBeVisible();
  const createChecks = await page.evaluate(() => {
    const card = document.querySelector("#environment-create-card")!;
    const resourcesBtn = card.querySelector('[data-sandbox-open="resources"]')!;
    const isolationBtn = card.querySelector('[data-sandbox-open="isolation"]')!;
    const privacyBtn = card.querySelector('[data-sandbox-open="privacy"]')!;
    const moreBtn = card.querySelector('[data-sandbox-open="more"]')!;
    const resourcesSvg = resourcesBtn.querySelector("svg")?.getBoundingClientRect();
    const isolationSvg = isolationBtn.querySelector("svg")?.getBoundingClientRect();
    const privacyUse = privacyBtn.querySelector("use");
    const privacySvg = privacyUse?.closest("svg")?.getBoundingClientRect();
    const startStrip = card.querySelector('[data-launch-options="start_from"]')!;
    const startStyle = getComputedStyle(startStrip);
    const startPills = [...startStrip.querySelectorAll(".cw-sandbox-policy-option")].map((el) => el.getBoundingClientRect());
    return {
      width: card.getBoundingClientRect().width,
      overflowsX: card.scrollWidth > card.clientWidth + 1,
      resourcesVisible: resourcesBtn.getBoundingClientRect().height > 0,
      isolationVisible: isolationBtn.getBoundingClientRect().height > 0,
      moreVisible: moreBtn.getBoundingClientRect().height > 0,
      privacyIconHref: privacyUse?.getAttribute("href") || "",
      privacyIconSize: privacySvg ? Math.min(privacySvg.width, privacySvg.height) : 0,
      resourcesIconSize: resourcesSvg ? Math.min(resourcesSvg.width, resourcesSvg.height) : 0,
      isolationIconSize: isolationSvg ? Math.min(isolationSvg.width, isolationSvg.height) : 0,
      startPadLeft: Number.parseFloat(startStyle.paddingLeft),
      startPadRight: Number.parseFloat(startStyle.paddingRight),
      startGap1: startPills.length >= 2 ? startPills[1].left - startPills[0].right : 0,
      startGap2: startPills.length >= 3 ? startPills[2].left - startPills[1].right : 0,
    };
  });
  expect(Math.abs(createChecks.width - editRowGapDelta.width)).toBeLessThanOrEqual(1);
  expect(createChecks.overflowsX).toBe(false);
  expect(createChecks.resourcesVisible).toBe(true);
  expect(createChecks.isolationVisible).toBe(true);
  expect(createChecks.moreVisible).toBe(true);
  expect(createChecks.privacyIconHref).toBe("../../assets/icons.svg#icon-eye-off");
  expect(createChecks.privacyIconSize).toBeGreaterThanOrEqual(11);
  expect(Math.abs(createChecks.privacyIconSize - createChecks.resourcesIconSize)).toBeLessThanOrEqual(1);
  expect(Math.abs(createChecks.privacyIconSize - createChecks.isolationIconSize)).toBeLessThanOrEqual(1);
  expect(createChecks.startPadLeft).toBeGreaterThan(0);
  expect(Math.abs(createChecks.startPadLeft - createChecks.startPadRight)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(createChecks.startGap1 - createChecks.startPadLeft)).toBeLessThanOrEqual(1);
  expect(Math.abs(createChecks.startGap2 - createChecks.startPadLeft)).toBeLessThanOrEqual(1);
  await expect(createCard.locator('[data-sandbox-open="privacy"] [data-sandbox-summary]')).toHaveText("Private");

  const resourcesBtn = createCard.locator('[data-sandbox-open="resources"]');
  await expect(resourcesBtn).toBeVisible();
  await expect(createCard.locator('[data-sandbox-detail="resources"]')).toBeHidden();
  await resourcesBtn.click();
  await expect(createCard.locator("[data-sandbox-settings-title]")).toHaveText("Resources");
  await expect(createCard.locator('[data-sandbox-detail="resources"]')).toBeVisible();
  await expect(createCard.locator('[data-sandbox-detail="isolation"]')).toBeVisible();
  await expect(createCard.locator("[data-drawer-close]")).toBeHidden();
  await expect(createCard.getByRole("button", { name: "Done", exact: true })).toHaveCount(0);
  await createCard.locator("[data-sandbox-back]").click();
  await expect(createCard.locator("[data-drawer-close]")).toBeVisible();

  const sourcesBtn = createCard.locator('[data-sandbox-open="sources"]');
  await expect(sourcesBtn).toBeVisible();
  await expect(createCard.locator('[data-sandbox-detail="sources"]')).toBeHidden();
  await sourcesBtn.click();
  await expect(createCard.locator("[data-sandbox-settings-title]")).toHaveText("Credentials & secrets");
  await expect(createCard.locator('[data-sandbox-detail="sources"]')).toBeVisible();
  await expect(createCard.locator('[name="credential_profile"]')).toBeHidden();
  await expect(createCard.locator('input[name="profile_choice"]').first()).toBeVisible();
  await expect(createCard.locator("[data-drawer-close]")).toBeHidden();
  await createCard.locator("[data-sandbox-back]").click();
  await expect(createCard.locator("[data-sandbox-settings-title]")).toHaveText("Create Machine");

  const isolationBtn = createCard.locator('[data-sandbox-open="isolation"]');
  await expect(isolationBtn).toBeVisible();
  await expect(isolationBtn.locator("[data-sandbox-summary]")).toHaveText("Standard");
  await expect(createCard.locator('[data-sandbox-detail="isolation"]')).toBeHidden();
  await createCard.locator("#environment-name").fill("amber-cedar-gvisor");
  await expectCreateDraftSaved(page);
  await isolationBtn.click();
  await expect(createCard.locator("[data-sandbox-settings-title]")).toHaveText("Resources");
  await expect(createCard.locator('[data-sandbox-detail="resources"]')).toBeVisible();
  await expect(createCard.locator('[data-sandbox-detail="isolation"]')).toBeVisible();
  const isolationStripChecks = await createCard.evaluate((card) => {
    const strip = card.querySelector('[data-launch-options="isolation_choice"]')!;
    const style = getComputedStyle(strip);
    const pills = [...strip.querySelectorAll(".cw-sandbox-policy-option")].map((el) => el.getBoundingClientRect());
    return {
      padLeft: Number.parseFloat(style.paddingLeft),
      padRight: Number.parseFloat(style.paddingRight),
      gap1: pills.length >= 2 ? pills[1].left - pills[0].right : 0,
      gap2: pills.length >= 3 ? pills[2].left - pills[1].right : 0,
    };
  });
  expect(isolationStripChecks.padLeft).toBeGreaterThan(0);
  expect(Math.abs(isolationStripChecks.padLeft - isolationStripChecks.padRight)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(isolationStripChecks.gap1 - isolationStripChecks.padLeft)).toBeLessThanOrEqual(1);
  expect(Math.abs(isolationStripChecks.gap2 - isolationStripChecks.padLeft)).toBeLessThanOrEqual(1);
  await expect(createCard.locator("#environment-isolation-tier")).toBeHidden();
  await expect(createCard.locator("[data-drawer-close]")).toBeHidden();
  await createCard.locator('input[name="isolation_choice"][value="gvisor"]').check();
  await expect(createCard.locator("#environment-isolation-tier")).toHaveValue("gvisor");
  await createCard.locator("[data-sandbox-back]").click();
  await expect(createCard.locator("[data-sandbox-settings-title]")).toHaveText("Create Machine");
  await expect(isolationBtn).toBeFocused();
  await expect(isolationBtn.locator("[data-sandbox-summary]")).toHaveText("gVisor");
  await expect(createCard.locator("[data-create-draft-status]")).toHaveText("");
  await expect(createCard.locator("[data-create-draft-status]")).not.toHaveAttribute("role", "alert");
  await expectCreateDraftSaved(page);
  const submittedIsolation = await createCard.locator("[data-environment-form]").evaluate(
    (form: HTMLFormElement) => new FormData(form).get("isolation_tier"),
  );
  expect(submittedIsolation).toBe("gvisor");
});

test("Create Sandbox Isolation secondary screen stays active under presets and updates on snapshot/host constraints", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/create-sandbox-snapshot.html`);

  const card = page.locator("#environment-create-card");
  const isolationBtn = card.locator('[data-sandbox-open="isolation"]');
  const moreBtn = card.locator('[data-sandbox-open="more"]');
  await expect(card.locator('input[name="start_from"][value="snapshot"]')).toBeChecked();
  await expect(isolationBtn).toBeVisible();
  await expect(moreBtn).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(await card.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);

  // Snapshot selected by default disables Confidential while allowing gVisor, and shows Resources alongside Isolation.
  await isolationBtn.click();
  await expect(card.locator("[data-sandbox-settings-title]")).toHaveText("Resources");
  await expect(card.locator('[data-sandbox-detail="resources"]')).toBeVisible();
  await expect(card.locator('[data-sandbox-detail="isolation"]')).toBeVisible();
  await expect(card.locator("[data-drawer-close]")).toBeHidden();
  await expect(card.locator('input[name="isolation_choice"][value="confidential"]')).toBeDisabled();
  await expect(card.locator('#environment-isolation-tier option[value="confidential"]')).toBeDisabled();
  await card.locator('input[name="isolation_choice"][value="gvisor"]').check();
  await expect(card.locator("#environment-isolation-tier")).toHaveValue("gvisor");
  await card.locator("[data-sandbox-back]").click();
  await expect(isolationBtn).toBeFocused();
  await expect(isolationBtn.locator("[data-sandbox-summary]")).toHaveText("gVisor");

  // Selecting a preset via the Presets screen hides manual Resources while keeping Isolation visible and active.
  await card.locator('[data-sandbox-open="presets"]').click();
  await expect(card.locator("[data-drawer-close]")).toBeHidden();
  await card.locator('input[name="preset_choice"][value="preset-compute"]').check();
  await expect(card.locator("#environment-preset")).toHaveValue("preset-compute");
  await card.locator("[data-sandbox-back]").click();
  await expect(card.locator('[data-sandbox-open="resources"]')).toBeHidden();
  await expect(isolationBtn).toBeVisible();
  await expect(isolationBtn.locator("[data-sandbox-summary]")).toHaveText("gVisor");

  // Under a preset, opening Isolation shows Placement and Isolation while manual Resources stays hidden.
  await isolationBtn.click();
  await expect(card.locator('[data-sandbox-detail="isolation"]')).toBeVisible();
  await expect(card.locator('[data-sandbox-detail="resources"]')).toBeHidden();

  // Switching placement to an enrolled host resets isolation to Standard and disables non-standard tiers.
  await card.locator("#environment-placement").selectOption("host:host-1");
  await expect(card.locator('input[name="isolation_choice"][value="gvisor"]')).toBeDisabled();
  await expect(card.locator('input[name="isolation_choice"][value="confidential"]')).toBeDisabled();
  await expect(card.locator('#environment-isolation-tier option[value="gvisor"]')).toBeDisabled();
  await expect(card.locator('#environment-isolation-tier option[value="confidential"]')).toBeDisabled();
  await card.locator("[data-sandbox-back]").click();
  await expect(isolationBtn.locator("[data-sandbox-summary]")).toHaveText("Standard");
  const submitted = await card.locator("[data-environment-form]").evaluate(
    (form: HTMLFormElement) => new FormData(form).get("isolation_tier"),
  );
  expect(submitted).toBe("standard");
});

test("Create Sandbox quick launch handles Start from, presets, profiles, More settings nesting, and responsive fit", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/create-sandbox-repository-picker.html`);

  const card = page.locator("#environment-create-card");
  const form = card.locator("[data-environment-form]");
  const back = card.locator("[data-sandbox-back]");
  const close = card.locator("[data-drawer-close]");
  const createSubmit = card.locator('[data-create-footer] button[type="submit"]');

  const assertFits = async () => {
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(await card.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
  };

  // Overview starts Empty with Name, Preset, Start from, single-row pills, Sources, More, Close, and Create.
  await expect(card.locator("#environment-name")).toBeVisible();
  await expect(card.locator('[data-sandbox-open="presets"]')).toBeVisible();
  await expect(card.locator("#environment-preset")).toBeHidden();
  await expect(card.locator('input[name="start_from"][value="empty"]')).toBeChecked();
  await expect(card.locator("#environment-snapshot")).toBeHidden();
  await expect(card.getByRole("button", { name: "Add repository", exact: true })).toBeHidden();
  await expect(card.locator('[data-sandbox-open="resources"]')).toBeVisible();
  await expect(card.locator('[data-sandbox-open="isolation"]')).toBeVisible();
  await expect(card.locator('[data-sandbox-open="privacy"]')).toBeVisible();
  await expect(card.locator('[data-sandbox-open="image"]:visible')).toHaveCount(1);
  await expect(card.locator('[data-sandbox-open="sources"]')).toBeVisible();
  await expect(card.locator('[data-sandbox-open="more"]')).toBeVisible();
  await expect(card.locator('[data-sandbox-open="wallpaper"]')).toBeHidden();
  await expect(card.locator('[data-sandbox-detail="wallpaper"]')).toBeHidden();
  await expect(back).toBeHidden();
  await expect(close).toBeVisible();
  await expect(createSubmit).toBeVisible();
  await assertFits();
  // Name and Preset share one row on desktop (> 768px) and stack into one column on mobile.
  const nameAndPreset = await card.evaluate((node) => {
    const nameField = node.querySelector('#environment-name')!.closest(".cw-field")!.getBoundingClientRect();
    const presetField = node.querySelector("[data-create-preset]")!.getBoundingClientRect();
    return {
      sameRow: Math.abs(nameField.top - presetField.top) <= 2,
      stacked: presetField.top >= nameField.bottom - 1,
    };
  });
  if ((page.viewportSize()?.width ?? 0) > 768) expect(nameAndPreset.sameRow).toBe(true);
  else expect(nameAndPreset.stacked).toBe(true);

  // Start from Repositories reveals Add repository; switching to Empty omits repositories from submission.
  await card.locator('input[name="start_from"][value="repositories"]').check();
  await expect(card.getByRole("button", { name: "Add repository", exact: true })).toBeVisible();
  await card.getByRole("button", { name: "Add repository", exact: true }).click();
  const picker = card.locator("[data-sandbox-repository-picker]");
  await picker.getByRole("button", { name: /codewiresh\/docs/ }).click();
  await expect(card.locator("[data-repository-row]")).toHaveCount(1);
  await card.locator('input[name="start_from"][value="empty"]').check();
  await expect(card.getByRole("button", { name: "Add repository", exact: true })).toBeHidden();
  const emptyRepoEntries = await form.evaluate((node: HTMLFormElement) =>
    [...new FormData(node).keys()].filter((key) => key.startsWith("repo_url_")),
  );
  expect(emptyRepoEntries).toEqual([]);

  // Return to Repositories, set a custom image, then switch to Snapshot and check both image controls lock.
  await card.locator('input[name="start_from"][value="repositories"]').check();
  await expect(card.locator("[data-repository-row]")).toHaveCount(1);
  const overviewImagePill = card.locator('[data-sandbox-open="image"]:visible').first();
  await overviewImagePill.click();
  await expect(close).toBeHidden();
  await expect(createSubmit).toBeHidden();
  await card.locator('input[name="image_choice"][value=""]').check();
  await expect(card.locator("#environment-image")).toBeFocused();
  await card.locator("#environment-image").fill("python:3.12-slim");
  await back.click();
  await expect(overviewImagePill).toBeFocused();
  await expect(overviewImagePill).toHaveAccessibleName("Custom image");

  await card.locator('input[name="start_from"][value="snapshot"]').check();
  await expect(card.locator("#environment-snapshot")).toBeVisible();
  await card.locator("#environment-snapshot").selectOption("snap-1");
  await expect(overviewImagePill).toBeDisabled();
  await expect(overviewImagePill).toHaveAccessibleName("From snapshot");
  await expect(card.locator("#environment-image")).toBeDisabled();
  await card.locator('[data-sandbox-open="more"]').click();
  await expect(card.locator('[data-sandbox-detail="more"] [data-sandbox-open="image"]')).toBeDisabled();
  await back.click();

  // Returning to Repositories restores the previous custom image and repository rows.
  await card.locator('input[name="start_from"][value="repositories"]').check();
  await expect(overviewImagePill).toBeEnabled();
  await expect(card.locator("#environment-image")).toBeEnabled();
  await expect(card.locator("#environment-image")).toHaveValue("python:3.12-slim");
  await expect(card.locator("[data-repository-row]")).toHaveCount(1);

  // Preset drill-in updates hidden #environment-preset and restores manual controls when cleared.
  const presetBtn = card.locator('[data-sandbox-open="presets"]');
  await presetBtn.click();
  await expect(close).toBeHidden();
  await expect(createSubmit).toBeHidden();
  await assertFits();
  await card.locator('input[name="preset_choice"][value="team-web"]').check();
  await expect(card.locator("#environment-preset")).toHaveValue("team-web");
  await back.click();
  await expect(presetBtn).toBeFocused();
  await expect(presetBtn.locator("[data-sandbox-summary]")).toContainText("Team web");
  await expect(card.locator('[data-sandbox-open="resources"]')).toBeHidden();
  await presetBtn.click();
  await card.locator('input[name="preset_choice"][value=""]').check();
  await back.click();
  await expect(card.locator('[data-sandbox-open="resources"]')).toBeVisible();

  // Resources keeps CPU, Memory and Disk on one 3-column row with Delete after below at both desktop and mobile widths.
  const resourcesBtn = card.locator('[data-launch-bar] [data-sandbox-open="resources"]');
  await resourcesBtn.click();
  await expect(close).toBeHidden();
  await assertFits();
  const resourceTops = await card.locator(".cw-create-resources > .cw-field").evaluateAll((fields) =>
    fields.map((field) => Math.round(field.getBoundingClientRect().top)),
  );
  expect(resourceTops).toHaveLength(4);
  expect([resourceTops[0] === resourceTops[1], resourceTops[1] === resourceTops[2], resourceTops[3] > resourceTops[0]]).toEqual([
    true,
    true,
    true,
  ]);
  await back.click();
  await expect(resourcesBtn).toBeFocused();

  // Credentials & secrets mirrors hidden profile select with profile_choice radios.
  const sourcesBtn = card.locator('[data-sandbox-open="sources"]');
  await sourcesBtn.click();
  await expect(close).toBeHidden();
  await expect(card.locator('[name="credential_profile"]')).toBeHidden();
  await card.locator('input[name="profile_choice"][value="8c196754-8a2c-4636-8348-3470472185b9@3"]').check();
  await expect(card.locator('[name="credential_profile"]')).toHaveValue("8c196754-8a2c-4636-8348-3470472185b9@3");
  await assertFits();
  await back.click();
  await expect(sourcesBtn).toBeFocused();
  await expect(sourcesBtn.locator("[data-sandbox-summary]")).toContainText("work");

  // More settings groups secondary rows, supports nested Back via keyboard, and summarizes active choices on one line.
  const moreBtn = card.locator('[data-sandbox-open="more"]');
  await moreBtn.focus();
  await page.keyboard.press("Enter");
  const moreDetail = card.locator('[data-sandbox-detail="more"]');
  await expect(moreDetail).toBeVisible();
  await expect(close).toBeHidden();
  await expect(createSubmit).toBeHidden();
  for (const key of ["network", "mesh", "ports", "tailscale", "image", "runtime", "wallpaper"]) {
    await expect(moreDetail.locator(`[data-sandbox-open="${key}"]`)).toBeVisible();
  }
  await assertFits();

  // Desktop wallpaper lives inside More settings, defaults to Anime, and summarizes non-default Black.
  const moreWallpaperBtn = moreDetail.locator('[data-sandbox-open="wallpaper"]');
  await expect(moreWallpaperBtn).toContainText("Anime");
  await moreWallpaperBtn.click();
  const wallpaperDetail = card.locator('[data-sandbox-detail="wallpaper"]');
  await expect(wallpaperDetail).toBeVisible();
  await expect(card.locator("[data-sandbox-settings-title]")).toHaveText("Desktop wallpaper");
  await wallpaperDetail.locator('input[name="desktop_wallpaper"][value="black"]').check();
  await back.click();
  await expect(moreDetail).toBeVisible();
  await expect(moreWallpaperBtn).toBeFocused();
  await expect(moreWallpaperBtn).toContainText("Black");

  // Mesh Network custom name input stays hidden for None/existing networks, reveals for Custom, and aligns flush left.
  const moreMeshBtn = moreDetail.locator('[data-sandbox-open="mesh"]');
  await moreMeshBtn.click();
  const meshDetail = card.locator('[data-sandbox-detail="mesh"]');
  await expect(meshDetail).toBeVisible();
  const meshCustomFields = meshDetail.locator("[data-mesh-custom-fields]");
  await expect(meshCustomFields).toBeHidden();
  await meshDetail.locator('input[name="mesh_network_selection"][value="net:team-mesh"]').check();
  await expect(meshCustomFields).toBeHidden();
  await meshDetail.locator('input[name="mesh_network_selection"][value="custom"]').check();
  await expect(meshCustomFields).toBeVisible();
  const meshAlign = await meshDetail.evaluate((section) => {
    const list = section.querySelector(".cw-ts-option-list")!.getBoundingClientRect();
    const fields = section.querySelector("[data-mesh-custom-fields]")!.getBoundingClientRect();
    const input = section.querySelector("#create-mesh-network-custom")!.getBoundingClientRect();
    return {
      fieldsDelta: Math.abs(fields.left - list.left),
      inputDelta: Math.abs(input.left - list.left),
    };
  });
  expect(meshAlign.fieldsDelta).toBeLessThanOrEqual(1);
  expect(meshAlign.inputDelta).toBeLessThanOrEqual(1);
  await meshDetail.locator('input[name="mesh_network_selection"][value=""]').check();
  await expect(meshCustomFields).toBeHidden();
  await back.click();
  await expect(moreDetail).toBeVisible();

  const morePortsBtn = moreDetail.locator('[data-sandbox-open="ports"]');
  await morePortsBtn.click();
  await expect(card.locator('[data-sandbox-detail="ports"]')).toBeVisible();
  await expect(close).toBeHidden();
  await card.getByRole("button", { name: "Add", exact: true }).click();
  await card.getByLabel("Internal port", { exact: true }).fill("3000");
  await card.getByLabel("Preview label", { exact: true }).fill("web");
  await back.focus();
  await page.keyboard.press("Enter");
  await expect(moreDetail).toBeVisible();
  await expect(morePortsBtn).toBeFocused();
  await expect(morePortsBtn).toContainText("3000");
  await expect(back).toBeVisible();
  await expect(close).toBeHidden();

  await back.focus();
  await page.keyboard.press("Enter");
  await expect(moreBtn).toBeFocused();
  await expect(back).toBeHidden();
  await expect(close).toBeVisible();
  await expect(createSubmit).toBeVisible();
  await expect(moreBtn.locator("[data-sandbox-summary]")).toContainText("Ports: 3000");
  await expect(moreBtn.locator("[data-sandbox-summary]")).toContainText("Desktop wallpaper: Black");
  await expect(moreBtn.locator("[data-sandbox-summary]")).toHaveCSS("white-space", "nowrap");
  const submittedWallpaper = await form.evaluate((node: HTMLFormElement) => new FormData(node).get("desktop_wallpaper"));
  expect(submittedWallpaper).toBe("black");
  await assertFits();
});

test("Create Sandbox clears an environment when the secrets project changes", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Requires the design fixtures");
  const project = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
  const environment = "36e6c0e0-664b-4bdb-97ba-69c370433c97";
  await page.route("**/_fragments/secret-project-environments", async (route) => {
    expect(new URLSearchParams(route.request().postData() || "").get("secret_project")).toBe(project);
    await route.fulfill({
      contentType: "text/html",
      body: `<label>Project environment<select name="secret_project_environment">
        <option value="">Project defaults only</option><option value="${environment}">Staging</option></select></label>`,
    });
  });
  await page.goto(`${origin}/reference/fixtures/create-sandbox-repository-picker.html`);
  const card = page.locator("#environment-create-card");
  const sources = card.locator('[data-sandbox-open="sources"]');
  await sources.click();
  const select = card.getByRole("combobox", { name: "Select a secrets project:", exact: true });
  const choice = card.getByLabel("Project environment");
  await expect(choice).toHaveCount(0);
  await select.selectOption(project);
  await choice.selectOption(environment);
  expect(await card.evaluate((dialog) => {
    const body = dialog.querySelector(".cw-drawer-body")!;
    return body.scrollWidth <= body.clientWidth && dialog.getBoundingClientRect().right <= innerWidth;
  })).toBe(true);
  await card.locator("[data-sandbox-back]").click();
  await expect(sources).toContainText("backend-api / Staging");
  await sources.click();
  await expect(choice).toHaveValue(environment);
  await select.selectOption("");
  await expect(choice).toHaveCount(0);
  const fields = await card.locator("form").evaluate((form: HTMLFormElement) => [...new FormData(form).keys()]);
  expect(fields).not.toContain("secret_project_environment");
  expect(fields).not.toContain("start_from");
  expect(fields).not.toContain("profile_choice");
});

test("Create Sandbox Isolation shows Coming soon and beta contact only for unavailable entitlements", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const fixtureUrl = `${origin}/reference/fixtures/create-sandbox-repository-picker.html`;

  for (const scenario of [
    { name: "neither", gvisor: false, confidential: false },
    { name: "gvisor-only", gvisor: true, confidential: false },
    { name: "confidential-only", gvisor: false, confidential: true },
    { name: "both", gvisor: true, confidential: true },
  ] as const) {
    await page.unroute(fixtureUrl);
    await page.route(fixtureUrl, async (route) => {
      const response = await route.fetch();
      let html = await response.text();
      if (!scenario.gvisor) {
        html = html.replace(/<option value="gvisor"[^>]*>.*?<\/option>/, "");
      }
      if (!scenario.confidential) {
        html = html.replace(/<option value="confidential"[^>]*>.*?<\/option>/, "");
      }
      await route.fulfill({ response, body: html });
    });

    await page.goto(fixtureUrl);
    const card = page.locator("#environment-create-card");
    await card.locator('[data-sandbox-open="isolation"]').click();
    const isolation = card.locator('[data-sandbox-detail="isolation"]');
    await expect(isolation).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(await card.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);

    const gvisorRadio = isolation.locator('input[name="isolation_choice"][value="gvisor"]');
    const confidentialRadio = isolation.locator('input[name="isolation_choice"][value="confidential"]');
    if (scenario.gvisor) await expect(gvisorRadio).toBeEnabled();
    else await expect(gvisorRadio).toBeDisabled();
    if (scenario.confidential) await expect(confidentialRadio).toBeEnabled();
    else await expect(confidentialRadio).toBeDisabled();

    const expectedUnavailable = Number(!scenario.gvisor) + Number(!scenario.confidential);
    if (expectedUnavailable === 0) {
      await expect(isolation).not.toContainText("Coming soon");
      await expect(isolation.locator('a[href^="mailto:support@codewire.sh"]')).toHaveCount(0);
    } else {
      await expect(isolation).toContainText("Coming soon");
      await expect(isolation.locator('a[href^="mailto:support@codewire.sh"]').first()).toBeVisible();
    }
  }
});

test("sidebar VM metadata keeps equal spacing and ellipsis indicators render unsquished", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1280, height: 820 });
  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);

  const sidebar = page.locator(".cw-sidebar-slot");
  const core = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="codewire-core"]');
  await expect(core.locator(".cw-rail-count")).toHaveText("4");
  await expect(core.locator(".cw-rail-working-dots")).toBeVisible();

  const metrics = await page.evaluate(() => {
    const root = document.querySelector(".cw-sidebar-slot")!;
    const item = root.querySelector('.cw-rail-item[data-rail-sandbox-name="codewire-core"]')!;
    const count = item.querySelector(".cw-rail-count")!.getBoundingClientRect();
    const visibility = item.querySelector(".cw-rail-visibility")!.getBoundingClientRect();
    const dot = item.querySelector(".cw-rail-sandbox-head .cw-rail-dot")!.getBoundingClientRect();
    const sessionDot = item.querySelector(".cw-rail-session-dot")!.getBoundingClientRect();
    const workingDots = Array.from(item.querySelectorAll<HTMLElement>(".cw-rail-working-dots > span"));
    const workingStyle = getComputedStyle(item.querySelector(".cw-rail-working-dots")!);
    const workingDotStyle = getComputedStyle(workingDots[0]);
    const railMoreIcon = item.querySelector(".cw-rail-more > .cw-icon")!.getBoundingClientRect();
    const wsMoreIcon = document.querySelector(".cw-workspace-more > .cw-icon")?.getBoundingClientRect() ?? null;
    const workingDotRects = workingDots.map((d) => d.getBoundingClientRect());
    return {
      countToVisibility: visibility.left - count.right,
      visibilityToDot: dot.left - visibility.right,
      dotAnchorDelta: Math.abs((dot.left + dot.width / 2) - (sessionDot.left + sessionDot.width / 2)),
      workingDotCount: workingDots.length,
      workingDotSize: Number.parseFloat(workingDotStyle.width),
      workingDotGap: Number.parseFloat(workingStyle.columnGap || workingStyle.gap),
      workingGapDelta: Math.abs((workingDotRects[1].left - workingDotRects[0].right) - (workingDotRects[2].left - workingDotRects[1].right)),
      railMoreWidth: railMoreIcon.width,
      railMoreHeight: railMoreIcon.height,
      wsMoreWidth: wsMoreIcon?.width ?? null,
      wsMoreHeight: wsMoreIcon?.height ?? null,
    };
  });

  expect(Math.abs(metrics.countToVisibility - metrics.visibilityToDot)).toBeLessThanOrEqual(0.5);
  expect(metrics.countToVisibility).toBeCloseTo(8, 0);
  expect(metrics.dotAnchorDelta).toBeLessThanOrEqual(0.5);
  expect(metrics.workingDotCount).toBe(3);
  expect(metrics.workingDotSize).toBeCloseTo(3, 1);
  expect(metrics.workingDotGap).toBeCloseTo(3, 1);
  expect(metrics.workingGapDelta).toBeLessThanOrEqual(0.1);
  expect(metrics.railMoreWidth).toBeCloseTo(16, 0);
  expect(metrics.railMoreHeight).toBeCloseTo(16, 0);
  if (metrics.wsMoreWidth !== null) {
    expect(metrics.wsMoreWidth).toBeCloseTo(16, 0);
    expect(metrics.wsMoreHeight).toBeCloseTo(16, 0);
  }

  // Also check workspace More actions icon on terminal-tabs.html (button width 30px, icon stays 16px).
  await page.goto(`${origin}/reference/fixtures/terminal-tabs.html`);
  const terminalMore = await page.locator(".cw-workspace-more > .cw-icon").boundingBox();
  expect(terminalMore).not.toBeNull();
  expect(terminalMore!.width).toBeCloseTo(16, 0);
  expect(terminalMore!.height).toBeCloseTo(16, 0);
});

test("cw-morph preserves rail scrollTop, item identity, and client sessions across HTMX rail swaps (#7515)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const fixtureUrl = `${origin}/reference/fixtures/sidebar-sessions.html`;
  await page.route("**/__test-htmx.js", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/javascript", body: HTMX_SCRIPT });
  });
  let railFragment = "";
  await page.route(fixtureUrl, async (route) => {
    const response = await route.fetch();
    let html = await response.text();
    html = html.replace(
      '<script src="../../dashboard.js" defer></script>',
      '<script src="/__test-htmx.js" defer></script>\n  <script src="../../dashboard.js" defer></script>',
    );
    html = html.replace(
      'class="cw-console-rail" data-sandbox-rail',
      'class="cw-console-rail" hx-get="/example-org/_fragments/sandbox-rail" hx-trigger="sandbox-rail-refresh" hx-swap="innerHTML" data-sandbox-rail',
    );
    await route.fulfill({ status: 200, contentType: "text/html", body: html });
  });
  await page.route("**/example-org/_fragments/sandbox-rail", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html", body: railFragment });
  });

  await page.setViewportSize({ width: 1280, height: 420 });
  await page.goto(fixtureUrl, { waitUntil: "domcontentloaded" });
  const sidebar = page.locator(".cw-sidebar-slot");
  const rail = sidebar.locator("[data-sandbox-rail]");
  const coreItem = sidebar.locator('.cw-rail-item[data-rail-sandbox-name="codewire-core"]');
  await expect(coreItem.locator(".cw-rail-session")).toHaveCount(4);

  // Build server fragment with empty <ul data-rail-sessions> (as server renders it) and one updated sibling tone.
  railFragment = await rail.evaluate((node) => {
    const clone = node.cloneNode(true) as HTMLElement;
    clone.querySelectorAll("[data-rail-sessions]").forEach((ul) => ul.replaceChildren());
    const amber = clone.querySelector('.cw-rail-item[data-rail-sandbox-name="amber-loop"] .cw-rail-dot') as HTMLElement | null;
    if (amber) amber.dataset.tone = "warning";
    return clone.innerHTML;
  });

  await rail.evaluate((node) => {
    node.scrollTop = 40;
    const core = node.querySelector('.cw-rail-item[data-rail-sandbox-name="codewire-core"]') as HTMLElement & { __cwPreserved?: boolean };
    core.__cwPreserved = true;
    const firstSession = core.querySelector(".cw-rail-session") as HTMLElement & { __cwSessionPreserved?: boolean };
    firstSession.__cwSessionPreserved = true;
  });

  await rail.evaluate((node) => node.dispatchEvent(new CustomEvent("sandbox-rail-refresh")));
  await expect(sidebar.locator('.cw-rail-item[data-rail-sandbox-name="amber-loop"] .cw-rail-dot')).toHaveAttribute("data-tone", "warning");

  const result = await rail.evaluate((node) => {
    const core = node.querySelector('.cw-rail-item[data-rail-sandbox-name="codewire-core"]') as HTMLElement & { __cwPreserved?: boolean };
    const firstSession = core?.querySelector(".cw-rail-session") as (HTMLElement & { __cwSessionPreserved?: boolean }) | null;
    return {
      itemPreserved: core?.__cwPreserved === true,
      sessionPreserved: firstSession?.__cwSessionPreserved === true,
      scrollTop: node.scrollTop,
    };
  });
  expect(result.itemPreserved).toBe(true);
  expect(result.sessionPreserved).toBe(true);
  expect(result.scrollTop).toBeGreaterThan(0);
});

test("sidebar rail SWR cache evicts stale entry when rail transitions to empty state (#7515)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`, { waitUntil: "domcontentloaded" });
  const slug = await page.locator(".cw-sidebar-slot .cw-console-sandboxes").getAttribute("data-rail-slug");
  expect(slug).toBeTruthy();
  const key = `codewire.swr.v1:rail:${slug}`;
  await page.evaluate((k) => {
    window.sessionStorage.setItem(k, JSON.stringify({ html: '<ul class="cw-rail-list"><li>stale</li></ul>', at: Date.now() }));
  }, key);

  await page.locator(".cw-sidebar-slot [data-sandbox-rail]").evaluate((rail) => {
    const empty = document.createElement("p");
    empty.className = "cw-rail-status";
    empty.textContent = "No Sandboxes yet";
    rail.replaceChildren(empty);
    rail.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
  });

  expect(await page.evaluate((k) => window.sessionStorage.getItem(k), key)).toBeNull();
  expect(await page.evaluate((k) => window.localStorage.getItem(k), key)).toBeNull();
});

test("SSR sidebar rail seeds actor-scoped SWR cache, hydrates across new tabs, and isolates across accounts (#7893)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const dashboardJs = readFileSync(new URL("../../../packages/codewire-design/dashboard.js", import.meta.url), "utf8");
  const slug = "synthetic-org";
  const actorA = "acct-alice";
  const actorB = "acct-bob";
  const keyA = `codewire.swr.v1:actor:${actorA}:rail:${slug}`;
  const legacyKey = `codewire.swr.v1:rail:${slug}`;

  // 1. User A loads an SSR-rendered sidebar rail with data-account-id: seeds actor-scoped sessionStorage + localStorage.
  await page.route(`${origin}/synthetic-swr-actor-a-ssr/`, (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: `<!doctype html><html><body>
      <aside class="cw-sidebar-slot">
        <nav class="cw-sidebar cw-console-sidebar" data-account-id="${actorA}">
          <section class="cw-console-sandboxes" data-rail-slug="${slug}">
            <div class="cw-console-rail" data-sandbox-rail data-rail-loading="false">
              <ul class="cw-rail-list">
                <li class="cw-rail-item" data-rail-sandbox-id="sb-private-a" data-rail-sandbox-name="alice-private">
                  <div class="cw-rail-sandbox-head"><a class="cw-rail-row" href="/${slug}/sb-private-a/"><span class="cw-rail-name">alice-private</span></a></div>
                </li>
              </ul>
            </div>
          </section>
        </nav>
      </aside>
      <script>${dashboardJs}</script>
    </body></html>`,
  }));
  await page.goto(`${origin}/synthetic-swr-actor-a-ssr/`, { waitUntil: "domcontentloaded" });
  const seeded = await page.evaluate((k) => ({
    session: Boolean(window.sessionStorage.getItem(k)),
    local: Boolean(window.localStorage.getItem(k)),
  }), keyA);
  expect(seeded.session).toBe(true);
  expect(seeded.local).toBe(true);

  // 2. User A opens a new tab (empty sessionStorage, populated localStorage) on a shell-first page -> instant hydration.
  await page.evaluate(() => window.sessionStorage.clear());
  await page.route(`${origin}/synthetic-swr-actor-a-tab/`, (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: `<!doctype html><html><body>
      <aside class="cw-sidebar-slot">
        <nav class="cw-sidebar cw-console-sidebar" data-account-id="${actorA}">
          <section class="cw-console-sandboxes" data-rail-slug="${slug}">
            <div class="cw-console-rail" data-sandbox-rail data-rail-loading="true">
              <p class="cw-rail-status" role="status">Loading Sandboxes…</p>
            </div>
          </section>
        </nav>
      </aside>
      <script>${dashboardJs}</script>
    </body></html>`,
  }));
  await page.goto(`${origin}/synthetic-swr-actor-a-tab/`, { waitUntil: "domcontentloaded" });
  await expect(page.locator(".cw-sidebar-slot .cw-rail-list .cw-rail-item")).toContainText("alice-private");
  await expect(page.locator(".cw-sidebar-slot [data-sandbox-rail]")).not.toContainText("Loading Sandboxes…");

  // 3. Cross-actor isolation: User A closes without signing out; User B signs in on the same shared browser.
  //    User B must NEVER see User A's private sandboxes, and both User A's and any legacy unscoped keys are evicted.
  await page.evaluate((lk) => {
    window.localStorage.setItem(lk, JSON.stringify({ html: '<ul class="cw-rail-list"><li>legacy-leak</li></ul>', at: Date.now() }));
  }, legacyKey);
  await page.route(`${origin}/synthetic-swr-actor-b-tab/`, (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: `<!doctype html><html><body>
      <aside class="cw-sidebar-slot">
        <nav class="cw-sidebar cw-console-sidebar" data-account-id="${actorB}">
          <section class="cw-console-sandboxes" data-rail-slug="${slug}">
            <div class="cw-console-rail" data-sandbox-rail data-rail-loading="true">
              <p class="cw-rail-status" role="status">Loading Sandboxes…</p>
            </div>
          </section>
        </nav>
      </aside>
      <form data-sign-out action="/sign-out" method="post"><button type="submit">Sign out</button></form>
      <script>${dashboardJs}</script>
    </body></html>`,
  }));
  await page.goto(`${origin}/synthetic-swr-actor-b-tab/`, { waitUntil: "domcontentloaded" });
  await expect(page.locator(".cw-sidebar-slot [data-sandbox-rail]")).not.toContainText("alice-private");
  await expect(page.locator(".cw-sidebar-slot [data-sandbox-rail]")).not.toContainText("legacy-leak");
  await expect(page.locator(".cw-sidebar-slot [data-sandbox-rail]")).toContainText("Loading Sandboxes…");
  const leaked = await page.evaluate(({ a, lk }) => ({
    localA: window.localStorage.getItem(a),
    sessionA: window.sessionStorage.getItem(a),
    localLegacy: window.localStorage.getItem(lk),
  }), { a: keyA, lk: legacyKey });
  expect(leaked.localA).toBeNull();
  expect(leaked.sessionA).toBeNull();
  expect(leaked.localLegacy).toBeNull();
});

test("sidebar more menu Edit Sandbox loads settings cleanly for both active and non-active Sandboxes (#7832)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const dashboardJs = readFileSync(new URL("../../../packages/codewire-design/dashboard.js", import.meta.url), "utf8");
  const sandboxSettingsJs = readFileSync(new URL("../../../packages/codewire-design/sandbox-settings.js", import.meta.url), "utf8");
  const activeId = "00000000-0000-0000-0000-000000000001";
  const otherId = "00000000-0000-0000-0000-000000000002";
  const settingsRequests: string[] = [];

  const renderDetailPage = (envId: string) => `<!doctype html>
<html>
  <head>
    <meta charset="utf-8">
    <meta name="htmx-config" content='{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false}'>
    <script src="${origin}/__test__/htmx.js" defer></script>
    <script src="${origin}/__test__/dashboard.js" defer></script>
    <script src="${origin}/__test__/sandbox-settings.js" defer></script>
    <script type="module" src="${origin}/__test__/slow-module.js"></script>
  </head>
  <body data-route="sandbox-detail">
    <div data-dashboard-app>
      <nav>
        <section class="cw-console-sandboxes" data-rail-slug="example-org">
          <div data-sandbox-rail>
            <ul class="cw-rail-list">
              <li class="cw-rail-item" data-rail-sandbox-id="${activeId}" data-rail-sandbox-name="quiet-mesa" data-rail-sandbox-state="running" data-rail-sandbox-can-stop="true">
                <button class="cw-rail-more" type="button" data-rail-more aria-label="More actions for quiet-mesa">...</button>
              </li>
              <li class="cw-rail-item" data-rail-sandbox-id="${otherId}" data-rail-sandbox-name="amber-loop" data-rail-sandbox-state="running" data-rail-sandbox-can-stop="true">
                <button class="cw-rail-more" type="button" data-rail-more aria-label="More actions for amber-loop">...</button>
              </li>
            </ul>
          </div>
        </section>
      </nav>
      <dialog data-dialog id="sandbox-ports" hx-get="/example-org/${envId}/_fragments/sandbox-settings" hx-trigger="codewire:dialog-open" hx-target="#sandbox-settings-content">
        <header class="cw-dialog-header">
          <h2 id="sandbox-ports-title" tabindex="-1" data-workspace-settings-title>Edit Machine</h2>
          <button type="button" data-dialog-close aria-label="Close">Close</button>
        </header>
        <div id="sandbox-settings-content"><p>Loading Sandbox settings…</p></div>
      </dialog>
    </div>
  </body>
</html>`;

  await page.route(`${origin}/__test__/htmx.js`, (route) =>
    route.fulfill({ status: 200, contentType: "application/javascript", body: HTMX_SCRIPT }));
  await page.route(`${origin}/__test__/dashboard.js`, (route) =>
    route.fulfill({ status: 200, contentType: "application/javascript", body: dashboardJs }));
  await page.route(`${origin}/__test__/sandbox-settings.js`, (route) =>
    route.fulfill({ status: 200, contentType: "application/javascript", body: sandboxSettingsJs }));
  await page.route(`${origin}/__test__/slow-module.js`, async (route) => {
    // Mirrors terminal.html's deferred ES module (novnc) so DOMContentLoaded
    // completes after the first animation frame.
    await new Promise((resolve) => setTimeout(resolve, 120));
    await route.fulfill({ status: 200, contentType: "application/javascript", body: "export const ready = true;" });
  });
  await page.route(`${origin}/example-org/*/_fragments/sandbox-settings`, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    settingsRequests.push(pathname);
    const id = pathname.split("/")[2];
    return route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<div data-workspace-settings-overview>Loaded settings for ${id}</div>`,
    });
  });
  await page.route(`${origin}/example-org/${activeId}/*`, (route) => {
    if (route.request().url().includes("_fragments")) return route.fallback();
    return route.fulfill({ status: 200, contentType: "text/html", body: renderDetailPage(activeId) });
  });
  await page.route(`${origin}/example-org/${otherId}/*`, (route) => {
    if (route.request().url().includes("_fragments")) return route.fallback();
    return route.fulfill({ status: 200, contentType: "text/html", body: renderDetailPage(otherId) });
  });

  // 1. Active Sandbox: sidebar ... -> Edit opens #sandbox-ports and loads settings.
  await page.goto(`${origin}/example-org/${activeId}/`, { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "More actions for quiet-mesa" }).click();
  await page.locator("#rail-menu-popover").getByRole("menuitem", { name: /^Edit/ }).click();
  await expect(page.locator("#sandbox-ports")).toBeVisible();
  await expect(page.locator("#sandbox-settings-content")).toContainText(`Loaded settings for ${activeId}`);
  await page.locator("#sandbox-ports [data-dialog-close]").click();
  await expect(page.locator("#sandbox-ports")).toBeHidden();

  // 2. Non-active Sandbox: sidebar ... -> Edit navigates to ?edit=1 and waits
  // for DOMContentLoaded (after htmx initializes) before opening #sandbox-ports.
  await page.getByRole("button", { name: "More actions for amber-loop" }).click();
  await page.locator("#rail-menu-popover").getByRole("menuitem", { name: /^Edit/ }).click();
  await page.waitForURL(`${origin}/example-org/${otherId}/`);
  await expect(page.locator("#sandbox-ports")).toBeVisible();
  await expect(page.locator("#sandbox-settings-content")).toContainText(`Loaded settings for ${otherId}`);
  expect(settingsRequests).toEqual([
    `/example-org/${activeId}/_fragments/sandbox-settings`,
    `/example-org/${otherId}/_fragments/sandbox-settings`,
  ]);
});

test("persistent shell preloads on hover, swaps only main while keeping sidebar mounted, and restores Back from SWR cache (#7903)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const shellNavJs = readFileSync(new URL("../../../packages/codewire-design/shell-nav.js", import.meta.url), "utf8");
  const fetched: Array<{ path: string; shellHeader: string | null }> = [];

  const renderPage = (title: string, route: string, heading: string, orgSlug = "example-org", extra = "") => `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="cw-shell-swap" content="1">
    <title>${title}</title>
    <script src="/__test__/shell-nav.js" defer></script>
  </head>
  <body class="cw-body" data-route="${route}">
    <div class="cw-app" data-dashboard-app data-mobile-open="false">
      <aside class="cw-sidebar-slot">
        <nav class="cw-sidebar" data-account-id="acct-1">
          <section data-rail-slug="${orgSlug}">
            <a href="/example-org/members/">Members</a>
            <a href="/example-org/snapshots/">Snapshots</a>
            <a href="/example-org/billing/">Billing</a>
            <a href="/other-org/members/">Other Org</a>
            <form action="/settings/_actions/sign-out" method="post" data-sign-out><button type="submit">Sign out</button></form>
          </section>
        </nav>
      </aside>
      <main class="cw-main"><h1>${heading}</h1>${extra}</main>
    </div>
  </body>
</html>`;

  await page.route(`${origin}/__test__/shell-nav.js`, (route) =>
    route.fulfill({ status: 200, contentType: "application/javascript", body: shellNavJs }));
  await page.route(`${origin}/example-org/members/`, (route) => {
    fetched.push({ path: "/example-org/members/", shellHeader: route.request().headers()["x-codewire-shell"] ?? null });
    return route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      headers: { "x-codewire-shell-swap": "1" },
      body: renderPage("Members · Codewire", "org-members", "Members"),
    });
  });
  await page.route(`${origin}/example-org/snapshots/`, (route) => {
    fetched.push({ path: "/example-org/snapshots/", shellHeader: route.request().headers()["x-codewire-shell"] ?? null });
    return route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      headers: { "x-codewire-shell-swap": "1" },
      body: renderPage("Snapshots · Codewire", "org-snapshots", "Snapshots"),
    });
  });

  await page.goto(`${origin}/example-org/members/`, { waitUntil: "domcontentloaded" });
  await expect(page.locator("main.cw-main h1")).toHaveText("Members");
  await page.evaluate(() => {
    Object.assign(window, {
      __shellMarker: "alive",
      __initialSidebar: document.querySelector(".cw-sidebar-slot"),
      __afterSwapTargets: [] as string[],
    });
    document.addEventListener("htmx:afterSwap", (event) => {
      const target = event.target instanceof Element ? event.target.tagName.toLowerCase() : "";
      (window as unknown as { __afterSwapTargets: string[] }).__afterSwapTargets.push(target);
    });
  });

  // Hover prefetches Snapshots once with X-Codewire-Shell: 1.
  await page.getByRole("link", { name: "Snapshots" }).hover();
  await expect.poll(() => fetched.filter((f) => f.path === "/example-org/snapshots/").length).toBe(1);
  expect(fetched.find((f) => f.path === "/example-org/snapshots/")?.shellHeader).toBe("1");

  // Click swaps immediately from cache with 0 additional fetches and preserves sidebar identity.
  const countBeforeClick = fetched.length;
  await page.getByRole("link", { name: "Snapshots" }).click();
  await expect(page.locator("main.cw-main h1")).toHaveText("Snapshots");
  await expect(page).toHaveTitle("Snapshots · Codewire");
  expect(fetched.length).toBe(countBeforeClick);
  const preserved = await page.evaluate(() => {
    const w = window as unknown as { __shellMarker?: string; __initialSidebar?: Element | null; __afterSwapTargets?: string[] };
    return {
      marker: w.__shellMarker,
      sameSidebar: document.querySelector(".cw-sidebar-slot") === w.__initialSidebar,
      route: document.body.dataset.route,
      active: document.querySelector('.cw-sidebar-slot a[href="/example-org/snapshots/"]')?.getAttribute("aria-current"),
      afterSwapTargets: w.__afterSwapTargets,
    };
  });
  expect(preserved).toEqual({
    marker: "alive",
    sameSidebar: true,
    route: "org-snapshots",
    active: "page",
    afterSwapTargets: ["main"],
  });

  // Back restores Members from SWR cache without full document reload.
  await page.goBack();
  await expect(page.locator("main.cw-main h1")).toHaveText("Members");
  const afterBack = await page.evaluate(() => {
    const w = window as unknown as { __shellMarker?: string; __initialSidebar?: Element | null };
    return {
      marker: w.__shellMarker,
      sameSidebar: document.querySelector(".cw-sidebar-slot") === w.__initialSidebar,
    };
  });
  expect(afterBack).toEqual({ marker: "alive", sameSidebar: true });
});

test("persistent shell falls back to native navigation on CSP-divergent Billing and cross-org pages (#7903)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const shellNavJs = readFileSync(new URL("../../../packages/codewire-design/shell-nav.js", import.meta.url), "utf8");

  const renderPage = (title: string, heading: string, orgSlug: string, shellMeta = true, actor = "acct-1") => `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    ${shellMeta ? '<meta name="cw-shell-swap" content="1">' : ""}
    <title>${title}</title>
    <script src="/__test__/shell-nav.js" defer></script>
  </head>
  <body class="cw-body">
    <div class="cw-app" data-dashboard-app>
      <aside class="cw-sidebar-slot">
        <nav class="cw-sidebar"${actor ? ` data-account-id="${actor}"` : ""}>
          <section data-rail-slug="${orgSlug}">
            <a href="/example-org/members/">Members</a>
            <a href="/example-org/snapshots/">Snapshots</a>
            <a href="/example-org/billing/">Billing</a>
            <a href="/other-org/members/">Other Org</a>
          </section>
        </nav>
      </aside>
      <main class="cw-main"><h1>${heading}</h1></main>
    </div>
  </body>
</html>`;

  let snapshotsStatus = 200;
  await page.route(`${origin}/__test__/shell-nav.js`, (route) =>
    route.fulfill({ status: 200, contentType: "application/javascript", body: shellNavJs }));
  await page.route(`${origin}/example-org/members/`, (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    headers: { "x-codewire-shell-swap": "1" },
    body: renderPage("Members", "Members", "example-org", true),
  }));
  await page.route(`${origin}/example-org/snapshots/`, (route) => {
    if (snapshotsStatus === 401) {
      return route.fulfill({ status: 401, contentType: "text/html; charset=utf-8", body: "<h1>Sign in required</h1>" });
    }
    return route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      headers: { "x-codewire-shell-swap": "1" },
      body: renderPage("Snapshots", "Snapshots", "example-org", true),
    });
  });
  // Billing omits both meta and x-codewire-shell-swap (Stripe CSP boundary).
  await page.route(`${origin}/example-org/billing/`, (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: renderPage("Billing", "Billing", "example-org", false),
  }));
  // Different organization carries x-codewire-shell-swap: 1 but different data-rail-slug.
  await page.route(`${origin}/other-org/members/`, (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    headers: { "x-codewire-shell-swap": "1" },
    body: renderPage("Other Members", "Other Members", "other-org", true),
  }));

  await page.goto(`${origin}/example-org/members/`, { waitUntil: "domcontentloaded" });
  await page.evaluate(() => Object.assign(window, { __shellMarker: "initial" }));
  await page.getByRole("link", { name: "Billing" }).click();
  await expect(page.locator("main.cw-main h1")).toHaveText("Billing");
  // Hard navigation cleared the prior window marker.
  expect(await page.evaluate(() => (window as unknown as { __shellMarker?: string }).__shellMarker)).toBeUndefined();

  // On CSP-divergent Billing (no cw-shell-swap meta), shell-nav.js must NOT
  // activate or soft-swap strict-CSP pages into Billing's relaxed CSP document.
  await page.evaluate(() => Object.assign(window, { __billingMarker: "relaxed" }));
  await page.getByRole("link", { name: "Members" }).click();
  await expect(page.locator("main.cw-main h1")).toHaveText("Members");
  expect(await page.evaluate(() => (window as unknown as { __billingMarker?: string }).__billingMarker)).toBeUndefined();

  // Cross-org link triggers native navigation.
  await page.evaluate(() => Object.assign(window, { __shellMarker: "initial" }));
  await page.getByRole("link", { name: "Other Org" }).click();
  await expect(page.locator("main.cw-main h1")).toHaveText("Other Members");
  expect(await page.evaluate(() => (window as unknown as { __shellMarker?: string }).__shellMarker)).toBeUndefined();

  // Background SWR revalidation receiving 401 evicts cache and forces native navigation.
  await page.goto(`${origin}/example-org/members/`, { waitUntil: "domcontentloaded" });
  await page.getByRole("link", { name: "Snapshots" }).click();
  await expect(page.locator("main.cw-main h1")).toHaveText("Snapshots");
  await page.goBack();
  await expect(page.locator("main.cw-main h1")).toHaveText("Members");
  // Mark cache stale via SSE live event, revoke session (401), then click Snapshots.
  await page.evaluate(() => document.body.dispatchEvent(new CustomEvent("codewire:live:resync")));
  snapshotsStatus = 401;
  await page.getByRole("link", { name: "Snapshots" }).click();
  await expect(page.locator("h1")).toHaveText("Sign in required");
});

test("shell-nav morphs background SWR revalidations in place and uses View Transitions only for foreground nav (#7903)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const shellNavJs = readFileSync(new URL("../../../packages/codewire-design/shell-nav.js", import.meta.url), "utf8");

  let snapshotsVersion = 1;
  let holdV2: Promise<void> | null = null;
  let releaseV2: () => void = () => {};
  const renderPage = (title: string, route: string, bodyHtml: string) => `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="cw-shell-swap" content="1">
    <title>${title}</title>
    <script src="/__test__/shell-nav.js" defer></script>
  </head>
  <body class="cw-body" data-route="${route}">
    <div class="cw-app" data-dashboard-app data-mobile-open="false">
      <aside class="cw-sidebar-slot">
        <nav class="cw-sidebar" data-account-id="acct-1">
          <section data-rail-slug="example-org">
            <a href="/example-org/members/">Members</a>
            <a href="/example-org/snapshots/">Snapshots</a>
          </section>
        </nav>
      </aside>
      <main class="cw-main">${bodyHtml}</main>
    </div>
  </body>
</html>`;

  await page.route(`${origin}/__test__/shell-nav.js`, (route) =>
    route.fulfill({ status: 200, contentType: "application/javascript", body: shellNavJs }));
  await page.route(`${origin}/example-org/members/`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      headers: { "x-codewire-shell-swap": "1" },
      body: renderPage("Members · Codewire", "org-members", "<h1>Members</h1>"),
    }));
  await page.route(`${origin}/example-org/snapshots/`, async (route) => {
    if (snapshotsVersion === 2 && holdV2) {
      await holdV2;
    }
    const label = snapshotsVersion === 1 ? "Snapshots v1" : "Snapshots v2";
    return route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      headers: { "x-codewire-shell-swap": "1" },
      body: renderPage("Snapshots · Codewire", "org-snapshots", `<h1 id="snap-heading">${label}</h1>`),
    });
  });

  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.goto(`${origin}/example-org/members/`, { waitUntil: "domcontentloaded" });

  // Instrument startViewTransition and a minimal __codewireMorph.morphElement hook.
  await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    win.__vtCount = 0;
    win.__morphCount = 0;
    document.startViewTransition = ((cb: () => void) => {
      win.__vtCount = Number(win.__vtCount) + 1;
      cb();
      return {
        updateCallbackDone: Promise.resolve(),
        ready: Promise.resolve(),
        finished: Promise.resolve(),
        skipTransition() {},
      };
    }) as typeof document.startViewTransition;
    win.__codewireMorph = {
      morphElement(target: Element, incoming: Element) {
        win.__morphCount = Number(win.__morphCount) + 1;
        const heading = target.querySelector("#snap-heading");
        const nextHeading = incoming.querySelector("#snap-heading");
        if (heading && nextHeading) heading.textContent = nextHeading.textContent;
        return target;
      },
    };
  });

  // Foreground nav uses startViewTransition (1) and does NOT morph (0).
  await page.getByRole("link", { name: "Snapshots" }).click();
  await expect(page.locator("#snap-heading")).toHaveText("Snapshots v1");
  expect(await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    return { vt: win.__vtCount, morph: win.__morphCount };
  })).toEqual({ vt: 1, morph: 0 });

  // Go back (foreground nav -> vt=2), mark cache stale, gate v2 so pointerdown
  // prefetch cannot finish before click, and return to Snapshots.
  await page.goBack();
  await expect(page.locator("main.cw-main h1")).toHaveText("Members");
  await page.evaluate(() => document.body.dispatchEvent(new CustomEvent("codewire:live:resync")));
  holdV2 = new Promise<void>((resolve) => {
    releaseV2 = resolve;
  });
  snapshotsVersion = 2;

  await page.getByRole("link", { name: "Snapshots" }).click();
  // Stale cached v1 paints immediately before the background revalidation completes.
  await expect(page.locator("#snap-heading")).toHaveText("Snapshots v1");
  releaseV2();
  // Wait for background SWR revalidation to morph heading to v2 in place.
  await expect(page.locator("#snap-heading")).toHaveText("Snapshots v2");
  const afterSwr = await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    return { vt: win.__vtCount, morph: win.__morphCount };
  });
  // Foreground click incremented vt to 3; background SWR revalidation morphed in place (morph=1) without another View Transition.
  expect(afterSwr).toEqual({ vt: 3, morph: 1 });

  // Reduced motion suppresses startViewTransition on foreground nav.
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.getByRole("link", { name: "Members" }).click();
  await expect(page.locator("main.cw-main h1")).toHaveText("Members");
  expect(await page.evaluate(() => (window as unknown as Record<string, unknown>).__vtCount)).toBe(3);
});

test("cw-morph preserves keyed rows, open details menus, and focused inputs across HTMX swaps (#7903)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1280, height: 800 });

  let swapVersion = 1;
  await page.route(`${origin}/morph-test`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Morph test</title>
  <script src="/assets/codewire/htmx-2.0.10.min.js" defer></script>
  <script src="/morph.js" defer></script>
</head>
<body>
  <div id="live-list" hx-get="/morph-fragment" hx-trigger="refresh" hx-ext="cw-morph" hx-swap="morph:innerHTML">
    <input id="inline-filter" type="text" value="initial">
    <table>
      <tbody>
        <tr data-environment-id="env-1">
          <td class="state">starting</td>
          <td><details class="cw-row-menu"><summary>Actions</summary><p>Menu 1</p></details></td>
        </tr>
        <tr data-environment-id="env-2">
          <td class="state">running</td>
          <td><details class="cw-row-menu"><summary>Actions</summary><p>Menu 2</p></details></td>
        </tr>
      </tbody>
    </table>
  </div>
</body>
</html>`,
    }),
  );

  await page.route(`${origin}/morph-fragment`, (route) => {
    const body =
      swapVersion === 1
        ? `<input id="inline-filter" type="text" value="server-reset">
    <table>
      <tbody>
        <tr data-environment-id="env-2">
          <td class="state">stopped</td>
          <td><details class="cw-row-menu"><summary>Actions</summary><p>Menu 2</p></details></td>
        </tr>
        <tr data-environment-id="env-1">
          <td class="state">running</td>
          <td><details class="cw-row-menu"><summary>Actions</summary><p>Menu 1</p></details></td>
        </tr>
      </tbody>
    </table>`
        : `<input id="inline-filter" type="text" value="server-reset">
    <table>
      <tbody>
        <tr data-environment-id="env-1">
          <td class="state">running</td>
          <td><details class="cw-row-menu"><summary>Actions</summary><p>Menu 1</p></details></td>
        </tr>
      </tbody>
    </table>`;
    return route.fulfill({ status: 200, contentType: "text/html", body });
  });

  await page.goto(`${origin}/morph-test`, { waitUntil: "networkidle" });

  // Open row 1's details menu, focus and type into the input, and stamp row identities.
  await page.locator('tr[data-environment-id="env-1"] summary').click();
  await expect(page.locator('tr[data-environment-id="env-1"] details')).toHaveAttribute("open", "");
  await page.locator("#inline-filter").fill("typing-in-progress");
  await page.locator("#inline-filter").focus();
  await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    win.__row1 = document.querySelector('tr[data-environment-id="env-1"]');
    win.__row2 = document.querySelector('tr[data-environment-id="env-2"]');
  });

  // Trigger an HTMX morph swap that reorders rows and updates their state cells.
  await page.evaluate(() => {
    document.getElementById("live-list")?.dispatchEvent(new CustomEvent("refresh"));
  });

  await expect(page.locator('tr[data-environment-id="env-1"] .state')).toHaveText("running");
  await expect(page.locator('tr[data-environment-id="env-2"] .state')).toHaveText("stopped");

  const preserved = await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    const rows = Array.from(document.querySelectorAll("tbody tr")).map((r) =>
      r.getAttribute("data-environment-id"),
    );
    return {
      order: rows,
      sameRow1: document.querySelector('tr[data-environment-id="env-1"]') === win.__row1,
      sameRow2: document.querySelector('tr[data-environment-id="env-2"]') === win.__row2,
      menu1StillOpen: document.querySelector('tr[data-environment-id="env-1"] details')?.hasAttribute("open") ?? false,
      inputValue: (document.getElementById("inline-filter") as HTMLInputElement).value,
      inputFocused: document.activeElement?.id === "inline-filter",
    };
  });

  expect(preserved).toEqual({
    order: ["env-2", "env-1"],
    sameRow1: true,
    sameRow2: true,
    menu1StillOpen: true,
    inputValue: "typing-in-progress",
    inputFocused: true,
  });

  // Second swap removes env-2 and verifies stale keyed nodes are pruned cleanly.
  swapVersion = 2;
  await page.evaluate(() => {
    document.getElementById("live-list")?.dispatchEvent(new CustomEvent("refresh"));
  });
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await expect(page.locator('tr[data-environment-id="env-1"]')).toBeVisible();
});

test("cross-sandbox sidebar session switching hydrates without collapse/reopen flicker and clears cache on 401/sign-out (#7983)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });

  const env1 = "00000000-0000-0000-0000-000000000001";
  const env2 = "00000000-0000-0000-0000-000000000002";
  const sess1a = "session-00000000-0000-0000-0000-000000001101";
  const sess1b = "session-00000000-0000-0000-0000-000000001102";
  const sess2a = "session-00000000-0000-0000-0000-000000002201";

  let fixtureHtml = "";
  const fetchFixture = async () => {
    if (!fixtureHtml) {
      const resp = await page.request.get(`${origin}/reference/fixtures/sidebar-sessions.html`);
      fixtureHtml = (await resp.text())
        .replaceAll(' data-rail-static-sessions="true"', "")
        .replaceAll(/ data-rail-sessions-seed='[^']*'/g, "")
        .replaceAll(
          '<nav class="cw-sidebar cw-console-sidebar" aria-label="Main navigation">',
          '<nav class="cw-sidebar cw-console-sidebar" aria-label="Main navigation" data-account-id="acct-switch-test">',
        );
    }
    return fixtureHtml;
  };

  let holdSessionFetches = false;
  let heldResolvers: Array<() => void> = [];
  let forceUnauthorized = false;
  let env2Activity = "Running tests";

  await page.route(`**/personal/${env1}/**`, async (route) => {
    if (route.request().url().includes("/_fragments/")) return route.fallback();
    const html = (await fetchFixture()).replace(
      "<main ",
      `<div data-durable-terminal data-terminal-environment-id="${env1}" hidden></div><main `,
    );
    await route.fulfill({ status: 200, contentType: "text/html", body: html });
  });

  await page.route(`**/personal/${env2}/**`, async (route) => {
    if (route.request().url().includes("/_fragments/")) return route.fallback();
    const html = (await fetchFixture()).replace(
      "<main ",
      `<div data-durable-terminal data-terminal-environment-id="${env2}" hidden></div><main `,
    );
    await route.fulfill({ status: 200, contentType: "text/html", body: html });
  });

  await page.route(`**/personal/${env1}/_fragments/sidebar-sessions`, async (route) => {
    if (forceUnauthorized) {
      await route.fulfill({ status: 401, json: { error: "sign-in-required" } });
      return;
    }
    if (holdSessionFetches) {
      await new Promise<void>((resolve) => { heldResolvers.push(resolve); });
    }
    await route.fulfill({
      json: {
        accountId: "acct-switch-test",
        environmentId: env1,
        active: true,
        sessions: [
          { id: sess1a, kind: "agent", app: "claude", title: "Alpha agent", state: "working", activity: "Editing rail" },
          { id: sess1b, kind: "terminal", app: "terminal", title: "Terminal 1", state: "idle" },
        ],
      },
    });
  });

  await page.route(`**/personal/${env2}/_fragments/sidebar-sessions`, async (route) => {
    if (forceUnauthorized) {
      await route.fulfill({ status: 401, json: { error: "sign-in-required" } });
      return;
    }
    if (holdSessionFetches) {
      await new Promise<void>((resolve) => { heldResolvers.push(resolve); });
    }
    await route.fulfill({
      json: {
        accountId: "acct-switch-test",
        environmentId: env2,
        active: true,
        sessions: [
          { id: sess2a, kind: "agent", app: "codex", title: "Beta agent", state: "working", activity: env2Activity },
        ],
      },
    });
  });

  // 1. Load Sandbox 1, wait for initial live session lists, and expand Sandbox 2.
  await page.goto(`${origin}/personal/${env1}/`);
  const sidebar = page.locator(".cw-sidebar-slot");
  const item1 = sidebar.locator(`.cw-rail-item[data-rail-sandbox-id="${env1}"]`);
  const item2 = sidebar.locator(`.cw-rail-item[data-rail-sandbox-id="${env2}"]`);
  await expect(item1.locator(".cw-rail-session")).toHaveCount(2);
  await item2.locator(".cw-rail-sandbox-head").hover();
  await expect(item2.locator("[data-rail-toggle]")).toBeVisible();
  await item2.locator("[data-rail-toggle]").click();
  await expect(item2.locator(".cw-rail-session")).toHaveCount(1);

  // 2. Hold all sidebar-sessions fetches on the next navigation, then click
  //    Sandbox 2's session link (cross-sandbox full navigation).
  holdSessionFetches = true;
  env2Activity = "Checking diff";
  await item2.locator(`[data-rail-session-link][data-session-id="${sess2a}"]`).click();
  await page.waitForURL(`**/personal/${env2}/?open=agent:${sess2a}`);

  // 3. WHILE background fetches are still held, all expanded session lists must
  //    already be visible (zero collapse/reopen) and the target session active.
  await expect(item1.locator("[data-rail-sessions]")).toBeVisible();
  await expect(item1.locator(".cw-rail-session")).toHaveCount(2);
  await expect(item2.locator("[data-rail-sessions]")).toBeVisible();
  await expect(item2.locator(".cw-rail-session")).toHaveCount(1);
  await expect(item2.locator(`[data-rail-session-link][data-session-id="${sess2a}"]`)).toHaveAttribute("aria-current", "page");

  // Stamp DOM node identity of the hydrated rows + working dots before background fetches settle.
  await page.evaluate(({ s1, s2 }) => {
    const win = window as unknown as Record<string, unknown>;
    const sb = document.querySelector(".cw-sidebar-slot")!;
    win.__li1 = sb.querySelector(`.cw-rail-session[data-session-id="${s1}"]`);
    win.__li2 = sb.querySelector(`.cw-rail-session[data-session-id="${s2}"]`);
    win.__dots2 = sb.querySelector(`.cw-rail-session[data-session-id="${s2}"] .cw-rail-working-dots`);
  }, { s1: sess1a, s2: sess2a });

  // 4. Release background fetches and verify in-place reconciliation (same DOM nodes, updated text).
  holdSessionFetches = false;
  const resolvers = heldResolvers;
  heldResolvers = [];
  for (const resolve of resolvers) resolve();

  await expect(item2.locator(`.cw-rail-session[data-session-id="${sess2a}"] .cw-rail-session-label`)).toHaveText("Checking diff");
  const preservedAfterRevalidate = await page.evaluate(({ s1, s2 }) => {
    const win = window as unknown as Record<string, unknown>;
    const sb = document.querySelector(".cw-sidebar-slot")!;
    return {
      sameLi1: sb.querySelector(`.cw-rail-session[data-session-id="${s1}"]`) === win.__li1,
      sameLi2: sb.querySelector(`.cw-rail-session[data-session-id="${s2}"]`) === win.__li2,
      sameDots2: sb.querySelector(`.cw-rail-session[data-session-id="${s2}"] .cw-rail-working-dots`) === win.__dots2,
    };
  }, { s1: sess1a, s2: sess2a });
  expect(preservedAfterRevalidate).toEqual({ sameLi1: true, sameLi2: true, sameDots2: true });

  // 5. Verify a 401 response evicts cached sidebar sessions from storage.
  forceUnauthorized = true;
  await page.evaluate(() => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:resync"));
  });
  await expect.poll(async () => page.evaluate(() => {
    const keys: string[] = [];
    for (const store of [window.sessionStorage, window.localStorage]) {
      for (let i = 0; i < store.length; i += 1) {
        const k = store.key(i);
        if (k && k.startsWith("codewire.swr.v1:") && k.includes("sidebar-sessions")) keys.push(k);
      }
    }
    return keys.length;
  })).toBe(0);
});

test("same-sandbox rapid session switching and live activity updates reconcile in-place without DOM teardown (#7983)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });

  const env1 = "00000000-0000-0000-0000-000000000001";
  await page.route("**/reference/fixtures/sidebar-sessions.html", async (route) => {
    const response = await route.fetch();
    const html = (await response.text()).replace(
      "<main ",
      `<div data-durable-terminal data-terminal-environment-id="${env1}" hidden></div><main `,
    );
    await route.fulfill({ response, body: html });
  });

  await page.goto(`${origin}/reference/fixtures/sidebar-sessions.html`);
  const sidebar = page.locator(".cw-sidebar-slot");
  const item1 = sidebar.locator(`.cw-rail-item[data-rail-sandbox-id="${env1}"]`);
  await expect(item1.locator(".cw-rail-session")).toHaveCount(4);

  // Stamp DOM node identities for every session row, link, and working-dots indicator.
  const ids = await page.evaluate((env) => {
    const win = window as unknown as Record<string, unknown>;
    const sb = document.querySelector(".cw-sidebar-slot")!;
    const rows = Array.from(sb.querySelectorAll(`.cw-rail-item[data-rail-sandbox-id="${env}"] .cw-rail-session`));
    const stamped = new Map<string, { li: Element; link: Element | null; dots: Element | null }>();
    for (const li of rows) {
      const id = li.getAttribute("data-session-id") || "";
      stamped.set(id, {
        li,
        link: li.querySelector("[data-rail-session-link]"),
        dots: li.querySelector(".cw-rail-working-dots"),
      });
    }
    win.__stampedSessions = stamped;
    return Array.from(stamped.keys());
  }, env1);
  expect(ids.length).toBe(4);

  // Rapidly switch across all 4 sessions and emit live activity updates.
  for (const id of [ids[0], ids[1], ids[2], ids[3], ids[0], ids[1]]) {
    await item1.locator(`[data-rail-session-link][data-session-id="${id}"]`).click();
    await expect(item1.locator(`[data-rail-session-link][data-session-id="${id}"]`)).toHaveAttribute("aria-current", "page");
  }

  await page.evaluate(({ env, firstId }) => {
    document.dispatchEvent(new CustomEvent("codewire:workspace:session-state", {
      detail: { environmentId: env, sessionId: firstId, state: "working", activity: "Running clippy" },
    }));
  }, { env: env1, firstId: ids[0] });

  await expect(item1.locator(`.cw-rail-session[data-session-id="${ids[0]}"] .cw-rail-session-label`)).toHaveText("Running clippy");

  // Every <li>, <a>, and working-dots node must keep exact DOM identity (zero teardown).
  const identityPreserved = await page.evaluate((env) => {
    const win = window as unknown as Record<string, unknown>;
    const stamped = win.__stampedSessions as Map<string, { li: Element; link: Element | null; dots: Element | null }>;
    const sb = document.querySelector(".cw-sidebar-slot")!;
    const mismatches: string[] = [];
    for (const [id, prev] of stamped.entries()) {
      const li = sb.querySelector(`.cw-rail-item[data-rail-sandbox-id="${env}"] .cw-rail-session[data-session-id="${id}"]`);
      if (li !== prev.li) mismatches.push(`li:${id}`);
      if (li?.querySelector("[data-rail-session-link]") !== prev.link) mismatches.push(`link:${id}`);
      if (prev.dots && li?.querySelector(".cw-rail-working-dots") !== prev.dots) mismatches.push(`dots:${id}`);
    }
    return mismatches;
  }, env1);
  expect(identityPreserved).toEqual([]);
});

test("cw-morph preserves client-rendered sidebar sessions, toggles, counts, and expanded state across sandbox-rail swaps (#7983)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1280, height: 800 });

  await page.route(`${origin}/morph-rail-test`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Morph rail test</title>
  <script src="/assets/codewire/htmx-2.0.10.min.js" defer></script>
  <script src="/morph.js" defer></script>
</head>
<body>
  <div class="cw-console-rail" data-sandbox-rail hx-get="/morph-rail-fragment" hx-trigger="sandbox-rail-refresh" hx-ext="cw-morph" hx-swap="morph:innerHTML">
    <ul class="cw-rail-list">
      <li class="cw-rail-item" data-rail-sandbox-id="env-a" data-rail-expanded="true">
        <div class="cw-rail-sandbox-head">
          <a class="cw-rail-row" href="/org/env-a/">
            <span class="cw-rail-name">sandbox-a</span>
            <span class="cw-rail-meta">
              <span class="cw-rail-unread" data-rail-rollup-unread hidden></span>
              <span class="cw-rail-count" data-rail-session-count>2</span>
              <span class="cw-rail-dot" data-tone="warning"></span>
            </span>
          </a>
          <div class="cw-rail-actions">
            <button class="cw-rail-toggle" type="button" data-rail-toggle aria-expanded="true">toggle</button>
          </div>
        </div>
        <ul class="cw-rail-sessions" data-rail-sessions>
          <li class="cw-rail-session" data-session-id="sess-1"><a data-rail-session-link>Terminal 1</a></li>
          <li class="cw-rail-session" data-session-id="sess-2"><a data-rail-session-link>Agent 1</a></li>
        </ul>
      </li>
      <li class="cw-rail-item" data-rail-sandbox-id="env-b" data-rail-expanded="false">
        <div class="cw-rail-sandbox-head">
          <a class="cw-rail-row" href="/org/env-b/">
            <span class="cw-rail-name">sandbox-b</span>
            <span class="cw-rail-meta">
              <span class="cw-rail-unread" data-rail-rollup-unread></span>
              <span class="cw-rail-count" data-rail-session-count>1</span>
              <span class="cw-rail-dot" data-tone="success"></span>
            </span>
          </a>
          <div class="cw-rail-actions">
            <button class="cw-rail-toggle" type="button" data-rail-toggle aria-expanded="false">toggle</button>
          </div>
        </div>
        <ul class="cw-rail-sessions" data-rail-sessions hidden></ul>
      </li>
    </ul>
  </div>
</body>
</html>`,
    }),
  );

  // Server SSR fragment returns empty hidden session lists and default data-rail-expanded="true".
  await page.route(`${origin}/morph-rail-fragment`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<ul class="cw-rail-list">
  <li class="cw-rail-item" data-rail-sandbox-id="env-a" data-rail-expanded="true">
    <div class="cw-rail-sandbox-head">
      <a class="cw-rail-row" href="/org/env-a/">
        <span class="cw-rail-name">sandbox-a-renamed</span>
        <span class="cw-rail-meta">
          <span class="cw-rail-unread" data-rail-rollup-unread hidden></span>
          <span class="cw-rail-count" data-rail-session-count hidden></span>
          <span class="cw-rail-dot" data-tone="success"></span>
        </span>
      </a>
      <div class="cw-rail-actions">
        <button class="cw-rail-toggle" type="button" data-rail-toggle hidden aria-expanded="true">toggle</button>
      </div>
    </div>
    <ul class="cw-rail-sessions" data-rail-sessions hidden></ul>
  </li>
  <li class="cw-rail-item" data-rail-sandbox-id="env-b" data-rail-expanded="true">
    <div class="cw-rail-sandbox-head">
      <a class="cw-rail-row" href="/org/env-b/">
        <span class="cw-rail-name">sandbox-b</span>
        <span class="cw-rail-meta">
          <span class="cw-rail-unread" data-rail-rollup-unread hidden></span>
          <span class="cw-rail-count" data-rail-session-count hidden></span>
          <span class="cw-rail-dot" data-tone="success"></span>
        </span>
      </a>
      <div class="cw-rail-actions">
        <button class="cw-rail-toggle" type="button" data-rail-toggle hidden aria-expanded="true">toggle</button>
      </div>
    </div>
    <ul class="cw-rail-sessions" data-rail-sessions hidden></ul>
  </li>
</ul>`,
    }),
  );

  await page.goto(`${origin}/morph-rail-test`, { waitUntil: "networkidle" });
  await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    win.__sess1 = document.querySelector('[data-session-id="sess-1"]');
    win.__sess2 = document.querySelector('[data-session-id="sess-2"]');
  });

  await page.evaluate(() => {
    document.querySelector("[data-sandbox-rail]")?.dispatchEvent(new CustomEvent("sandbox-rail-refresh"));
  });

  // Server-owned sandbox name and dot tone update cleanly.
  await expect(page.locator('[data-rail-sandbox-id="env-a"] .cw-rail-name')).toHaveText("sandbox-a-renamed");
  await expect(page.locator('[data-rail-sandbox-id="env-a"] .cw-rail-dot')).toHaveAttribute("data-tone", "success");

  // Client-owned session rows, counts, toggles, unread dot, and collapsed state stay intact.
  const preserved = await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    const itemA = document.querySelector('[data-rail-sandbox-id="env-a"]')!;
    const itemB = document.querySelector('[data-rail-sandbox-id="env-b"]')!;
    return {
      sameSess1: itemA.querySelector('[data-session-id="sess-1"]') === win.__sess1,
      sameSess2: itemA.querySelector('[data-session-id="sess-2"]') === win.__sess2,
      listAHidden: (itemA.querySelector("[data-rail-sessions]") as HTMLElement).hidden,
      countAText: itemA.querySelector("[data-rail-session-count]")?.textContent,
      countAHidden: (itemA.querySelector("[data-rail-session-count]") as HTMLElement).hidden,
      toggleAHidden: (itemA.querySelector("[data-rail-toggle]") as HTMLElement).hidden,
      expandedB: itemB.getAttribute("data-rail-expanded"),
      unreadBHidden: (itemB.querySelector("[data-rail-rollup-unread]") as HTMLElement).hidden,
    };
  });
  expect(preserved).toEqual({
    sameSess1: true,
    sameSess2: true,
    listAHidden: false,
    countAText: "2",
    countAHidden: false,
    toggleAHidden: false,
    expandedB: "false",
    unreadBHidden: false,
  });
});

test("cw-morph keeps the three-dots more menu intact across creating -> running -> stopped transitions and self-heals corrupted actions (#8078)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1280, height: 800 });

  const renderRailItem = (opts: {
    id: string;
    name: string;
    state: "creating" | "running" | "stopped";
    corrupt?: boolean;
  }) => {
    const running = opts.state === "running";
    const tone = running ? "success" : opts.state === "creating" ? "warning" : "neutral";
    const actions = opts.corrupt
      ? `<button class="cw-rail-action" type="button" data-rail-new-session aria-label="New session in ${opts.name}"><svg class="cw-icon" aria-hidden="true"><use href="/assets/icons.svg#icon-plus"/></svg></button>
         <button class="cw-rail-action cw-rail-toggle" type="button" data-rail-toggle hidden aria-label="Toggle sessions for ${opts.name}" aria-expanded="true"><svg class="cw-icon" aria-hidden="true"><use href="/assets/icons.svg#icon-chevron-down"/></svg></button>
         <button class="cw-rail-action cw-rail-toggle" type="button" data-rail-toggle hidden aria-label="Toggle sessions for ${opts.name}" aria-expanded="true"><svg class="cw-icon" aria-hidden="true"><use href="/assets/icons.svg#icon-chevron-down"/></svg></button>`
      : `${running ? `<button class="cw-rail-action" type="button" data-rail-new-session aria-label="New session in ${opts.name}" aria-haspopup="menu" aria-expanded="false"><svg class="cw-icon" aria-hidden="true"><use href="/assets/icons.svg#icon-plus"/></svg></button>` : ""}
         <button class="cw-rail-more" type="button" data-rail-more aria-label="More actions for ${opts.name}" aria-haspopup="menu" aria-expanded="false"><svg class="cw-icon" aria-hidden="true"><use href="/assets/icons.svg#icon-more"/></svg></button>
         <button class="cw-rail-action cw-rail-toggle" type="button" data-rail-toggle hidden aria-label="Toggle sessions for ${opts.name}" aria-expanded="true"><svg class="cw-icon" aria-hidden="true"><use href="/assets/icons.svg#icon-chevron-down"/></svg></button>`;
    return `<li class="cw-rail-item" data-rail-sandbox-id="${opts.id}" data-rail-sandbox-name="${opts.name}" data-rail-sandbox-state="${opts.state}" data-rail-sandbox-state-label="${opts.state}" data-rail-sandbox-hibernated="false" data-rail-sandbox-suspended="false" data-rail-sandbox-can-start="${opts.state === "stopped"}" data-rail-sandbox-can-stop="${running}" data-rail-sandbox-can-suspend="${running}" data-rail-sandbox-can-resume="false" data-rail-sandbox-can-hibernate="${running}" data-rail-sandbox-can-destroy="true" data-rail-sandbox-deleting="false" data-rail-sandbox-confidential="false" data-rail-sandbox-visibility="private" data-rail-expanded="${running}">
      <div class="cw-rail-sandbox-head">
        <a class="cw-rail-row" href="/acme/${opts.id}/">
          <span class="cw-rail-name">${opts.name}</span>
          <span class="cw-rail-meta">
            <span class="cw-rail-unread" data-rail-rollup-unread hidden aria-hidden="true"></span>
            <span class="cw-rail-count" data-rail-session-count hidden></span>
            <span class="cw-rail-dot" data-tone="${tone}" aria-hidden="true"></span>
          </span>
        </a>
        <div class="cw-rail-actions">${actions}</div>
      </div>
      <ul class="cw-rail-sessions" data-rail-sessions hidden aria-label="Sessions in ${opts.name}"></ul>
    </li>`;
  };

  let phase: "running" | "stopped" = "running";

  await page.route(`${origin}/morph-more-menu-test`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Morph more menu test</title>
  <link rel="stylesheet" href="/styles.css">
  <link rel="stylesheet" href="/components.css">
  <link rel="stylesheet" href="/routes/dashboard.css">
  <script src="/assets/codewire/htmx-2.0.10.min.js" defer></script>
  <script src="/dashboard.js" defer></script>
  <script src="/morph.js" defer></script>
</head>
<body class="cw-body">
  <nav class="cw-sidebar cw-console-sidebar" aria-label="Main navigation">
    <section class="cw-console-sandboxes" data-rail-slug="acme">
      <div class="cw-console-rail" data-sandbox-rail data-rail-static-sessions="true" hx-get="/morph-more-menu-fragment" hx-trigger="sandbox-rail-refresh" hx-ext="cw-morph" hx-swap="morph:innerHTML">
        <ul class="cw-rail-list">
          ${renderRailItem({ id: "env-new", name: "fresh-vm", state: "creating" })}
          ${renderRailItem({ id: "env-corrupt", name: "healed-vm", state: "running", corrupt: true })}
        </ul>
      </div>
    </section>
  </nav>
</body>
</html>`,
    }),
  );

  await page.route(`${origin}/morph-more-menu-fragment`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<ul class="cw-rail-list">
        ${renderRailItem({ id: "env-new", name: "fresh-vm", state: phase })}
        ${renderRailItem({ id: "env-corrupt", name: "healed-vm", state: "running" })}
      </ul>`,
    }),
  );

  await page.goto(`${origin}/morph-more-menu-test`, { waitUntil: "networkidle" });
  await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    const item = document.querySelector('[data-rail-sandbox-id="env-new"]')!;
    win.__moreBtn = item.querySelector("[data-rail-more]");
    win.__toggleBtn = item.querySelector("[data-rail-toggle]");
  });

  // Transition 1: creating (2 buttons) -> running (3 buttons) + self-heal corrupted row.
  await page.evaluate(() => {
    document.querySelector("[data-sandbox-rail]")?.dispatchEvent(new CustomEvent("sandbox-rail-refresh"));
  });

  const newItem = page.locator('[data-rail-sandbox-id="env-new"]');
  await expect(newItem).toHaveAttribute("data-rail-sandbox-state", "running");
  await expect(newItem.locator("[data-rail-new-session]")).toHaveCount(1);
  await expect(newItem.locator("[data-rail-more]")).toHaveCount(1);
  await expect(newItem.locator("[data-rail-toggle]")).toHaveCount(1);

  const identityAfterRunning = await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    const item = document.querySelector('[data-rail-sandbox-id="env-new"]')!;
    return {
      sameMore: item.querySelector("[data-rail-more]") === win.__moreBtn,
      sameToggle: item.querySelector("[data-rail-toggle]") === win.__toggleBtn,
    };
  });
  expect(identityAfterRunning).toEqual({ sameMore: true, sameToggle: true });

  // Corrupted row (missing data-rail-more, duplicate data-rail-toggle) self-heals on swap.
  const healedItem = page.locator('[data-rail-sandbox-id="env-corrupt"]');
  await expect(healedItem.locator("[data-rail-new-session]")).toHaveCount(1);
  await expect(healedItem.locator("[data-rail-more]")).toHaveCount(1);
  await expect(healedItem.locator("[data-rail-toggle]")).toHaveCount(1);

  // Clicking the three-dots more button on the newly running sandbox opens the menu with Delete.
  await newItem.hover();
  await newItem.locator("[data-rail-more]").click();
  const popover = page.locator("#rail-menu-popover");
  await expect(popover).toBeVisible();
  await expect(popover.getByRole("menuitem", { name: /Delete/ })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(popover).toBeHidden();

  // Transition 2: running (3 buttons) -> stopped (2 buttons) preserves both more and toggle.
  phase = "stopped";
  await page.evaluate(() => {
    document.querySelector("[data-sandbox-rail]")?.dispatchEvent(new CustomEvent("sandbox-rail-refresh"));
  });
  await expect(newItem).toHaveAttribute("data-rail-sandbox-state", "stopped");
  await expect(newItem.locator("[data-rail-new-session]")).toHaveCount(0);
  await expect(newItem.locator("[data-rail-more]")).toHaveCount(1);
  await expect(newItem.locator("[data-rail-toggle]")).toHaveCount(1);

  const identityAfterStopped = await page.evaluate(() => {
    const win = window as unknown as Record<string, unknown>;
    const item = document.querySelector('[data-rail-sandbox-id="env-new"]')!;
    return {
      sameMore: item.querySelector("[data-rail-more]") === win.__moreBtn,
      sameToggle: item.querySelector("[data-rail-toggle]") === win.__toggleBtn,
    };
  });
  expect(identityAfterStopped).toEqual({ sameMore: true, sameToggle: true });
});
