import { readFileSync } from "node:fs";
import { expect, test, type Page } from "./helpers/fixture-test";

const HTMX_SCRIPT = readFileSync(
  new URL("../../../crates/codewire-dashboard-web/assets/htmx-2.0.10.min.js", import.meta.url),
  "utf8",
);

// Inventory controller proof on the checked-in design server. Synthetic list
// refreshes stand in for the Sandboxes fragment; nothing is deleted.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });

const oldPier = "00000000-0000-0000-0000-000000000004";
const quietMesa = "00000000-0000-0000-0000-000000000001";
const dryHarbor = "00000000-0000-0000-0000-000000000003";

type Change = { id: string; state: string | null; tone?: string };

async function openInventory(page: Page) {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.clock.install();
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  // Record every message the status shows from here on, so a repeat is visible.
  await page.locator("[data-inventory-status]").evaluate((status) => {
    const shown: string[] = [];
    new MutationObserver(() => { if (status.textContent) shown.push(status.textContent); })
      .observe(status, { childList: true, characterData: true, subtree: true });
    Object.assign(window, { inventoryAnnouncements: shown });
  });
}

const announcements = (page: Page) => page.evaluate(() =>
  (window as unknown as { inventoryAnnouncements: string[] }).inventoryAnnouncements);

// One list refresh as htmx performs it: the fragment replaces the list's
// children, then htmx:afterSwap fires on the list. A removed row has left the
// fragment; a changed row carries its new state.
async function refresh(page: Page, changes: Change[] = [], search?: string) {
  await page.locator("#environment-list").evaluate((list, { changes, search }) => {
    const fragment = list.firstElementChild!.cloneNode(true) as HTMLElement;
    if (search !== undefined) fragment.dataset.listSearch = search;
    for (const change of changes) {
      const row = fragment.querySelector<HTMLElement>(`tr[data-environment-id="${change.id}"]`)!;
      if (change.state === null) {
        row.remove();
        continue;
      }
      row.dataset.environmentState = change.state;
      const pill = row.querySelector<HTMLElement>(".cw-status")!;
      pill.textContent = change.state;
      if (change.tone) pill.dataset.tone = change.tone;
    }
    list.replaceChildren(fragment);
    list.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
  }, { changes, search });
}

test("a click anywhere on a row opens its Sandbox, except on the row menu", { tag: "@mobile" }, async ({ page }) => {
  await openInventory(page);
  const row = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  const href = await row.locator("a.cw-environment-name").getAttribute("href");
  const list = page.url();
  // The menu opens where it is and the list stays.
  const menu = row.locator("details.cw-row-menu");
  await menu.locator(":scope > summary").click();
  await expect(menu).toHaveJSProperty("open", true);
  expect(page.url()).toBe(list);
  await menu.locator(":scope > summary").click();
  await expect(menu).toHaveJSProperty("open", false);
  // A click on the State cell, away from the name, lands on the row's one link.
  const state = (await row.locator("td:has(.cw-status)").boundingBox())!;
  await page.mouse.click(state.x + state.width / 2, state.y + state.height / 2);
  await expect(page).toHaveURL(new URL(href!, list).href);
});

test("the desktop sidebar collapses to a rail and expands again, remembered in a cookie", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openInventory(page);
  const slot = page.locator(".cw-sidebar-slot");
  const main = page.locator("main.cw-main");
  const wide = (await slot.boundingBox())!.width;
  await slot.getByRole("button", { name: "Collapse navigation", exact: true }).click();
  const expand = slot.getByRole("button", { name: "Expand navigation", exact: true });
  await expect(expand).toBeFocused();
  await expect(slot.getByRole("link", { name: "Create Sandbox" })).toBeHidden();
  const rail = (await slot.boundingBox())!.width;
  expect(rail).toBeLessThan(wide / 3);
  expect(Math.abs((await main.boundingBox())!.x - rail)).toBeLessThanOrEqual(1);
  expect(await page.evaluate(() => document.cookie)).toContain("codewire.sidebar=collapsed");
  await expand.click();
  await expect(slot.getByRole("button", { name: "Collapse navigation", exact: true })).toBeFocused();
  expect(Math.abs((await slot.boundingBox())!.width - wide)).toBeLessThanOrEqual(1);
  expect(await page.evaluate(() => document.cookie)).not.toContain("codewire.sidebar");
});

test("a Sandbox being deleted stays listed as Deleting with only its detail page", async ({ page }) => {
  await openInventory(page);
  const row = page.locator(`tr[data-environment-id="${oldPier}"]`);
  await expect(row.locator(".cw-status")).toHaveText("Deleting…");
  await expect(row.locator(".cw-status")).toHaveAttribute("data-tone", "warning");
  await row.getByLabel("Actions for old-pier", { exact: true }).click();
  const menu = row.locator(".cw-menu-panel");
  await expect(menu.getByRole("link")).toHaveText(["Open Sandbox"]);
  await expect(menu.getByRole("button")).toHaveCount(0);
  await expect(menu).toContainText("Deletion in progress. No other actions are available.");
  // The delete that brought the user here is named in the page's one status.
  await expect(page.getByRole("status")).toHaveCount(1);
  await expect(page.getByRole("status")).toHaveText("Deleting old-pier…");
  await expect(page.getByRole("status")).toHaveClass(/cw-toast/);
});

// #2361: a bound capability whose credential needs the owner is named in
// the broker's words, with a link that opens that credential's own Reconnect
// dialog (#4905).
test("a Sandbox names the bound capability that needs Reconnect and links to its Reconnect", async ({ page }) => {
  await openInventory(page);
  const row = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await row.getByRole("button", { name: "Secrets and credentials", exact: true }).click();
  const sources = page.getByRole("dialog", { name: "Secrets and credentials of quiet-mesa", exact: true });
  await expect(sources.locator(".cw-credential-attention > li")).toHaveCount(1);
  await expect(sources.getByRole("link", { name: "Codex needs Reconnect", exact: true }))
    .toHaveAttribute("href", "settings-credentials.html?dialog=credential-fixture-codex-reconnect#credential-fixture-codex-reconnect");
});

test("a deleted Sandbox is announced once and leaves the list", async ({ page }) => {
  await openInventory(page);
  const status = page.locator("[data-inventory-status]");
  const rows = page.locator("tbody tr");
  await expect(rows).toHaveCount(4);
  // The post-delete message clears itself; an unchanged refresh says nothing.
  await page.clock.runFor(8_000);
  await expect(status).toBeEmpty();
  await refresh(page);
  await expect(status).toBeEmpty();
  await refresh(page, [{ id: oldPier, state: null }]);
  await expect(page.locator(`tr[data-environment-id="${oldPier}"]`)).toHaveCount(0);
  await expect(rows).toHaveCount(3);
  await expect(status).toHaveText("old-pier deleted.");
  await expect(page.getByRole("status")).toHaveCount(1);
  await expect(page.getByRole("status")).toHaveText("old-pier deleted.");
  // Later refreshes never repeat it, before or after the message clears.
  await refresh(page);
  await page.clock.runFor(8_000);
  await expect(status).toBeEmpty();
  await refresh(page);
  await refresh(page);
  await expect(status).toBeEmpty();
  expect(await announcements(page)).toEqual(["old-pier deleted."]);
});

test("a failed deletion is announced once and keeps the Sandbox listed", async ({ page }) => {
  await openInventory(page);
  const status = page.locator("[data-inventory-status]");
  await refresh(page, [{ id: oldPier, state: "error", tone: "danger" }]);
  await expect(status).toHaveText("old-pier could not be deleted.");
  const row = page.locator(`tr[data-environment-id="${oldPier}"]`);
  await expect(row.locator(".cw-status")).toHaveText("error");
  await refresh(page);
  expect(await announcements(page)).toEqual(["old-pier could not be deleted."]);
});

test("Stop and Start outcomes use the same announcement, one message per refresh", async ({ page }) => {
  await openInventory(page);
  const status = page.locator("[data-inventory-status]");
  await refresh(page, [{ id: quietMesa, state: "stopped", tone: "neutral" }, { id: dryHarbor, state: "running", tone: "success" }]);
  await expect(status).toHaveText("quiet-mesa stopped. dry-harbor is running.");
  await refresh(page, [{ id: quietMesa, state: "destroying", tone: "warning" }]);
  await expect(status).toHaveText("Deleting quiet-mesa…");
  expect(await announcements(page)).toEqual(["quiet-mesa stopped. dry-harbor is running.", "Deleting quiet-mesa…"]);
});

test("inventory stop requested toast dismisses promptly and clears when stopping settles (#6952)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const fixed = new Date("2026-12-02T22:00:00Z");
  await page.clock.install({ time: fixed });
  await page.clock.pauseAt(fixed);
  await page.route("**/reference/fixtures/sandboxes.html", async (route) => {
    const response = await route.fetch();
    const html = (await response.text()).replace(
      '<p class="cw-toast" role="status" data-inventory-status>Deleting old-pier…</p>',
      '<p class="cw-toast" role="status" data-inventory-status>Sandbox stop requested.</p>',
    );
    await route.fulfill({ response, body: html });
  });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  const status = page.locator("[data-inventory-status]");
  await expect(status).toHaveText("Sandbox stop requested.");
  // Dismisses promptly after 3.5 s instead of lingering.
  await page.clock.runFor(3_499);
  await expect(status).toHaveText("Sandbox stop requested.");
  await page.clock.runFor(1);
  await expect(status).toBeEmpty();

  // When a stopping row transitions live, the toast updates to the named live transition.
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  await expect(status).toHaveText("Sandbox stop requested.");
  await refresh(page, [{ id: quietMesa, state: "stopping", tone: "warning" }]);
  await expect(status).toHaveText("Stopping quiet-mesa…");
  await refresh(page, [{ id: quietMesa, state: "hibernating", tone: "warning" }]);
  await expect(status).toHaveText("Hibernating quiet-mesa…");
  await refresh(page, [{ id: quietMesa, state: "hibernated", tone: "neutral" }]);
  await expect(status).toHaveText("quiet-mesa hibernated.");
});

test("a failed refresh speaks once through the same status and keeps its note until recovery", async ({ page }) => {
  await openInventory(page);
  await page.clock.runFor(8_000);
  const note = page.locator("[data-environment-list-error]");
  for (let attempt = 0; attempt < 2; attempt += 1) {
    await page.locator("#environment-list").evaluate((list) => list.dispatchEvent(new CustomEvent("htmx:responseError", { bubbles: true })));
  }
  await expect(note).toBeVisible();
  await expect(page.getByRole("status")).toHaveCount(1);
  await expect(page.getByRole("status")).toHaveText("Sandbox list could not be refreshed. Retrying…");
  await refresh(page);
  await expect(note).toBeHidden();
  expect(await announcements(page)).toEqual(["Sandbox list could not be refreshed. Retrying…"]);
});

test("a refresh under a different search compares nothing and announces nothing", async ({ page }) => {
  await openInventory(page);
  await page.clock.runFor(8_000);
  // Typing a search narrows the next refresh: old-pier is filtered, not deleted.
  await refresh(page, [{ id: oldPier, state: null }], "quiet");
  await refresh(page, [], "quiet");
  await expect(page.locator("[data-inventory-status]")).toBeEmpty();
  expect(await announcements(page)).toEqual([]);
});

// The list's poll as htmx runs it: a cancelable htmx:beforeRequest on the
// list, then, unless a listener cancelled the request, its answer.
async function poll(page: Page): Promise<boolean> {
  const sent = await ask(page);
  if (sent) await answer(page);
  return sent;
}

const ask = (page: Page) => page.locator("#environment-list").evaluate((list) =>
  list.dispatchEvent(new CustomEvent("htmx:beforeRequest", {
    bubbles: true, cancelable: true, detail: { elt: list, target: list },
  })));

// The answer as htmx takes it: htmx:beforeSwap on the list, then the fragment
// swap unless a listener set shouldSwap to false. Whether it swapped.
async function answer(page: Page): Promise<boolean> {
  const swap = await page.locator("#environment-list").evaluate((list) => {
    const detail = { elt: list, target: list, shouldSwap: true };
    return list.dispatchEvent(new CustomEvent("htmx:beforeSwap", { bubbles: true, cancelable: true, detail }))
      && detail.shouldSwap;
  });
  if (swap) await refresh(page);
  return swap;
}

test("a row menu stays open through the list's refresh until it is closed", async ({ page }) => {
  await openInventory(page);
  const menu = () => page.locator(`tr[data-environment-id="${quietMesa}"] details.cw-row-menu`);
  await menu().locator(":scope > summary").click();
  await expect(menu()).toHaveJSProperty("open", true);
  // While it is open the list waits rather than replace the row under it.
  expect(await poll(page)).toBe(false);
  await expect(menu()).toHaveJSProperty("open", true);
  // A click elsewhere closes it, and the next refresh runs.
  await page.locator("main h1").click();
  await expect(menu()).toHaveJSProperty("open", false);
  expect(await poll(page)).toBe(true);
  await expect(menu()).toHaveJSProperty("open", false);
});

// The list's own request goes out before a menu opens, as the live stream's
// first resync does on every page load; its answer must not replace the menu
// that opened while it was on its way (#5383, seen on Dev).
test("a list refresh already on its way when a row menu opens leaves the menu open, and runs once it closes", async ({ page }) => {
  await openLiveInventory(page);
  const menu = () => page.locator(`tr[data-environment-id="${quietMesa}"] details.cw-row-menu`);
  expect(await ask(page)).toBe(true);
  await menu().locator(":scope > summary").click();
  await expect(menu()).toHaveJSProperty("open", true);
  expect(await answer(page)).toBe(false);
  await expect(menu()).toHaveJSProperty("open", true);
  // Closing it runs the refresh it held, once.
  await page.locator("main h1").click();
  await expect(menu()).toHaveJSProperty("open", false);
  await expect.poll(() => listRefreshes(page)).toBe(1);
});

test("an open row menu sits above the other rows' menu buttons", { tag: "@mobile" }, async ({ page }) => {
  await openInventory(page);
  const menu = page.locator(`tr[data-environment-id="${quietMesa}"] details.cw-row-menu`);
  await menu.locator(":scope > summary").click();
  const covered = await menu.locator(".cw-menu-panel").evaluate((panel) => {
    const box = panel.getBoundingClientRect();
    const others = [...document.querySelectorAll<HTMLElement>("details.cw-row-menu > summary")]
      .filter((summary) => !panel.parentElement!.contains(summary));
    return others.flatMap((summary) => {
      const { left, top, width, height } = summary.getBoundingClientRect();
      const [x, y] = [left + width / 2, top + height / 2];
      if (x < box.left || x > box.right || y < box.top || y > box.bottom) return [];
      return [panel.contains(document.elementFromPoint(x, y))];
    });
  });
  // At least one other button lies under the panel, and none shows through it.
  expect(covered.length).toBeGreaterThan(0);
  expect(covered.every(Boolean)).toBe(true);
});

test("a row menu's actions open dialogs, with no caret, and Cancel returns to the action", async ({ page }) => {
  await openInventory(page);
  const row = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  const panel = row.locator(".cw-row-menu > .cw-menu-panel");
  const carets = await panel.locator("summary").evaluateAll((summaries) => summaries
    .filter((summary) => summary.checkVisibility() && getComputedStyle(summary, "::before").content !== "none")
    .map((summary) => summary.textContent));
  expect(carets).toEqual([]);
  for (const [action, dialogName] of [
    ["Secrets and credentials", "Secrets and credentials of quiet-mesa"],
    ["Resize", "Resize quiet-mesa"],
    ["Delete", "Delete quiet-mesa?"],
  ]) {
    const item = panel.getByRole("button", { name: action, exact: true });
    await item.focus();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: dialogName, exact: true });
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: /^(Cancel|Close)$/ }).click();
    await expect(dialog).toBeHidden();
    await expect(item).toBeFocused();
  }
});

// Live updates (#4762; private-docs designs/live-updates.md §3a). The list
// makes no request of its own: a live change re-fetches only that row, and an
// open row menu or dialog is never replaced. The row fragment is answered by
// the test; the list refresh is the event htmx would answer.
async function openLiveInventory(page: Page) {
  await openInventory(page);
  const asked: string[] = [];
  const rows = new Map<string, { status: number; body?: string }>();
  await page.route("**/reference/fixtures/sandbox-row/*", (route) => {
    const id = new URL(route.request().url()).pathname.split("/").pop() ?? "";
    asked.push(id);
    const answer = rows.get(id) ?? { status: 204 };
    return route.fulfill({ status: answer.status, contentType: "text/html", body: answer.body ?? "" });
  });
  await page.locator("#environment-list").evaluate((list) => {
    const refreshes: number[] = [];
    list.addEventListener("codewire:sandbox-list-refresh", () => refreshes.push(Date.now()));
    Object.assign(window, { listRefreshes: refreshes });
  });
  return { asked, rows };
}

const listRefreshes = (page: Page) => page.evaluate(() =>
  (window as unknown as { listRefreshes: number[] }).listRefreshes.length);

const live = (page: Page, kind: "sandbox" | "resize" | "resync", environment = "", organization = "org_fixture") =>
  page.evaluate(({ kind, environment, organization }) => document.body.dispatchEvent(
    new CustomEvent(`codewire:live:${kind}`, { detail: { organization, environment } })), { kind, environment, organization });

// The row as the server would render it after the Sandbox stopped.
const stoppedRow = (page: Page, id: string) => page.locator(`tr[data-environment-id="${id}"]`).evaluate((row) =>
  row.outerHTML.replace('data-environment-state="running"', 'data-environment-state="stopped"'));

test("a live change re-fetches only that row, replaces it, and announces it", async ({ page }) => {
  const { asked, rows } = await openLiveInventory(page);
  rows.set(quietMesa, { status: 200, body: await stoppedRow(page, quietMesa) });
  await live(page, "sandbox", quietMesa);
  await live(page, "sandbox", quietMesa);
  await page.clock.runFor(300);
  // Two events within 250 ms are one request, for that row only.
  await expect.poll(() => asked).toEqual([quietMesa]);
  await expect(page.locator(`tr[data-environment-id="${quietMesa}"]`)).toHaveAttribute("data-environment-state", "stopped");
  await expect.poll(() => announcements(page)).toContain("quiet-mesa stopped.");
  expect(await listRefreshes(page)).toBe(0);
  // Without an event, nothing is asked for.
  await page.clock.runFor(60_000);
  expect(asked).toEqual([quietMesa]);
});

test("a replaced row's menu works as the first one did: Stop and its dialogs open and close", async ({ page }) => {
  const { rows } = await openLiveInventory(page);
  // The row as the server sends it: Stop hidden behind its no-script fallback.
  const served = await page.locator(`tr[data-environment-id="${quietMesa}"]`).evaluate((row) => {
    const copy = row.cloneNode(true) as HTMLElement;
    copy.querySelector("[data-inventory-stop]")?.setAttribute("hidden", "");
    copy.querySelector("[data-inventory-stop-fallback]")?.removeAttribute("hidden");
    copy.setAttribute("data-live-replaced", "");
    return copy.outerHTML;
  });
  rows.set(quietMesa, { status: 200, body: served });
  await live(page, "sandbox", quietMesa);
  await page.clock.runFor(300);
  const row = page.locator(`tr[data-environment-id="${quietMesa}"][data-live-replaced]`);
  await expect(row).toHaveCount(1);
  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await expect(row.locator("[data-inventory-stop-fallback]")).toBeHidden();
  await row.getByRole("button", { name: "Stop", exact: true }).click();
  const stop = page.getByRole("dialog", { name: "Stop quiet-mesa?", exact: true });
  await expect(stop).toBeVisible();
  await stop.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(stop).toBeHidden();
  // Cancel returns to the open menu. The row's own dialog closes from its
  // backdrop, as before the update.
  await expect(row.locator("details.cw-row-menu")).toHaveJSProperty("open", true);
  await row.getByRole("button", { name: "Secrets and credentials", exact: true }).click();
  const sources = page.getByRole("dialog", { name: "Secrets and credentials of quiet-mesa", exact: true });
  await expect(sources).toBeVisible();
  await page.mouse.click(4, 4);
  await expect(sources).toBeHidden();
});

test("an open row menu holds its row's update until it closes, then runs it once", async ({ page }) => {
  const { asked, rows } = await openLiveInventory(page);
  rows.set(quietMesa, { status: 200, body: await stoppedRow(page, quietMesa) });
  const menu = page.locator(`tr[data-environment-id="${quietMesa}"] details.cw-row-menu`);
  await page.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await expect(menu).toHaveAttribute("open", "");
  await live(page, "sandbox", quietMesa);
  await page.clock.runFor(300);
  expect(asked).toEqual([]);
  await expect(menu).toHaveAttribute("open", "");
  // A whole-list update waits for it too.
  await live(page, "resync");
  expect(await listRefreshes(page)).toBe(0);
  await page.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  // Closing runs what waited: the list, once, which covers the row.
  await expect.poll(() => listRefreshes(page)).toBe(1);
});

test("a Sandbox with no row, a row that left the view, and a resync re-fetch the list", async ({ page }) => {
  const { asked } = await openLiveInventory(page);
  await live(page, "sandbox", "00000000-0000-0000-0000-0000000000aa");
  await page.clock.runFor(300);
  await expect.poll(() => listRefreshes(page)).toBe(1);
  expect(asked).toEqual([]);
  // The row fragment answers 204: the Sandbox left this view.
  await live(page, "sandbox", dryHarbor);
  await page.clock.runFor(300);
  await expect.poll(() => asked).toEqual([dryHarbor]);
  await expect.poll(() => listRefreshes(page)).toBe(2);
  await live(page, "resync");
  await expect.poll(() => listRefreshes(page)).toBe(3);
});

test("another organization's change touches nothing", async ({ page }) => {
  const { asked } = await openLiveInventory(page);
  await live(page, "sandbox", quietMesa, "org_other");
  await page.clock.runFor(300);
  expect(asked).toEqual([]);
  expect(await listRefreshes(page)).toBe(0);
});

test("an active resize card re-reads itself on its Sandbox's resize events and on resync, and on nothing else (#4762)", async ({ page }) => {
  await openLiveInventory(page);
  // An active card as environment-resize-operation.html renders it; its
  // hx-trigger turns codewire:resize-operation-refresh into its request.
  await page.evaluate((id) => {
    const card = document.createElement("section");
    card.id = "environment-resize-operation";
    card.dataset.environmentId = id;
    card.setAttribute("hx-get", `resize-card?resize_environment=${id}`);
    const refreshes: number[] = [];
    card.addEventListener("codewire:resize-operation-refresh", () => refreshes.push(Date.now()));
    Object.assign(window, { cardRefreshes: refreshes });
    document.querySelector("main")?.append(card);
  }, quietMesa);
  const cardRefreshes = () => page.evaluate(() => (window as unknown as { cardRefreshes: number[] }).cardRefreshes.length);
  // Ten seconds with no change, another Sandbox's resize, and a Sandbox
  // change that is not a resize ask for nothing.
  await page.clock.runFor(10_000);
  await live(page, "resize", dryHarbor);
  await live(page, "sandbox", quietMesa);
  expect(await cardRefreshes()).toBe(0);
  await live(page, "resize", quietMesa);
  expect(await cardRefreshes()).toBe(1);
  await live(page, "resync");
  expect(await cardRefreshes()).toBe(2);
  // A card whose resize has finished has no request to make.
  await page.locator("#environment-resize-operation").evaluate((card) => card.removeAttribute("hx-get"));
  await live(page, "resize", quietMesa);
  await live(page, "resync");
  expect(await cardRefreshes()).toBe(2);
});

test("row overflow menus offer Suspend, Hibernate, Snapshot, and Fork with native dialogs", { tag: "@mobile" }, async ({ page }) => {
  await openInventory(page);
  const viewportWidth = page.viewportSize()!.width;
  const assertFitsViewport = async (locator: import("@playwright/test").Locator) => {
    const box = await locator.boundingBox();
    expect(box).not.toBeNull();
    expect(box!.x).toBeGreaterThanOrEqual(-1);
    expect(box!.x + box!.width).toBeLessThanOrEqual(viewportWidth + 1);
  };
  // Running standard Sandbox: Suspend, Hibernate dialog, and Fork dialog.
  const runningRow = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  await runningRow.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await assertFitsViewport(runningRow.locator("details.cw-row-menu > .cw-menu-panel"));
  await expect(runningRow.getByRole("button", { name: "Suspend", exact: true })).toBeVisible();
  await runningRow.getByRole("button", { name: "Hibernate", exact: true }).click();
  const hibernate = page.getByRole("dialog", { name: "Hibernate quiet-mesa?", exact: true });
  await expect(hibernate).toBeVisible();
  await assertFitsViewport(hibernate);
  await expect(hibernate.getByRole("button", { name: "Hibernate Sandbox", exact: true })).toBeVisible();
  await hibernate.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(hibernate).toBeHidden();

  const runningMenu = runningRow.locator("details.cw-row-menu");
  if (!(await runningMenu.evaluate((node) => (node as HTMLDetailsElement).open))) {
    await runningRow.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  }
  await expect(runningRow.getByRole("button", { name: "Create snapshot", exact: true })).toHaveCount(0);
  await runningRow.getByRole("button", { name: "Snapshots", exact: true }).click();
  const runningFork = page.getByRole("dialog", { name: "Snapshots of quiet-mesa", exact: true });
  await expect(runningFork).toBeVisible();
  await assertFitsViewport(runningFork);
  await expect(runningFork).toContainText("No snapshots of quiet-mesa yet.");
  await expect(runningFork.getByLabel("Create snapshot", { exact: true })).toHaveValue("quiet-mesa-snapshot");
  await runningFork.getByRole("button", { name: "Close", exact: true }).click();
  await expect(runningFork).toBeHidden();
  await runningRow.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await expect(runningMenu).toHaveJSProperty("open", false);

  // Stopped Sandbox: unified Snapshots dialog with inline create form and ready snapshot.
  const stoppedRow = page.locator(`tr[data-environment-id="${dryHarbor}"]`);
  const stoppedMenu = stoppedRow.locator("details.cw-row-menu");
  if (!(await stoppedMenu.evaluate((node) => (node as HTMLDetailsElement).open))) {
    await stoppedRow.getByLabel("Actions for dry-harbor", { exact: true }).click();
  }
  await expect(stoppedRow.getByRole("button", { name: "Create snapshot", exact: true })).toHaveCount(0);
  await stoppedRow.getByRole("button", { name: "Snapshots", exact: true }).click();
  const stoppedFork = page.getByRole("dialog", { name: "Snapshots of dry-harbor", exact: true });
  await expect(stoppedFork).toBeVisible();
  await assertFitsViewport(stoppedFork);
  await expect(stoppedFork).toContainText("dry-harbor-snap");
  await expect(stoppedFork.getByLabel("Create snapshot", { exact: true })).toHaveValue("dry-harbor-snapshot");
  await expect(stoppedFork.getByRole("link", { name: "Create Sandbox from dry-harbor-snap", exact: true })).toBeVisible();
  await stoppedFork.getByRole("button", { name: "Close", exact: true }).click();
  await expect(stoppedFork).toBeHidden();
});

test("row overflow menus offer Save checkpoint, Restore checkpoint with confirmation guards, and live Fork (#6819)", { tag: "@mobile" }, async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  await openInventory(page);
  const viewportWidth = page.viewportSize()!.width;
  const assertFitsViewport = async (locator: import("@playwright/test").Locator) => {
    const box = await locator.boundingBox();
    expect(box).not.toBeNull();
    expect(box!.x).toBeGreaterThanOrEqual(-1);
    expect(box!.x + box!.width).toBeLessThanOrEqual(viewportWidth + 1);
  };

  // Running standard Sandbox: Save checkpoint…, Restore checkpoint…, and Fork.
  const runningRow = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  const runningMenu = runningRow.locator("details.cw-row-menu");
  const ensureRunningMenuOpen = async () => {
    if (!(await runningMenu.evaluate((node) => (node as HTMLDetailsElement).open))) {
      await runningRow.getByLabel("Actions for quiet-mesa", { exact: true }).click();
    }
  };

  await ensureRunningMenuOpen();
  await runningRow.getByRole("button", { name: "Save checkpoint…", exact: true }).click();
  const saveDialog = page.getByRole("dialog", { name: "Save checkpoint of quiet-mesa", exact: true });
  await expect(saveDialog).toBeVisible();
  await assertFitsViewport(saveDialog);
  const nameInput = saveDialog.getByLabel("Checkpoint name", { exact: true });
  await expect(nameInput).toHaveValue("quiet-mesa-checkpoint");
  expect(await nameInput.evaluate((input) => (input as HTMLInputElement).checkValidity())).toBe(true);
  await saveDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(saveDialog).toBeHidden();

  await ensureRunningMenuOpen();
  await runningRow.getByRole("button", { name: "Restore checkpoint…", exact: true }).click();
  const runningCheckpoints = page.getByRole("dialog", { name: "Checkpoints of quiet-mesa", exact: true });
  await expect(runningCheckpoints).toBeVisible();
  await assertFitsViewport(runningCheckpoints);
  await expect(runningCheckpoints).toContainText("No checkpoints of quiet-mesa yet.");
  const inlineName = runningCheckpoints.getByLabel("Save checkpoint", { exact: true });
  await expect(inlineName).toHaveValue("quiet-mesa-checkpoint");
  expect(await inlineName.evaluate((input) => (input as HTMLInputElement).checkValidity())).toBe(true);
  await runningCheckpoints.getByRole("button", { name: "Close", exact: true }).click();
  await expect(runningCheckpoints).toBeHidden();

  await ensureRunningMenuOpen();
  await runningRow.getByRole("button", { name: "Fork", exact: true }).click();
  const forkDialog = page.getByRole("dialog", { name: "Fork quiet-mesa", exact: true });
  await expect(forkDialog).toBeVisible();
  await assertFitsViewport(forkDialog);
  await expect(forkDialog.getByLabel("Fork name (optional)", { exact: true })).toHaveValue("quiet-mesa-fork");
  await forkDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(forkDialog).toBeHidden();
  if (await runningMenu.evaluate((node) => (node as HTMLDetailsElement).open)) {
    await runningRow.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  }
  await expect(runningMenu).toHaveJSProperty("open", false);

  // Stopped Sandbox: Restore checkpoint… is offered with saved checkpoint + confirmation guards, while Save checkpoint… and Fork are hidden.
  const stoppedRow = page.locator(`tr[data-environment-id="${dryHarbor}"]`);
  await stoppedRow.getByLabel("Actions for dry-harbor", { exact: true }).click();
  await expect(stoppedRow.getByRole("button", { name: "Save checkpoint…", exact: true })).toHaveCount(0);
  await expect(stoppedRow.getByRole("button", { name: "Fork", exact: true })).toHaveCount(0);
  await stoppedRow.getByRole("button", { name: "Restore checkpoint…", exact: true }).click();
  const stoppedCheckpoints = page.getByRole("dialog", { name: "Checkpoints of dry-harbor", exact: true });
  await expect(stoppedCheckpoints).toBeVisible();
  await assertFitsViewport(stoppedCheckpoints);
  await expect(stoppedCheckpoints).toContainText("before-migration");
  await expect(stoppedCheckpoints).toContainText("2 GiB RAM · 3 GiB disk");

  // Nested Restore confirmation dialog stays visible above parent Checkpoints dialog and enforces discard checkbox.
  await stoppedCheckpoints.getByRole("button", { name: "Restore checkpoint before-migration", exact: true }).click();
  const restoreConfirm = page.getByRole("dialog", { name: "Restore before-migration?", exact: true });
  await expect(restoreConfirm).toBeVisible();
  await assertFitsViewport(restoreConfirm);
  await expect(restoreConfirm).toContainText("permanently discards its current running processes");
  const confirmCheckbox = restoreConfirm.getByRole("checkbox", { name: /I understand current memory and disk changes/ });
  expect(await confirmCheckbox.evaluate((input) => (input as HTMLInputElement).checkValidity())).toBe(false);
  await confirmCheckbox.check();
  expect(await confirmCheckbox.evaluate((input) => (input as HTMLInputElement).checkValidity())).toBe(true);
  await restoreConfirm.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(restoreConfirm).toBeHidden();
  await expect(stoppedCheckpoints).toBeVisible();

  // Nested Delete confirmation dialog also stacks cleanly above parent Checkpoints dialog.
  await stoppedCheckpoints.getByRole("button", { name: "Delete checkpoint before-migration", exact: true }).click();
  const deleteConfirm = page.getByRole("dialog", { name: "Delete before-migration?", exact: true });
  await expect(deleteConfirm).toBeVisible();
  await assertFitsViewport(deleteConfirm);
  await expect(deleteConfirm).toContainText("permanently deletes checkpoint before-migration");
  await deleteConfirm.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(deleteConfirm).toBeHidden();
  await expect(stoppedCheckpoints).toBeVisible();
  await stoppedCheckpoints.getByRole("button", { name: "Close", exact: true }).click();
  await expect(stoppedCheckpoints).toBeHidden();

  expect(consoleErrors).toEqual([]);
});

test("sandbox list shows compact TTL column without Name automatic-deletion sub-line and stacks Last event on two lines (#7016)", { tag: "@mobile" }, async ({ page }) => {
  const { rows } = await openLiveInventory(page);
  const table = page.locator("table.cw-sandbox-table");
  await expect(table.locator("tbody")).not.toContainText("Automatic deletion:");
  await expect(table.getByRole("columnheader", { name: "TTL", exact: true })).toBeVisible();

  const quietMesaRow = table.locator(`tr[data-environment-id="${quietMesa}"]`);
  const brightCoveRow = table.locator('tr[data-environment-id="00000000-0000-0000-0000-000000000002"]');
  const dryHarborRow = table.locator(`tr[data-environment-id="${dryHarbor}"]`);

  await expect(quietMesaRow.locator(".cw-sandbox-lifetime time")).toHaveText("4h");
  await expect(quietMesaRow.locator(".cw-sandbox-lifetime time")).toHaveAttribute("datetime", "2026-09-17T00:26:00.123456789Z");
  await expect(quietMesaRow.locator(".cw-sandbox-lifetime time")).toHaveAttribute("title", "Automatic deletion: 17 Sep 2026, 00:26 UTC");
  await expect(brightCoveRow.locator(".cw-sandbox-lifetime")).toHaveText("—");
  await expect(brightCoveRow.locator(".cw-sandbox-lifetime span")).toHaveAttribute("title", "Not currently scheduled");
  await expect(dryHarborRow.locator(".cw-sandbox-lifetime")).toHaveText("Protected");
  await expect(dryHarborRow.locator(".cw-sandbox-lifetime span")).toHaveAttribute("title", "Protected from automatic deletion");

  // No horizontal overflow at desktop or mobile widths.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);

  const viewportWidth = page.viewportSize()!.width;
  if (viewportWidth > 1024) {
    await expect(table.getByRole("columnheader", { name: "Last event", exact: true })).toBeVisible();
    const action = quietMesaRow.locator(".cw-sandbox-event-action");
    const time = quietMesaRow.locator(".cw-sandbox-event-time");
    await expect(action).toHaveText("Started");
    await expect(time).toHaveText("2m ago");
    const actionBox = (await action.boundingBox())!;
    const timeBox = (await time.boundingBox())!;
    expect(timeBox.y).toBeGreaterThanOrEqual(actionBox.y + actionBox.height - 1);
  }

  // Live SSE row replacement updates TTL and 2-line Last event in place.
  const updatedRow = await quietMesaRow.evaluate((row) => {
    const copy = row.cloneNode(true) as HTMLElement;
    copy.dataset.environmentState = "stopped";
    copy.querySelector(".cw-sandbox-lifetime")!.innerHTML = '<time datetime="2026-09-18T00:26:00.000000000Z" title="Automatic deletion: 18 Sep 2026, 00:26 UTC">1d</time>';
    copy.querySelector(".cw-sandbox-event-action")!.textContent = "Stopped";
    copy.querySelector(".cw-sandbox-event-time")!.textContent = "just now";
    return copy.outerHTML;
  });
  rows.set(quietMesa, { status: 200, body: updatedRow });
  await live(page, "sandbox", quietMesa);
  await page.clock.runFor(300);
  await expect(quietMesaRow.locator(".cw-sandbox-lifetime time")).toHaveText("1d");
  if (viewportWidth > 1024) {
    await expect(quietMesaRow.locator(".cw-sandbox-event-action")).toHaveText("Stopped");
    await expect(quietMesaRow.locator(".cw-sandbox-event-time")).toHaveText("just now");
  }
});

test("delete closes modal immediately and shows optimistic Deleting state while request is in flight (#7515)", async ({ page }) => {
  await openInventory(page);
  let releaseDelete!: () => void;
  const deleteHeld = new Promise<void>((resolve) => { releaseDelete = resolve; });
  await page.route("**/example-org/_actions/sandboxes/delete", async (route) => {
    await deleteHeld;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ status: "destroying" }),
    });
  });

  const row = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await row.getByRole("button", { name: "Delete", exact: true }).click();
  const dialog = page.locator(`#sandbox-${quietMesa}-delete`);
  await expect(dialog).toBeVisible();

  await dialog.getByRole("button", { name: "Delete permanently", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(row).toHaveAttribute("data-environment-state", "destroying");
  await expect(row.locator(".cw-status")).toHaveText("Deleting…");
  await expect(page.locator("[data-inventory-status]")).toHaveText("Deleting quiet-mesa…");
  await expect(page.locator(`.cw-rail-item[data-rail-sandbox-id="${quietMesa}"]`).first()).toHaveAttribute("data-rail-sandbox-deleting", "true");

  releaseDelete();
});

test("create sandbox modal transitions immediately into active creating state on submit (#7515)", async ({ page }) => {
  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/create-sandbox.html`, { waitUntil: "domcontentloaded" });
  const form = page.locator("[data-environment-form]");
  await form.evaluate((node) => {
    node.addEventListener("submit", (event) => event.preventDefault());
  });
  await page.getByLabel("Name", { exact: true }).fill("neon-meadow");
  await form.locator('[type="submit"]').click();
  const progress = form.locator("[data-create-progress]");
  await expect(progress).toBeVisible();
  await expect(progress.locator("[data-create-progress-title]")).toHaveText("Creating neon-meadow…");
  await expect(page.getByLabel("Name", { exact: true })).toBeHidden();
});

test("create sandbox sends exactly one create request on double-click and does not save a stale submit draft (#7549)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const fixtureUrl = `${origin}/reference/fixtures/create-sandbox.html`;
  await page.route(fixtureUrl, async (route) => {
    const response = await route.fetch();
    const html = (await response.text())
      .replace(
        'class="cw-environment-form"',
        'class="cw-environment-form" method="post" action="/example-org/_actions/sandboxes/create" target="create-submit-sink"',
      )
      .replace("</body>", '<iframe name="create-submit-sink" hidden></iframe></body>');
    await route.fulfill({ response, body: html });
  });

  let createPosts = 0;
  let releaseCreate!: () => void;
  const createHeld = new Promise<void>((resolve) => { releaseCreate = resolve; });
  let createResponseSeen!: () => void;
  const createArrived = new Promise<void>((resolve) => { createResponseSeen = resolve; });
  await page.route("**/example-org/_actions/sandboxes/create", async (route) => {
    createPosts += 1;
    createResponseSeen();
    await createHeld;
    await route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: "<!doctype html><title>Created</title><main>Sandbox created</main>",
    });
  });

  await page.goto(fixtureUrl, { waitUntil: "domcontentloaded" });
  const form = page.locator("[data-environment-form]");
  const submit = form.locator('[type="submit"]');
  await page.evaluate(() => window.sessionStorage.clear());

  await submit.click();
  await createArrived;
  await expect(submit).toHaveAttribute("aria-busy", "true");
  await expect(submit).toHaveAttribute("aria-disabled", "true");
  await expect(form.locator("[data-create-progress]")).toBeVisible();

  // Rapid second click and programmatic requestSubmit while in flight must be ignored.
  await submit.click({ force: true });
  await form.evaluate((node) => {
    if (node instanceof HTMLFormElement) node.requestSubmit();
  });

  const savedDraftKeys = await page.evaluate(() => {
    const keys: string[] = [];
    for (let i = 0; i < window.sessionStorage.length; i += 1) {
      const key = window.sessionStorage.key(i);
      if (key?.startsWith("codewire.create-selections.v1:") && key !== "codewire.create-selections.v1:pending-create") {
        keys.push(key);
      }
    }
    return keys;
  });
  expect(savedDraftKeys).toEqual([]);

  releaseCreate();
  await expect(page.frameLocator('iframe[name="create-submit-sink"]').locator("main")).toHaveText("Sandbox created");
  expect(createPosts).toBe(1);
  await expect(page.locator("body")).not.toContainText("A Sandbox with that name already exists.");
});

test("create sandbox auto-generated name avoids existing live sandboxes on mount, rail swap, and regenerate (#7549)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const fixtureUrl = `${origin}/reference/fixtures/create-sandbox.html`;
  await page.addInitScript(() => {
    Math.random = () => 0;
  });
  await page.route(fixtureUrl, async (route) => {
    const response = await route.fetch();
    const html = (await response.text())
      .replace(
        '<script src="../../environments.js" defer></script>',
        '<script src="../../environments.js" defer></script><script src="../../sandbox-settings.js" defer></script>',
      )
      .replace(
        "<main>",
        '<aside data-sandbox-rail><ul class="cw-rail-list"><li class="cw-rail-item" data-rail-sandbox-name="amber-alder" data-rail-sandbox-state="running" data-rail-sandbox-deleting="false"></li></ul></aside><main>',
      )
      .replace(
        'class="cw-drawer cw-environment-create"',
        'class="cw-drawer cw-environment-create cw-sandbox-settings"',
      )
      .replace(
        '<h2 id="environment-create-title">Create Sandbox</h2>',
        '<button class="cw-icon-button" type="button" hidden data-sandbox-back aria-label="Back to Sandbox settings"></button><h2 id="environment-create-title" tabindex="-1" data-sandbox-settings-title>Create Sandbox</h2>',
      )
      .replace(
        'data-form-type="other">',
        'data-form-type="other"><button class="cw-icon-button" type="button" hidden data-sandbox-name aria-label="Generate a new Sandbox name"></button>',
      )
      .replace(
        '<section class="cw-create-panel" data-create-resources',
        '<div data-sandbox-overview><button class="cw-row-button cw-sandbox-section-toggle" type="button" hidden data-sandbox-open="resources"><span class="cw-sandbox-section-name">Resources</span> <span data-sandbox-summary></span></button></div><section class="cw-create-panel" data-sandbox-detail="resources" data-create-resources',
      )
      .replace(
        '<datalist id="workspace-image-options"',
        '<ul data-sandbox-image-choices hidden></ul><datalist id="workspace-image-options"',
      )
      .replace(
        '<button class="cw-button cw-button--ghost cw-button--small" type="button" data-add-repository>',
        '<button class="cw-button cw-button--ghost cw-button--small" type="button" hidden data-sandbox-repository-open>Add repository</button><button class="cw-button cw-button--ghost cw-button--small" type="button" data-add-repository data-sandbox-repository-manual>',
      )
      .replace('<section class="cw-github-browser"', '<div data-sandbox-repository-picker><section class="cw-github-browser"')
      .replace('<div class="cw-manual-repositories"', '</div><div class="cw-manual-repositories"');
    await route.fulfill({ response, body: html });
  });

  await page.goto(fixtureUrl, { waitUntil: "domcontentloaded" });
  const nameInput = page.getByLabel("Name", { exact: true });
  // Initial mount must skip the live "amber-alder" sandbox in the rail.
  await expect(nameInput).toHaveValue("amber-aspen");

  // When a cold-tab rail swap later reveals that the untouched default name is taken,
  // reconcile it automatically to a free name.
  await page.evaluate(() => {
    const rail = document.querySelector("[data-sandbox-rail]")!;
    const item = document.createElement("li");
    item.className = "cw-rail-item";
    item.dataset.railSandboxName = "amber-aspen";
    item.dataset.railSandboxState = "running";
    item.dataset.railSandboxDeleting = "false";
    rail.querySelector(".cw-rail-list")!.append(item);
    rail.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
  });
  await expect(nameInput).toHaveValue("amber-birch");

  // Manual regenerate also skips all live rail names and the current value.
  await page.getByRole("button", { name: "Generate a new Sandbox name", exact: true }).click();
  await expect(nameInput).toHaveValue("amber-brook");

  // User-typed names are never overwritten by later rail swaps.
  await nameInput.fill("amber-alder");
  await page.evaluate(() => {
    document.querySelector("[data-sandbox-rail]")!.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
  });
  await expect(nameInput).toHaveValue("amber-alder");
});

test("row overflow menu opens Edit and Ports cleanly in the shared modal (#7515)", { tag: "@mobile" }, async ({ page }) => {
  await openInventory(page);
  const viewportWidth = page.viewportSize()!.width;
  const assertFitsViewport = async (locator: import("@playwright/test").Locator) => {
    const box = await locator.boundingBox();
    expect(box).not.toBeNull();
    expect(box!.x).toBeGreaterThanOrEqual(-1);
    expect(box!.x + box!.width).toBeLessThanOrEqual(viewportWidth + 1);
  };
  const row = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  const menu = row.locator("details.cw-row-menu");
  const dialog = page.locator("#sandbox-ports");

  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await expect(menu).toHaveJSProperty("open", true);
  await row.getByRole("button", { name: "Ports", exact: true }).click();
  await expect(menu).toHaveJSProperty("open", false);
  await expect(dialog).toBeVisible();
  await assertFitsViewport(dialog);
  await expect(dialog.locator("[data-workspace-settings-title]")).toHaveText("Ports");
  await expect(dialog.locator('[data-workspace-detail="ports"]')).toBeVisible();
  await dialog.getByRole("button", { name: "Close Edit Sandbox", exact: true }).click();
  await expect(dialog).toBeHidden();

  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await expect(menu).toHaveJSProperty("open", true);
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(menu).toHaveJSProperty("open", false);
  await expect(dialog).toBeVisible();
  await assertFitsViewport(dialog);
  await expect(dialog.locator("[data-workspace-settings-title]")).toHaveText("Edit quiet-mesa");
  await expect(dialog.locator("[data-workspace-settings-overview]")).toBeVisible();
  await dialog.getByRole("button", { name: "Close Edit Sandbox", exact: true }).click();
  await expect(dialog).toBeHidden();
});

test("sandboxes list hydrates immediately from sessionStorage SWR cache with fresh CSRF and clears on sign-out (#7515)", async ({ page }) => {
  await openInventory(page);
  const cachedKey = "codewire.swr.v1:list:org_fixture:\nall";
  const cachedValue = await page.evaluate((key) => window.sessionStorage.getItem(key), cachedKey);
  expect(cachedValue).not.toBeNull();
  const parsed = JSON.parse(cachedValue!) as { html: string; at: number };
  expect(parsed.html).toContain("quiet-mesa");

  // Simulate returning to a shell-first loading page with a fresh CSRF token.
  await page.evaluate((key) => {
    const raw = JSON.parse(window.sessionStorage.getItem(key)!);
    raw.html = raw.html.replaceAll("fixture-csrf", "stale-csrf-token");
    window.sessionStorage.setItem(key, JSON.stringify(raw));
  }, cachedKey);
  await page.route("**/reference/fixtures/sandboxes.html", async (route) => {
    const response = await route.fetch();
    let html = await response.text();
    html = html.replace(
      '<div id="environment-list" aria-live="off" data-organization-id="org_fixture" data-row-url="sandbox-row/">',
      '<div id="environment-list" aria-live="off" data-organization-id="org_fixture" data-row-url="sandbox-row/" data-environments-loading="true"><p role="status">Loading Sandboxes…</p></div><div hidden>',
    );
    html = html.replace('</div>\n      <p class="cw-field-help" data-environment-list-error', '</div></div>\n      <p class="cw-field-help" data-environment-list-error');
    html = html.replace('name="_csrf" value="fixture-csrf"', 'name="_csrf" value="fresh-csrf-token"');
    await route.fulfill({ status: 200, contentType: "text/html", body: html });
  });

  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/sandboxes.html`, { waitUntil: "domcontentloaded" });
  await expect(page.locator("#environment-list")).toContainText("quiet-mesa");
  await expect(page.locator("#environment-list")).not.toContainText("Loading Sandboxes…");

  // Sign-out purges all SWR cache entries.
  await page.evaluate(() => {
    const form = document.createElement("form");
    form.dataset.signOut = "";
    document.body.append(form);
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
  expect(await page.evaluate((key) => window.sessionStorage.getItem(key), cachedKey)).toBeNull();
});

test("submitting shared inventory stop dialog closes the row menu so refreshRow runs immediately (#7436)", async ({ page }) => {
  const { asked, rows } = await openLiveInventory(page);
  const stoppingRow = await page.locator(`tr[data-environment-id="${quietMesa}"]`).evaluate((row) =>
    row.outerHTML
      .replace('data-environment-state="running"', 'data-environment-state="stopping"')
      .replace(">Running<", ">Stopping<"));
  rows.set(quietMesa, { status: 200, body: stoppingRow });

  let stopPosts = 0;
  await page.route("**/example-org/_actions/sandboxes/stop", async (route) => {
    stopPosts += 1;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ status: "stopping" }),
    });
  });

  const row = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  const menu = row.locator("details.cw-menu");
  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await expect(menu).toHaveJSProperty("open", true);
  await row.getByRole("button", { name: "Stop", exact: true }).click();

  const dialog = page.locator("dialog[data-inventory-stop-dialog]");
  await expect(dialog).toBeVisible();
  await expect(menu).toHaveJSProperty("open", true);

  await dialog.getByRole("button", { name: "Stop Sandbox", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(menu).toHaveJSProperty("open", false);

  await expect.poll(() => stopPosts).toBe(1);
  await expect.poll(() => asked).toEqual([quietMesa]);
  await expect(page.locator(`tr[data-environment-id="${quietMesa}"]`)).toHaveAttribute("data-environment-state", "stopping");
  await expect(page.locator("[data-inventory-status]")).toHaveText("Stopping quiet-mesa…");
});

test("repeat-opening Ports from row menu across sandboxes via HTMX lands on Ports every time (#7515)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const fixtureUrl = `${origin}/reference/fixtures/sandboxes.html`;
  await page.route("**/__test-htmx.js", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/javascript", body: HTMX_SCRIPT });
  });
  await page.route(fixtureUrl, async (route) => {
    const response = await route.fetch();
    let html = await response.text();
    html = html.replace(
      '<script src="../../dashboard.js" defer></script>',
      '<script src="/__test-htmx.js" defer></script>\n  <script src="../../dashboard.js" defer></script>',
    );
    html = html.replace(
      'id="sandbox-ports" aria-labelledby="sandbox-ports-title">',
      'id="sandbox-ports" aria-labelledby="sandbox-ports-title" hx-trigger="codewire:dialog-open" hx-target="#sandbox-settings-content">',
    );
    html = html.replace(
      `data-inventory-ports data-environment-id="${quietMesa}" data-environment-name="quiet-mesa"`,
      `data-inventory-ports data-environment-id="${quietMesa}" data-environment-name="quiet-mesa" data-settings-url="/example-org/${quietMesa}/_fragments/sandbox-settings"`,
    );
    html = html.replace(
      `data-inventory-ports data-environment-id="${dryHarbor}" data-environment-name="dry-harbor"`,
      `data-inventory-ports data-environment-id="${dryHarbor}" data-environment-name="dry-harbor" data-settings-url="/example-org/${dryHarbor}/_fragments/sandbox-settings"`,
    );
    await route.fulfill({ status: 200, contentType: "text/html", body: html });
  });

  let releaseSecond!: () => void;
  const secondGate = new Promise<void>((resolve) => { releaseSecond = resolve; });
  let secondRequested!: () => void;
  const secondArrived = new Promise<void>((resolve) => { secondRequested = resolve; });
  await page.route("**/example-org/*/_fragments/sandbox-settings", async (route) => {
    const url = route.request().url();
    const isSecond = url.includes(dryHarbor);
    if (isSecond) {
      secondRequested();
      await secondGate;
    }
    const label = isSecond ? "dry-harbor" : "quiet-mesa";
    await route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<div class="cw-sandbox-overview" data-workspace-settings-overview>
        <button class="cw-row-button cw-sandbox-section-toggle" type="button" data-workspace-detail-open="ports"><span class="cw-sandbox-section-name">Ports</span><span class="cw-sandbox-section-value" data-workspace-ports-summary>No preview ports</span></button>
      </div>
      <section class="cw-sandbox-inline" aria-labelledby="sandbox-edit-ports" data-workspace-detail="ports" hidden>
        <header class="cw-create-section-label cw-sandbox-subpage-header"><button class="cw-icon-button" type="button" data-workspace-detail-back aria-label="Back to Sandbox settings"></button><h3 id="sandbox-edit-ports" tabindex="-1">Ports</h3></header>
        <div class="cw-sandbox-inline" id="sandbox-ports-content"><p class="cw-empty-inline">${label} ports</p><ul class="cw-port-list"></ul></div>
      </section>`,
    });
  });

  await page.goto(fixtureUrl, { waitUntil: "domcontentloaded" });
  const dialog = page.locator("#sandbox-ports");

  // First open: quiet-mesa Ports
  const firstRow = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  await firstRow.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await firstRow.getByRole("button", { name: "Ports", exact: true }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.locator('[data-workspace-detail="ports"]')).toBeVisible();
  await expect(dialog.locator("#sandbox-ports-content")).toContainText("quiet-mesa ports");
  await dialog.getByRole("button", { name: "Close Edit Sandbox", exact: true }).click();
  await expect(dialog).toBeHidden();

  // Second open: dry-harbor Ports (held briefly to prove detached first fragment does not consume pendingWorkspaceDetail)
  const secondRow = page.locator(`tr[data-environment-id="${dryHarbor}"]`);
  await secondRow.getByLabel("Actions for dry-harbor", { exact: true }).click();
  await secondRow.getByRole("button", { name: "Ports", exact: true }).click();
  await secondArrived;
  await expect(dialog.locator("[data-workspace-back]")).toBeHidden();
  releaseSecond();
  await expect(dialog.locator('[data-workspace-detail="ports"]')).toBeVisible();
  await expect(dialog.locator("[data-workspace-settings-overview]")).toBeHidden();
  await expect(dialog.locator("#sandbox-ports-content")).toContainText("dry-harbor ports");
});

test("SWR list cache persists optimistic deleting state and evicts stale cache on start card (#7515)", async ({ page }) => {
  await openInventory(page);
  const cachedKey = "codewire.swr.v1:list:org_fixture:\nall";
  await page.route("**/example-org/_actions/sandboxes/delete", async (route) => {
    await new Promise(() => {});
  });

  const row = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await row.getByRole("button", { name: "Delete", exact: true }).click();
  await page.locator(`#sandbox-${quietMesa}-delete`).getByRole("button", { name: "Delete permanently", exact: true }).click();

  // Cache immediately reflects Deleting… so navigating away never reverts to Running.
  const duringDelete = await page.evaluate((key) => window.sessionStorage.getItem(key), cachedKey);
  expect(duringDelete).not.toBeNull();
  expect(JSON.parse(duringDelete!).html).toContain('data-environment-state="destroying"');

  // Transitioning to the first-run start card evicts the stale table entry.
  await page.locator("#environment-list").evaluate((list) => {
    const start = document.createElement("section");
    start.dataset.sandboxStartState = "true";
    start.textContent = "Create your first Sandbox";
    list.replaceChildren(start);
    list.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
  });
  expect(await page.evaluate((key) => window.sessionStorage.getItem(key), cachedKey)).toBeNull();
});

test("cw-morph preserves unchanged rows and focus across HTMX Sandboxes list revalidation (#7515)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const fixtureUrl = `${origin}/reference/fixtures/sandboxes.html`;
  await page.route("**/__test-htmx.js", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/javascript", body: HTMX_SCRIPT });
  });
  let fragmentHtml = "";
  await page.route(fixtureUrl, async (route) => {
    const response = await route.fetch();
    let html = await response.text();
    html = html.replace(
      '<script src="../../dashboard.js" defer></script>',
      '<script src="/__test-htmx.js" defer></script>\n  <script src="../../dashboard.js" defer></script>',
    );
    html = html.replace(
      'id="environment-list" aria-live="off" data-organization-id="org_fixture" data-row-url="sandbox-row/"',
      'id="environment-list" aria-live="off" data-organization-id="org_fixture" data-row-url="sandbox-row/" hx-get="/example-org/_fragments/sandboxes" hx-trigger="codewire:sandbox-list-refresh" hx-swap="innerHTML"',
    );
    await route.fulfill({ status: 200, contentType: "text/html", body: html });
  });
  await page.route("**/example-org/_fragments/sandboxes*", async (route) => {
    await route.fulfill({ status: 200, contentType: "text/html", body: fragmentHtml });
  });

  await page.goto(fixtureUrl, { waitUntil: "domcontentloaded" });
  fragmentHtml = await page.locator("#environment-list").evaluate((list) =>
    list.innerHTML.replace(
      'data-environment-name="dry-harbor" data-environment-state="stopped"',
      'data-environment-name="dry-harbor" data-environment-state="starting"',
    ),
  );
  await page.locator(`tr[data-environment-id="${quietMesa}"]`).evaluate((row) => {
    (row as HTMLElement & { __cwPreserved?: boolean }).__cwPreserved = true;
    row.querySelector<HTMLAnchorElement>("a.cw-environment-name")?.focus();
  });

  await page.locator("#environment-list").evaluate((list) => {
    list.dispatchEvent(new CustomEvent("codewire:sandbox-list-refresh"));
  });

  await expect(page.locator(`tr[data-environment-id="${dryHarbor}"]`)).toHaveAttribute("data-environment-state", "starting");
  const preserved = await page.locator(`tr[data-environment-id="${quietMesa}"]`).evaluate((row) => ({
    sameNode: (row as HTMLElement & { __cwPreserved?: boolean }).__cwPreserved === true,
    stillFocused: document.activeElement === row.querySelector("a.cw-environment-name"),
  }));
  expect(preserved.sameNode).toBe(true);
  expect(preserved.stillFocused).toBe(true);
});

test("stop action shows optimistic Stopping state immediately and rolls back on failure (#7515)", async ({ page }) => {
  const { rows } = await openLiveInventory(page);
  const originalRow = await page.locator(`tr[data-environment-id="${quietMesa}"]`).evaluate((row) => row.outerHTML);
  rows.set(quietMesa, { status: 200, body: originalRow });

  let releaseStop!: () => void;
  const stopHeld = new Promise<void>((resolve) => { releaseStop = resolve; });
  await page.route("**/example-org/_actions/sandboxes/stop", async (route) => {
    await stopHeld;
    await route.fulfill({
      status: 500,
      contentType: "application/json",
      body: JSON.stringify({ message: "Stop failed" }),
    });
  });

  const row = page.locator(`tr[data-environment-id="${quietMesa}"]`);
  await row.getByLabel("Actions for quiet-mesa", { exact: true }).click();
  await row.getByRole("button", { name: "Stop", exact: true }).click();
  await page.locator("dialog[data-inventory-stop-dialog]").getByRole("button", { name: "Stop Sandbox", exact: true }).click();

  // Optimistic feedback appears BEFORE the network response arrives.
  await expect(row).toHaveAttribute("data-environment-state", "stopping");
  await expect(row.locator(".cw-status")).toHaveText("Stopping…");
  await expect(page.locator("[data-inventory-status]")).toHaveText("Stopping quiet-mesa…");
  await expect(page.locator(`.cw-rail-item[data-rail-sandbox-id="${quietMesa}"]`).first().locator(".cw-rail-dot")).toHaveAttribute("data-tone", "warning");

  // On failure, row rolls back to true server state and announces the error.
  releaseStop();
  await expect(page.locator("[data-inventory-status]")).toHaveText("Stop failed");
  await expect(page.locator(`tr[data-environment-id="${quietMesa}"]`)).toHaveAttribute("data-environment-state", "running");
});

test("sidebar rail lifecycle actions run via async JSON with optimistic feedback and no page reload (#7515)", async ({ page }) => {
  await openInventory(page);
  await page.evaluate(() => { (window as unknown as { __noReload?: boolean }).__noReload = true; });
  let releaseSuspend!: () => void;
  const suspendHeld = new Promise<void>((resolve) => { releaseSuspend = resolve; });
  let acceptHeader = "";
  await page.route("**/example-org/_actions/sandboxes/suspend", async (route) => {
    acceptHeader = route.request().headers()["accept"] || "";
    await suspendHeld;
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "ok" }) });
  });

  const railItem = page.locator(`.cw-sidebar-slot .cw-rail-item[data-rail-sandbox-id="${quietMesa}"]`);
  await railItem.hover();
  await railItem.locator(".cw-rail-more").click();
  const popover = page.locator("#rail-menu-popover");
  await expect(popover).toBeVisible();
  await popover.getByRole("menuitem", { name: /Suspend/ }).click();

  // Optimistic rail + inventory feedback immediately, zero page reload.
  await expect(railItem).toHaveAttribute("data-rail-sandbox-state", "suspending");
  await expect(railItem.locator(".cw-rail-dot")).toHaveAttribute("data-tone", "warning");
  await expect(page.locator(`tr[data-environment-id="${quietMesa}"]`)).toHaveAttribute("data-environment-state", "suspending");
  await expect.poll(() => acceptHeader).toContain("application/json");
  expect(await page.evaluate(() => (window as unknown as { __noReload?: boolean }).__noReload)).toBe(true);
  releaseSuspend();
});

test("Sandboxes search and state filter update via HTMX without full-page reload (#7515)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const fixtureUrl = `${origin}/reference/fixtures/sandboxes.html`;
  await page.route("**/__test-htmx.js", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/javascript", body: HTMX_SCRIPT });
  });
  await page.route(fixtureUrl, async (route) => {
    const response = await route.fetch();
    let html = await response.text();
    html = html.replace(
      '<script src="../../dashboard.js" defer></script>',
      '<script src="/__test-htmx.js" defer></script>\n  <script src="../../dashboard.js" defer></script>',
    );
    await route.fulfill({ status: 200, contentType: "text/html", body: html });
  });

  const requestedQueries: string[] = [];
  await page.route("**/example-org/_fragments/sandboxes*", async (route) => {
    const url = new URL(route.request().url());
    requestedQueries.push(url.searchParams.toString());
    await route.fulfill({
      status: 200,
      contentType: "text/html",
      body: `<div class="cw-table-shell cw-sandbox-table-shell cw-table-shell--plain" data-list-search="${url.searchParams.get("search") || ""}" data-list-state="${url.searchParams.get("state") || "all"}"><table class="cw-table cw-sandbox-table"><tbody><tr data-environment-id="${dryHarbor}" data-environment-name="dry-harbor" data-environment-state="stopped"><td><strong class="cw-environment-name">dry-harbor</strong></td></tr></tbody></table></div>`,
    });
  });

  await page.goto(fixtureUrl, { waitUntil: "domcontentloaded" });
  await page.evaluate(() => { (window as unknown as { __noReload?: boolean }).__noReload = true; });
  const searchInput = page.locator("#environment-search");
  await searchInput.fill("dry");
  await expect.poll(() => requestedQueries.some((q) => q.includes("search=dry"))).toBe(true);
  await expect(page.locator("#environment-list")).toContainText("dry-harbor");
  await expect(page.locator("#environment-list")).not.toContainText("quiet-mesa");
  expect(await page.evaluate(() => (window as unknown as { __noReload?: boolean }).__noReload)).toBe(true);
  expect(new URL(page.url()).searchParams.get("search")).toBe("dry");
});
