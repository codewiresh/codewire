// covers: templates/sandbox-audit.html
import { expect, test, type Page } from "./helpers/fixture-test";

// A Sandbox's Audit log page (#6189). When the live stream says the Sandbox
// has new events, or resyncs, the page reads itself again through its own
// route, marks the events it hadn't shown as New and says what arrived.
test.use({ storageState: { cookies: [], origins: [] }, contextOptions: { reducedMotion: "reduce" } });

const environment = "11111111-1111-1111-1111-111111111111";
const added = '<li class="cw-audit-event" data-kind="refused" data-event-id="aud_new"><time datetime="2026-11-23T14:50">14:50</time><span class="cw-status cw-status--pill" data-tone="warning">Refused</span><div class="cw-audit-copy"><p>Refused <code>registry.npmjs.org:443</code> (tcp)</p><p class="cw-audit-meta">name not allowed by walk-docs rev 2</p></div><div></div></li>';

// The fixture, then on each later read the fixture with one more event at
// the top and without the design's own New mark.
const open = async (page: Page) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  // The fixture's events are on 23 November in local time; its days stay
  // Today and Yesterday.
  await page.clock.setFixedTime(new Date("2026-11-23T15:00:00"));
  const url = `${origin}/reference/fixtures/sandbox-audit.html`;
  const reads: string[] = [];
  await page.route(url, async (route) => {
    reads.push(route.request().url());
    if (reads.length === 1) return route.continue();
    const body = (await (await route.fetch()).text())
      .replaceAll(" data-new", "")
      .replace('<span class="cw-audit-new">New</span>', "")
      .replace('<ol class="cw-audit-list">', `<ol class="cw-audit-list">${added}`);
    await route.fulfill({ status: 200, contentType: "text/html", body });
  });
  await page.goto(url);
  await page.addScriptTag({ url: `${origin}/sandbox-audit.js` });
  return reads;
};

const live = (page: Page, kind: string, id = environment) => page.evaluate(({ kind, id }) =>
  document.body.dispatchEvent(new CustomEvent(`codewire:live:${kind}`, { detail: { organization: "org_fixture", environment: id } })), { kind, id });

test("a new event on the live stream is read in, marked New and announced", async ({ page }) => {
  const reads = await open(page);
  const rows = page.locator(".cw-audit-event");
  await expect(rows).toHaveCount(20);
  // Another Sandbox's events don't read this page.
  await live(page, "audit", "22222222-2222-2222-2222-222222222222");
  await page.waitForTimeout(300);
  expect(reads).toHaveLength(1);

  await live(page, "audit");
  await expect(rows).toHaveCount(21);
  expect(reads).toHaveLength(2);
  const fresh = page.locator(".cw-audit-event[data-new]");
  await expect(fresh).toHaveCount(1);
  await expect(fresh).toHaveAttribute("data-event-id", "aud_new");
  await expect(fresh.locator(".cw-audit-new")).toHaveText("New");
  await expect(page.getByRole("heading", { name: "Today", exact: true })).toHaveCount(1);
  await expect(page.locator("[data-audit-live]")).toHaveText("1 new event: Refused registry.npmjs.org:443 (tcp)");

  // A resync reads the page again; nothing is new any more.
  await live(page, "resync");
  await expect.poll(() => reads.length).toBe(3);
  await expect(page.locator(".cw-audit-event[data-new]")).toHaveCount(0);
  await expect(rows).toHaveCount(21);
});

test("a focused filter holds the live read; the next event catches up", async ({ page }) => {
  const reads = await open(page);
  await page.getByLabel("Time").focus();
  await live(page, "audit");
  await page.waitForTimeout(300);
  expect(reads).toHaveLength(1);
  await page.getByRole("heading", { name: "Audit log" }).click();
  await live(page, "audit");
  await expect.poll(() => reads.length).toBe(2);
  await expect(page.locator(".cw-audit-event")).toHaveCount(21);
});
