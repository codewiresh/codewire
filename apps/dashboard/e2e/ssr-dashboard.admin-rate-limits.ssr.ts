import { expect, test, type Page } from "./helpers/fixture-test";

// Admin Rate Limits (#7540; docs/CONFIGURATION.md, docs/journeys/admin-rate-limits.md):
// global limits, per-user overrides, plan defaults, live active windows, empty and
// unavailable states, and per-user override visibility on /admin/accounts at desktop
// and mobile widths without horizontal page scroll.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });

async function open(page: Page, fixture: string, heading = "Rate limits", activeNav = "Rate limits") {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/${fixture}.html`);
  await expect(page.locator(".cw-context-nav").getByRole("heading", { level: 2, name: "Settings" })).toBeVisible();
  await expect(page.locator(".cw-context-nav").getByRole("list", { name: "Admin", exact: true })).toBeVisible();
  await expect(page.locator('.cw-context-nav .cw-nav-link[aria-current="page"]')).toHaveText(activeNav);
  await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
}

async function expectNoSidewaysScroll(page: Page) {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
}

test("admin rate limits renders global limits, overrides, plan defaults, and live windows cleanly", { tag: "@mobile" }, async ({ page }) => {
  await open(page, "admin-rate-limits");
  await expect(page.locator(".cw-context-main").getByRole("heading", { level: 2 })).toHaveText([
    "Global limits",
    "Per-user overrides",
    "Plan defaults",
    "Live active windows",
  ]);

  const globalSection = page.getByRole("region", { name: "Global limits" });
  const globalTable = globalSection.getByRole("table");
  await expect(globalTable.getByRole("columnheader")).toHaveText([
    "Limit",
    "Window",
    "Code default",
    "Global override",
    "Updated",
    "Actions",
  ]);
  await expect(globalTable.getByRole("row", { name: /snapshot_create/ }).getByRole("button", { name: /Reset/ })).toBeVisible();
  await expect(globalTable.getByRole("row", { name: /sandbox_create / }).getByRole("button", { name: /Reset/ })).toHaveCount(0);

  const overridesSection = page.getByRole("region", { name: "Per-user overrides" });
  await expect(overridesSection.getByLabel("Filter or search user")).toBeVisible();
  await expect(overridesSection.getByLabel("Account")).toBeVisible();
  await expect(overridesSection.getByLabel("Limit")).toBeVisible();
  await expect(overridesSection.getByLabel("Max requests")).toBeVisible();
  await expect(overridesSection.getByText("ada@example.test", { exact: true })).toBeVisible();
  await expect(overridesSection.getByText("alan@example.test", { exact: true })).toBeVisible();

  const plansSection = page.getByRole("region", { name: "Plan defaults" });
  for (const [planKey, cMin, cHr, sMin] of [
    ["payg", "20", "200", "20"],
    ["pro", "120", "1200", "120"],
    ["max", "360", "4500", "360"],
    ["ultra", "720", "15000", "720"],
  ] as const) {
    const form = plansSection.locator(`[data-plan-rate-limits-form="${planKey}"]`);
    await expect(form.getByLabel("Creates per minute")).toHaveValue(cMin);
    await expect(form.getByLabel("Creates per hour")).toHaveValue(cHr);
    await expect(form.getByLabel("Starts per minute")).toHaveValue(sMin);
  }

  const liveSection = page.getByRole("region", { name: "Live active windows" });
  await expect(liveSection.locator('.cw-status[data-tone="danger"]')).toHaveText("2 / 2");
  await expect(liveSection.locator('.cw-status[data-tone="warning"]')).toHaveText("210 / 250");
  await expect(liveSection.locator('.cw-status[data-tone="success"]')).toHaveText("12 / 100");
  await expectNoSidewaysScroll(page);
});

test("admin rate limits empty and unavailable states render cleanly", { tag: "@mobile" }, async ({ page }) => {
  await open(page, "admin-rate-limits-empty");
  await expect(page.getByText("No active per-user overrides.")).toBeVisible();
  await expect(page.getByText("No active rate-limit windows right now.")).toBeVisible();
  await expectNoSidewaysScroll(page);

  await open(page, "admin-rate-limits-unavailable");
  await expect(page.getByRole("alert")).toHaveText("Rate limits can't be loaded right now.");
  await expect(page.locator("form")).toHaveCount(0);
  await expectNoSidewaysScroll(page);
});

test("admin accounts surfaces per-user rate-limit overrides section", { tag: "@mobile" }, async ({ page }) => {
  await open(page, "admin-accounts", "Manage account access", "Accounts");
  const section = page.getByRole("region", { name: "Per-user rate-limit overrides" });
  await expect(section).toBeVisible();
  await expect(section.getByRole("link", { name: "Manage rate limits" })).toBeVisible();
  await expect(section.getByText("sandbox_create", { exact: true })).toBeVisible();
  await expect(section.getByRole("button", { name: /Remove/ })).toBeVisible();
  await expectNoSidewaysScroll(page);
});
