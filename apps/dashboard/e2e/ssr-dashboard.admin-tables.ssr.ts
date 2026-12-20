import { expect, test, type Page } from "./helpers/fixture-test";

// Admin Organizations & Accounts redesigned tables:
// URL-backed search, filter pills, column sorting, pagination, reload/back-forward
// persistence, tabular numerals, crisp SVG row actions, and zero sideways scroll.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });

function fixtureUrl(name: string): string {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  return `${origin}/reference/fixtures/${name}.html`;
}

async function expectNoSidewaysScroll(page: Page) {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
}

test("admin organizations supports search, filters, sorting, and URL-backed pagination", { tag: "@mobile" }, async ({ page }) => {
  await page.goto(fixtureUrl("admin-organizations"));
  await expect(page.getByRole("heading", { level: 1, name: "Organizations" })).toBeVisible();
  await expectNoSidewaysScroll(page);

  const section = page.getByRole("region", { name: "All organizations" });
  const visibleRows = section.locator("tbody tr:not([hidden])");
  await expect(visibleRows).toHaveCount(5);
  await expect(section.locator("[data-admin-summary]")).toHaveText("Showing 1–5 of 8");
  await expect(section.locator("[data-admin-page-status]")).toHaveText("Page 1 of 2");

  // Verify tabular numerals on summary metric values and numeric table cells.
  const metricTabular = await page
    .locator(".cw-summary-metric-value")
    .first()
    .evaluate((el) => getComputedStyle(el).fontVariantNumeric);
  expect(metricTabular).toContain("tabular-nums");

  // Pagination: Next -> page=2, reload preserves page=2, Back returns to page 1.
  await section.locator("[data-admin-next]").click();
  await expect(page).toHaveURL(/\?page=2$/);
  await expect(visibleRows).toHaveCount(3);
  await expect(section.locator("[data-admin-summary]")).toHaveText("Showing 6–8 of 8");
  await expect(section.locator("[data-admin-page-status]")).toHaveText("Page 2 of 2");

  await page.reload();
  await expect(visibleRows).toHaveCount(3);
  await expect(section.locator("[data-admin-page-status]")).toHaveText("Page 2 of 2");

  await page.goBack();
  await expect(visibleRows).toHaveCount(5);
  await expect(section.locator("[data-admin-page-status]")).toHaveText("Page 1 of 2");

  // Sorting: Organization ascending, then descending.
  const orgHeader = section.locator('th[data-sort-col="name"]');
  await orgHeader.locator(".cw-sort-link").click();
  await expect(page).toHaveURL(/sort=name&dir=asc/);
  await expect(orgHeader).toHaveAttribute("aria-sort", "ascending");
  await expect(visibleRows.first()).toContainText("Analytical Engines");

  await orgHeader.locator(".cw-sort-link").click();
  await expect(page).toHaveURL(/sort=name&dir=desc/);
  await expect(orgHeader).toHaveAttribute("aria-sort", "descending");
  await expect(visibleRows.first()).toContainText("Shortest Paths");

  // Numeric sorting: Running descending puts Analytical Engines (6) first.
  const runningHeader = section.locator('th[data-sort-col="running"]');
  await runningHeader.locator(".cw-sort-link").click();
  await expect(page).toHaveURL(/sort=running&dir=desc/);
  await expect(visibleRows.first()).toContainText("Analytical Engines");

  // Filter pill + search composition + empty state recovery.
  await section.locator('[data-admin-filter="confidential"]').click();
  await expect(page).toHaveURL(/filter=confidential/);
  await expect(visibleRows).toHaveCount(3);

  const searchInput = section.getByLabel("Search organizations");
  await searchInput.fill("kernel");
  await expect(page).toHaveURL(/q=kernel/);
  await expect(visibleRows).toHaveCount(1);
  await expect(visibleRows.first()).toContainText("Kernel Forge");

  await searchInput.fill("nonexistent-org-xyz");
  await expect(section.locator("[data-admin-empty]")).toBeVisible();
  await section.locator("[data-admin-clear-all]").click();
  await expect(visibleRows).toHaveCount(5);
  await expect(section.locator("[data-admin-summary]")).toHaveText("Showing 1–5 of 8");
});

test("admin accounts supports search, filters, sorting, pagination, and crisp SVG actions", { tag: "@mobile" }, async ({ page }) => {
  await page.goto(fixtureUrl("admin-accounts"));
  await expect(page.getByRole("heading", { level: 1, name: "Manage account access" })).toBeVisible();
  await expectNoSidewaysScroll(page);

  const section = page.getByRole("region", { name: "Accounts" });
  const visibleRows = section.locator("tbody tr:not([hidden])");
  await expect(visibleRows).toHaveCount(5);
  await expect(section.locator("[data-admin-summary]")).toHaveText("Showing 1–5 of 7");
  await expect(section.locator("[data-admin-page-status]")).toHaveText("Page 1 of 2");

  // Row action menus use SVG #icon-more rather than raw "•••" text.
  const firstMenuSummary = section.locator("tbody details.cw-menu summary").first();
  await expect(firstMenuSummary.locator("svg.cw-icon")).toBeVisible();
  await expect(firstMenuSummary).not.toHaveText("•••");

  // Pagination: Next -> page 2 (2 remaining rows), reload preserves state.
  await section.locator("[data-admin-next]").click();
  await expect(page).toHaveURL(/\?page=2$/);
  await expect(visibleRows).toHaveCount(2);
  await page.reload();
  await expect(visibleRows).toHaveCount(2);

  // Sort by Account name ascending -> Ada Lovelace first.
  const nameHeader = section.locator('th[data-sort-col="name"]');
  await nameHeader.locator(".cw-sort-link").click();
  await expect(page).toHaveURL(/sort=name&dir=asc/);
  await expect(nameHeader).toHaveAttribute("aria-sort", "ascending");
  await expect(visibleRows.first()).toContainText("Ada Lovelace");

  // Filter pill: Waiting -> Alan Turing.
  await section.locator('[data-admin-filter="waiting"]').click();
  await expect(page).toHaveURL(/filter=waiting/);
  await expect(visibleRows).toHaveCount(1);
  await expect(visibleRows.first()).toContainText("Alan Turing");

  // Search empty state + clear filters.
  const searchInput = section.getByLabel("Search accounts");
  await searchInput.fill("no-match-user");
  await expect(section.locator("[data-admin-empty]")).toBeVisible();
  await section.locator("[data-admin-clear-all]").click();
  await expect(visibleRows).toHaveCount(5);
});

test("admin organizations unavailable and accounts empty states render cleanly", { tag: "@mobile" }, async ({ page }) => {
  await page.goto(fixtureUrl("admin-organizations-unavailable"));
  await expect(page.locator(".cw-summary-metric-value")).toHaveText("Unavailable");
  await expectNoSidewaysScroll(page);

  await page.goto(fixtureUrl("admin-accounts-empty"));
  await expect(page.locator(".cw-empty-title")).toHaveText("No accounts to review");
  await expectNoSidewaysScroll(page);
});
