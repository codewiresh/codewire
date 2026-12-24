import { expect, test, type Page } from "./helpers/fixture-test";

// Admin Fleet & Node Health (/admin/fleet/):
// verifies KPI strip, subsystem health cards, per-node VM/CPU/RAM/NVMe/PSI table,
// degraded/empty fallback state, and zero horizontal page overflow at desktop and mobile widths.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });

async function open(page: Page, fixture: string) {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/${fixture}.html`);
  await expect(page.locator(".cw-context-nav").getByRole("heading", { level: 2, name: "Settings" })).toBeVisible();
  await expect(page.locator(".cw-context-nav").getByRole("list", { name: "Admin", exact: true })).toBeVisible();
  await expect(page.locator('.cw-context-nav .cw-nav-link[aria-current="page"]')).toHaveText("Fleet & health");
  await expect(page.getByRole("heading", { level: 1, name: "Fleet & Node Health" })).toBeVisible();
}

async function expectNoSidewaysScroll(page: Page) {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
}

test("admin fleet health renders KPIs, subsystem cards, and runtime node table cleanly", { tag: "@mobile" }, async ({ page }) => {
  await open(page, "admin-fleet");

  const kpis = page.getByRole("region", { name: "Fleet capacity summary" });
  await expect(kpis.getByText("Running VMs")).toBeVisible();
  await expect(kpis.getByText("Hibernated VMs")).toBeVisible();
  await expect(kpis.getByText("Warm Pool")).toBeVisible();
  await expect(kpis.getByText("Fleet CPU")).toBeVisible();
  await expect(kpis.getByText("Fleet Memory")).toBeVisible();

  const subsystems = page.getByRole("region", { name: "Subsystem health" });
  await expect(subsystems.getByRole("heading", { level: 2 })).toHaveText([
    "Warm pool",
    "Canaries",
    "Cilium & Egress",
    "Scheduling & Abuse",
  ]);

  const nodesTable = page.getByRole("region", { name: "Runtime Nodes" }).getByRole("table");
  await expect(nodesTable.getByRole("columnheader")).toHaveText([
    "Node",
    "VMs (R/H/W)",
    "CPU",
    "RAM",
    "NVMe",
    "PSI & Fit",
  ]);
  await expect(nodesTable.getByRole("row", { name: /cw-prod-metal-01/ })).toBeVisible();
  await expect(nodesTable.getByRole("row", { name: /cw-prod-metal-03/ })).toBeVisible();
  await expect(nodesTable.getByRole("row", { name: /cw-prod-metal-04/ })).toBeVisible();

  await expectNoSidewaysScroll(page);
});

test("admin fleet unavailable fixture renders degraded banner and empty state without overflow", { tag: "@mobile" }, async ({ page }) => {
  await open(page, "admin-fleet-unavailable");
  await expect(page.getByRole("status").filter({ hasText: "Attention required" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 3, name: "No runtime nodes registered" })).toBeVisible();
  await expectNoSidewaysScroll(page);
});
