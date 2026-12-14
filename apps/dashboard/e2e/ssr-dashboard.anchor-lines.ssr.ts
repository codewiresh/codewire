import { expect, test } from "./helpers/fixture-test";
import {
  contextNavLeftAnchors,
  expectOnAnchorLines,
  sidebarLeftAnchors,
  sidebarRightAnchors,
  type AnchorCheck,
} from "./helpers/anchor-lines";

// The sidebar's anchor lines are listed in helpers/anchor-lines.ts; the phone's
// drawer is the same sidebar, and Admin enters from the account menu / mobile
// dock into its own .cw-context-nav secondary screen sidebar (#7772). The live
// sidebar is checked in ssr-dashboard.environment-lifecycle.ssr.ts and the
// Sandbox workspace's left line in ssr-dashboard.durable-terminal.ssr.ts.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });

const sidebarChecks = [...sidebarLeftAnchors, ...sidebarRightAnchors];

test("the sidebar's marks and plain rows sit on its two anchor lines, in the sidebar and the phone's drawer", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/terminal-tabs.html`);
  const sidebar = ".cw-sidebar-slot .cw-console-sidebar";
  await expect(page.locator(sidebar)).toBeVisible();
  await expectOnAnchorLines(page, "sidebar at 1440", sidebar, "var(--cw-sidebar-anchor)", sidebarChecks);
  await expectOnAnchorLines(
    page,
    "sidebar wordmark on text line at 1440",
    sidebar,
    "calc(var(--cw-sidebar-gutter) + var(--cw-sidebar-text))",
    [{ selector: ".cw-console-brand img", at: "start" }],
  );

  // The lowercase x-height optical centre of console-logo.svg (viewBox 495x89,
  // lowercase band y=33..80.5 -> centre 56.75) aligns with the collapse icon's
  // vertical centre, and collapsing keeps the toggle icon horizontally fixed.
  const brandAlignment = await page.evaluate((rootSelector) => {
    const root = document.querySelector(rootSelector)!;
    const icon = root.querySelector("[data-sidebar-close] .cw-icon")!.getBoundingClientRect();
    const logo = root.querySelector(".cw-console-brand img")!.getBoundingClientRect();
    const renderedLogoHeight = logo.width * (89 / 495);
    const renderedLogoTop = logo.top + (logo.height - renderedLogoHeight) / 2;
    const lowercaseCentreY = renderedLogoTop + renderedLogoHeight * (56.75 / 89);
    const iconCentreY = icon.top + icon.height / 2;
    return {
      verticalDeltaPx: Math.abs(lowercaseCentreY - iconCentreY),
      expandedIconCentreX: icon.left + icon.width / 2,
    };
  }, sidebar);
  expect(brandAlignment.verticalDeltaPx, "wordmark lowercase centre aligns with sidebar toggle").toBeLessThanOrEqual(1);

  await page.locator(`${sidebar} [data-sidebar-close]`).click();
  await expect(page.locator(`${sidebar} [data-sidebar-expand]`)).toBeVisible();
  const collapsedIconCentreX = await page.locator(`${sidebar} [data-sidebar-expand] .cw-icon`).evaluate((node) => {
    const rect = node.getBoundingClientRect();
    return rect.left + rect.width / 2;
  });
  expect(
    Math.abs(collapsedIconCentreX - brandAlignment.expandedIconCentreX),
    "collapsed expand icon stays horizontally locked to the expanded collapse icon",
  ).toBeLessThanOrEqual(1);
  await page.locator(`${sidebar} [data-sidebar-expand]`).click();

  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Toggle sidebar" }).click();
  const drawer = ".cw-mobile-drawer .cw-console-sidebar";
  await expect(page.locator(drawer)).toBeVisible();
  await expectOnAnchorLines(page, "drawer at 390", drawer, "var(--cw-sidebar-anchor)", sidebarChecks);
  await expectOnAnchorLines(
    page,
    "drawer wordmark on text line at 390",
    drawer,
    "calc(var(--cw-sidebar-gutter) + var(--cw-sidebar-text))",
    [{ selector: ".cw-console-brand img", at: "start" }],
  );
  await expect(page.locator(".cw-console-admin")).toHaveCount(0);
  await expect(page.locator(`${drawer} .cw-mobile-dock a[aria-label="Admin"]`)).toHaveCount(0);
  await expect(page.locator(`${drawer} .cw-mobile-dock a[aria-label="Settings"]`)).toBeVisible();

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/admin-overview.html`);
  await expectOnAnchorLines(
    page,
    "admin secondary sidebar on optical pill text line at 1440",
    ".cw-context-nav",
    "calc(var(--space-3) + var(--pill-text-pad-x))",
    contextNavLeftAnchors,
  );
});

test("the sign-in column's provider buttons, rule, fields and submit share its two edges", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  const column: AnchorCheck[] = [
    { selector: ".cw-auth-providers li:first-child .cw-button", at: "start" },
    { selector: ".cw-auth-providers li:last-child .cw-button", at: "start" },
    { selector: ".cw-auth-divider", at: "start" },
    { selector: "#email", at: "start" },
    { selector: ".cw-auth-submit", at: "start" },
  ];
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(`${origin}/reference/fixtures/login.html`);
    await expect(page.locator(".cw-auth-providers")).toBeVisible();
    await expectOnAnchorLines(page, `sign-in column at ${width}`, ".cw-auth-panel", "0px", column);
    // An anchor check measures a box's left edge; each box's right edge must
    // meet the panel's too.
    const rightGaps = await page.evaluate((selectors) => {
      const panel = document.querySelector(".cw-auth-panel")!.getBoundingClientRect();
      return selectors.map((selector) => panel.right - document.querySelector(selector)!.getBoundingClientRect().right);
    }, column.map((check) => check.selector));
    for (const [index, gap] of rightGaps.entries()) {
      expect.soft(Math.abs(gap), `${column[index].selector} right edge at ${width}`).toBeLessThanOrEqual(1);
    }
  }
});
