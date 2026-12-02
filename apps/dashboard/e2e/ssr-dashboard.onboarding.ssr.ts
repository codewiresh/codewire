import { expect, test } from "./helpers/fixture-test";

test.use({ storageState: { cookies: [], origins: [] }, contextOptions: { reducedMotion: "reduce" } });

test("onboarding overlay places the X close button in the upper right and renders clickable step dots", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/onboarding.html`);

  const shell = page.locator(".cw-onboarding-shell");
  const closeForm = shell.locator("form.cw-onboarding-close");
  const closeButton = closeForm.getByRole("button", { name: "Close onboarding", exact: true });
  const heading = shell.getByRole("heading", { level: 1, name: "Name your organization" });

  await expect(closeForm).toHaveAttribute("method", "post");
  await expect(closeForm).toHaveAttribute("action", "/onboarding/_actions/dismiss");
  await expect(closeForm.locator('input[name="_csrf"]')).toHaveValue("synthetic-fixture-csrf");
  await expect(closeButton).toBeVisible();

  const shellBox = (await shell.boundingBox())!;
  const closeBox = (await closeButton.boundingBox())!;
  const headingBox = (await heading.boundingBox())!;
  // Close button sits in the upper-right quadrant of the card without overlapping the title.
  expect(closeBox.x + closeBox.width).toBeLessThanOrEqual(shellBox.x + shellBox.width);
  expect(closeBox.x).toBeGreaterThan(shellBox.x + shellBox.width / 2);
  expect(closeBox.y).toBeGreaterThanOrEqual(shellBox.y);
  expect(closeBox.x).toBeGreaterThanOrEqual(headingBox.x + headingBox.width - 1);

  const stepper = page.getByRole("navigation", { name: "Step 1 of 6", exact: true });
  const dots = stepper.locator("a.cw-onboarding-step-dot");
  await expect(dots).toHaveCount(6);
  expect(
    await dots.evaluateAll((nodes) => nodes.map((node) => node.getAttribute("href"))),
  ).toEqual([
    "/onboarding/workspace",
    "/example-org/onboarding/plan",
    "/example-org/onboarding/2fa",
    "/example-org/onboarding/code",
    "/example-org/onboarding/ai",
    "/example-org/onboarding/cli",
  ]);
  await expect(dots.first()).toHaveAttribute("aria-current", "step");
  await expect(dots.first()).toHaveAttribute("data-state", "current");

  const width = page.viewportSize()!.width;
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  expect(shellBox.x + shellBox.width).toBeLessThanOrEqual(width + 1);
});

test("two-factor setup uses the onboarding 2FA card with masked key reveal and 6-digit code gate", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/setup-two-factor.html`);

  await expect(page.locator("body")).toHaveAttribute("data-route", "onboarding-2fa");
  await expect(page.getByRole("heading", { level: 1, name: "Secure your account" })).toBeVisible();

  const secret = page.getByTestId("totp-secret");
  await expect(secret).toHaveText("JBSW •••• •••• 3PXP");
  await page.getByRole("button", { name: "Show setup key", exact: true }).click();
  await expect(secret).toHaveText("JBSW Y3DP EHPK 3PXP");
  await page.getByRole("button", { name: "Hide setup key", exact: true }).click();
  await expect(secret).toHaveText("JBSW •••• •••• 3PXP");

  const submit = page.getByRole("button", { name: "Enable two-factor authentication", exact: true });
  await expect(submit).toBeDisabled();
  await page.locator("#code").fill("123456");
  await expect(submit).toBeEnabled();

  const width = page.viewportSize()!.width;
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  const shellBox = (await page.locator(".cw-onboarding-shell").boundingBox())!;
  expect(shellBox.x + shellBox.width).toBeLessThanOrEqual(width + 1);
});
