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

test("onboarding card dialog keeps stable centered stacking order during Stripe 3DS confirmation", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");

  // Provide a synthetic Stripe stub that pauses confirmSetup while a simulated
  // 3DS bank confirmation overlay sits in document.body above the mid-layer.
  await page.addInitScript(() => {
    (window as unknown as Record<string, unknown>).__cw3dsState = {
      resolve: null as null | ((value: unknown) => void),
      returnUrl: "",
    };
    (window as unknown as Record<string, unknown>).Stripe = () => ({
      elements: () => ({
        create: () => ({ on: () => {}, mount: (el: HTMLElement) => { el.textContent = "Synthetic card field"; } }),
        submit: async () => ({}),
      }),
      confirmSetup: (opts?: { confirmParams?: { return_url?: string } }) => new Promise((resolve) => {
        const state = (window as unknown as Record<string, unknown>).__cw3dsState as {
          resolve: ((value: unknown) => void) | null;
          returnUrl: string;
        };
        state.returnUrl = opts?.confirmParams?.return_url ?? "";
        const challenge = document.createElement("div");
        challenge.id = "synthetic-stripe-3ds";
        challenge.textContent = "Bank confirmation";
        challenge.style.cssText = "position:fixed;inset:0;z-index:2147483647;display:grid;place-items:center;";
        document.body.append(challenge);
        state.resolve = (result) => {
          challenge.remove();
          resolve(result);
        };
      }),
    });
  });

  await page.route("**/onboarding/plan/_actions/payg-card-begin", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ client_secret: "seti_test_secret" }) }),
  );

  await page.goto(`${origin}/reference/fixtures/onboarding-plan.html`);
  await page.getByRole("button", { name: "Choose Ultra", exact: true }).click();

  const dialog = page.locator("#payg-card-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.locator("#payg-card-title")).toHaveText("Save a card for Ultra");
  const modalBox = (await dialog.boundingBox())!;

  const submit = dialog.locator("[data-card-submit]");
  await submit.click();
  await expect(page.locator("#synthetic-stripe-3ds")).toBeVisible();
  const returnUrl = await page.evaluate(
    () => ((window as unknown as Record<string, unknown>).__cw3dsState as { returnUrl: string }).returnUrl,
  );
  expect(new URL(returnUrl).searchParams.get("card_return")).toBe("1");
  expect(new URL(returnUrl).searchParams.get("plan")).toBe("ultra");
  await expect(dialog).toHaveAttribute("data-card-confirming", "true");
  await expect(submit).toBeDisabled();
  await expect(submit).toHaveAttribute("aria-busy", "true");
  await expect(submit.locator(".cw-spinner")).toHaveCount(1);
  await expect(submit).toHaveText("Verifying card…");
  await expect(dialog.locator("[data-card-status]")).toContainText("Verifying your card");

  // During 3DS confirmation, the Save-a-card dialog stays centered at the same
  // viewport center and width (status text may grow its height symmetrically)
  // and strictly stacked: Plans < backdrop < Save a card < 3DS.
  const confirmingBox = (await dialog.boundingBox())!;
  const modalCenterX = modalBox.x + modalBox.width / 2;
  const modalCenterY = modalBox.y + modalBox.height / 2;
  const confirmingCenterX = confirmingBox.x + confirmingBox.width / 2;
  const confirmingCenterY = confirmingBox.y + confirmingBox.height / 2;
  expect(Math.abs(confirmingBox.width - modalBox.width)).toBeLessThanOrEqual(1);
  expect(Math.abs(confirmingCenterX - modalCenterX)).toBeLessThanOrEqual(2);
  expect(Math.abs(confirmingCenterY - modalCenterY)).toBeLessThanOrEqual(2);

  const layers = await page.evaluate(() => {
    const z = (selector: string) => Number(getComputedStyle(document.querySelector(selector)!).zIndex);
    return {
      plans: z(".cw-onboarding-canvas"),
      footer: z(".cw-onboarding-footer"),
      backdrop: z(".cw-dialog-backdrop"),
      cardDialog: z("#payg-card-dialog"),
      bank3ds: z("#synthetic-stripe-3ds"),
      dialogPosition: getComputedStyle(document.querySelector("#payg-card-dialog")!).position,
    };
  });
  expect(layers.dialogPosition).toBe("fixed");
  expect(layers.plans).toBeLessThan(layers.backdrop);
  expect(layers.footer).toBeLessThan(layers.backdrop);
  expect(layers.backdrop).toBeLessThan(layers.cardDialog);
  expect(layers.cardDialog).toBeLessThan(layers.bank3ds);

  // Returning with a bank failure restores the native modal cleanly with no stale backdrop.
  await page.evaluate(() => {
    const state = (window as unknown as Record<string, unknown>).__cw3dsState as { resolve: ((value: unknown) => void) | null };
    state.resolve?.({ error: { code: "setup_intent_authentication_failure" } });
  });
  await expect(dialog).not.toHaveAttribute("data-card-confirming");
  await expect(page.locator(".cw-dialog-backdrop")).toHaveCount(0);
  await expect(dialog.getByRole("alert")).toContainText("Your bank didn't confirm the card.");
  expect(await dialog.evaluate((node) => node.matches(":modal"))).toBe(true);
  await expect(submit).toBeEnabled();
  await expect(submit).not.toHaveAttribute("aria-busy");
  await expect(submit.locator(".cw-spinner")).toHaveCount(0);
  await expect(submit).toHaveText("Save card");
});

test("onboarding PAYG card dialog aligns Automatic top-up switch and label vertically and enters saving state immediately", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");

  await page.addInitScript(() => {
    const state = { resolveSubmit: null as null | ((value: unknown) => void) };
    (window as unknown as Record<string, unknown>).__cwSubmitState = state;
    (window as unknown as Record<string, unknown>).Stripe = () => ({
      elements: () => ({
        create: () => ({ on: () => {}, mount: (el: HTMLElement) => { el.textContent = "Synthetic card field"; } }),
        submit: () => new Promise((resolve) => {
          state.resolveSubmit = resolve;
        }),
      }),
      confirmSetup: async () => ({ error: { message: "Should not reach confirmSetup on validation error." } }),
    });
  });

  await page.goto(`${origin}/reference/fixtures/onboarding-plan.html`);
  await page.getByRole("button", { name: "Choose PAYG", exact: true }).click();

  const dialog = page.locator("#payg-card-dialog");
  await expect(dialog).toBeVisible();

  // Automatic top-up switch and label share the same vertical centre.
  const topUpRow = dialog.locator("[data-card-top-up-row]");
  await expect(topUpRow).toBeVisible();
  const alignment = await topUpRow.evaluate((row) => {
    const style = getComputedStyle(row);
    const toggle = row.querySelector(".cw-switch")!.getBoundingClientRect();
    const label = row.querySelector(".cw-label")!.getBoundingClientRect();
    return {
      display: style.display,
      alignItems: style.alignItems,
      diff: Math.abs((toggle.top + toggle.height / 2) - (label.top + label.height / 2)),
    };
  });
  expect(alignment.display).toBe("flex");
  expect(alignment.alignItems).toBe("center");
  expect(alignment.diff).toBeLessThanOrEqual(1.5);

  // Clicking Save card updates button, spinner, status and disabled controls
  // synchronously before elements.submit() resolves.
  const submit = dialog.locator("[data-card-submit]");
  const cancel = dialog.locator("[data-card-cancel]");
  const skip = dialog.locator(".cw-onboarding-modal-skip");
  const status = dialog.locator("[data-card-status]");
  const form = dialog.locator("form[data-card-form]");

  await submit.click();
  await expect(form).toHaveAttribute("aria-busy", "true");
  await expect(submit).toBeDisabled();
  await expect(submit).toHaveAttribute("aria-busy", "true");
  await expect(submit.locator(".cw-spinner")).toHaveCount(1);
  await expect(submit).toHaveText("Saving card…");
  await expect(cancel).toBeDisabled();
  await expect(skip).toBeDisabled();
  await expect(status).toBeVisible();
  await expect(status).toHaveText("Saving your card…");

  // Validation error restores the button, status, and controls cleanly.
  await page.evaluate(() => {
    const state = (window as unknown as Record<string, unknown>).__cwSubmitState as {
      resolveSubmit: null | ((value: unknown) => void);
    };
    state.resolveSubmit?.({ error: { message: "Your card number is incomplete." } });
  });
  await expect(form).toHaveAttribute("aria-busy", "false");
  await expect(submit).toBeEnabled();
  await expect(submit).not.toHaveAttribute("aria-busy");
  await expect(submit.locator(".cw-spinner")).toHaveCount(0);
  await expect(submit).toHaveText("Save card");
  await expect(cancel).toBeEnabled();
  await expect(skip).toBeEnabled();
  await expect(status).toBeHidden();
  await expect(dialog.locator("[data-card-error]")).toHaveText("Your card number is incomplete. Nothing was saved or charged.");
});

test("onboarding code and AI steps open shared credential dialogs inline without leaving onboarding", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");

  await page.goto(`${origin}/reference/fixtures/onboarding-code.html`);
  await page.getByRole("button", { name: "Connect GitHub", exact: true }).click();
  const githubDialog = page.getByRole("dialog", { name: "Connect GitHub", exact: true });
  await expect(githubDialog).toBeVisible();
  await expect(githubDialog.getByRole("button", { name: "Continue to GitHub", exact: true })).toBeVisible();
  await githubDialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(githubDialog).toBeHidden();

  await page.getByRole("button", { name: "Add SSH key", exact: true }).click();
  const sshDialog = page.getByRole("dialog", { name: "Add SSH key", exact: true });
  await expect(sshDialog).toBeVisible();
  await sshDialog.getByRole("button", { name: /Generate/ }).click();
  await expect(page.getByRole("dialog", { name: "Generate SSH key", exact: true })).toBeVisible();

  await page.goto(`${origin}/reference/fixtures/onboarding-ai.html`);
  for (const [trigger, title] of [
    ["Connect Claude", "Connect Claude (token)"],
    ["Connect Codex", "Connect Codex"],
    ["Connect Antigravity", "Connect Antigravity"],
    ["Add key", "Add API key"],
  ] as const) {
    await page.getByRole("button", { name: trigger, exact: true }).click();
    const open = page.getByRole("dialog", { name: title, exact: true });
    await expect(open).toBeVisible();
    await open.getByRole("button", { name: "Close", exact: true }).click();
    await expect(open).toBeHidden();
  }
});

test("onboarding Connect GitHub dialog submits both authorize and app-install actions cleanly", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");

  const submissions: Array<{ path: string; body: string | null }> = [];
  await page.route("**/example-org/onboarding/code/_actions/github/*", async (route) => {
    const request = route.request();
    submissions.push({ path: new URL(request.url()).pathname, body: request.postData() });
    await route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><p>ok</p>" });
  });

  await page.goto(`${origin}/reference/fixtures/onboarding-code.html`);
  await page.getByRole("button", { name: "Connect GitHub", exact: true }).click();
  const githubDialog = page.getByRole("dialog", { name: "Connect GitHub", exact: true });
  await expect(githubDialog).toBeVisible();
  const continueButton = githubDialog.getByRole("button", { name: "Continue to GitHub", exact: true });
  await expect(continueButton).toHaveAttribute("form", "connect-github-form");
  await Promise.all([
    page.waitForURL("**/example-org/onboarding/code/_actions/github/authorize"),
    continueButton.click(),
  ]);

  await page.goto(`${origin}/reference/fixtures/onboarding-code.html`);
  await page.getByRole("button", { name: "Connect GitHub", exact: true }).click();
  await expect(githubDialog).toBeVisible();
  const installButton = githubDialog.getByRole("button", { name: "Configure GitHub access", exact: true });
  await expect(installButton).toHaveAttribute("form", "install-github-app-form");
  await Promise.all([
    page.waitForURL("**/example-org/onboarding/code/_actions/github/install"),
    installButton.click(),
  ]);

  expect(submissions).toEqual([
    { path: "/example-org/onboarding/code/_actions/github/authorize", body: "_csrf=synthetic-fixture-csrf" },
    { path: "/example-org/onboarding/code/_actions/github/install", body: "_csrf=synthetic-fixture-csrf" },
  ]);
});

test("onboarding and modal notices stay box-free with balanced spacing and uniform dialog chrome", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");

  await page.goto(`${origin}/reference/fixtures/onboarding-ai.html`);
  const notice = page.locator(".cw-onboarding-notice");
  const trust = page.locator(".cw-onboarding-trust");
  await expect(notice).toBeVisible();
  await expect(notice).toHaveText("GitHub connected through the GitHub App.");

  const noticeMetrics = await page.evaluate(() => {
    const n = document.querySelector(".cw-onboarding-notice")!;
    const t = document.querySelector(".cw-onboarding-trust")!;
    const ns = getComputedStyle(n);
    const nb = n.getBoundingClientRect();
    const tb = t.getBoundingClientRect();
    return {
      borderTopWidth: ns.borderTopWidth,
      backgroundColor: ns.backgroundColor,
      gapToTrust: tb.top - nb.bottom,
    };
  });
  expect(noticeMetrics.borderTopWidth).toBe("0px");
  expect(noticeMetrics.backgroundColor).toBe("rgba(0, 0, 0, 0)");
  expect(noticeMetrics.gapToTrust).toBeGreaterThanOrEqual(15);

  // Open Connect Codex dialog: close glyph aligns with right content inset,
  // and device-enrollment connected state renders box-free with no empty footer.
  await page.route("**/settings/credentials/_actions/credentials/oauth/enroll*", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body: 'event: failed\ndata: {"message":"The authorization code expired before approval.","uncertain":false}\n\n',
    });
  });

  await page.getByRole("button", { name: "Connect Codex", exact: true }).click();
  const codex = page.getByRole("dialog", { name: "Connect Codex", exact: true });
  await expect(codex).toBeVisible();

  const headerAlignment = await codex.evaluate((dlg) => {
    const header = dlg.querySelector(".cw-dialog-header")!;
    const close = dlg.querySelector(".cw-dialog-close")!;
    const closeIcon = close.querySelector(".cw-icon")!;
    const body = dlg.querySelector(".cw-dialog-body")!;
    const bodyPadRight = parseFloat(getComputedStyle(body).paddingRight);
    const dlgRect = dlg.getBoundingClientRect();
    const closeRect = close.getBoundingClientRect();
    const iconRect = closeIcon.getBoundingClientRect();
    const headerRect = header.getBoundingClientRect();
    return {
      closeInsideHeader: closeRect.right <= headerRect.right + 1,
      iconToContentEdgeDiff: Math.abs((dlgRect.right - bodyPadRight) - iconRect.right),
    };
  });
  expect(headerAlignment.closeInsideHeader).toBe(true);
  expect(headerAlignment.iconToContentEdgeDiff).toBeLessThanOrEqual(2);

  await codex.getByLabel("Credential name", { exact: true }).fill("Work Codex");
  await codex.getByRole("button", { name: "Connect Codex", exact: true }).click();

  const dialogAlert = codex.locator(".cw-device-enrollment .cw-alert--error");
  await expect(dialogAlert).toBeVisible();
  await expect(codex.locator(".cw-dialog-actions")).toBeHidden();

  const dialogAlertStyle = await dialogAlert.evaluate((el) => {
    const s = getComputedStyle(el);
    return {
      borderTopWidth: s.borderTopWidth,
      backgroundColor: s.backgroundColor,
    };
  });
  expect(dialogAlertStyle.borderTopWidth).toBe("0px");
  expect(dialogAlertStyle.backgroundColor).toBe("rgba(0, 0, 0, 0)");
});
