// covers: src/credentials_connect.rs src/routes/credentials.rs src/routes/email_preferences.rs templates/settings-credentials.html templates/settings.html
import { expect, test } from "./helpers/test";
import type { Page } from "@playwright/test";
import { ensureWorkerIdentity } from "./helpers/worker-identity";
import { cleanupTestOrg, ensureTestOrg } from "./helpers/org";

const runId = `${Date.now()}-${crypto.randomUUID().slice(0, 8)}`;

test.use({ screenshot: "off", trace: "off" });

function watchBrowserServiceCalls(page: Page) {
  const calls: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.includes("/codewire.console.v1.") || path.startsWith("/api/v1/")) {
      calls.push(path);
    }
  });
  return calls;
}

test.describe.serial("server-rendered settings mutations", () => {
  test("updates and restores Git identity through the Rust form", { tag: "@smoke" }, async ({ page, isMobile }, testInfo) => {
    test.skip(!!isMobile, "desktop settings mutation contract");
    const browserServiceCalls = watchBrowserServiceCalls(page);

    const ownerId = await ensureWorkerIdentity(testInfo.workerIndex);
    const org = { slug: `e2e-settings-identity-${runId}` };
    try {
      await ensureTestOrg("SSR Settings Identity", org.slug, ownerId);
      const context = `?org=${encodeURIComponent(org.slug)}`;
      await page.goto(`/settings/credentials/${context}`);
      const activeNav = page.locator('.cw-context-nav .cw-nav-link[aria-current="page"]');
      const inactiveNav = page.locator('.cw-context-nav .cw-nav-link:not([aria-current="page"])').first();
      await expect(activeNav).toHaveText("Credentials");
      await page.mouse.move(1, 1);
      const navStyle = await page.evaluate(() => {
        const aside = document.querySelector(".cw-context-nav") as HTMLElement;
        const active = aside.querySelector('.cw-nav-link[aria-current="page"]') as HTMLElement;
        const inactive = aside.querySelector('.cw-nav-link:not([aria-current="page"])') as HTMLElement;
        const aStyle = getComputedStyle(active);
        const iStyle = getComputedStyle(inactive);
        return {
          asideBg: getComputedStyle(aside).backgroundColor,
          activeBg: aStyle.backgroundColor,
          activeBoxShadow: aStyle.boxShadow,
          activeBorderLeftWidth: aStyle.borderLeftWidth,
          activeRadius: parseFloat(aStyle.borderTopLeftRadius),
          inactiveBg: iStyle.backgroundColor,
        };
      });
      expect(navStyle.activeBoxShadow).toBe("none");
      expect(navStyle.activeBorderLeftWidth).toBe("0px");
      expect(navStyle.activeRadius).toBeGreaterThanOrEqual(999);
      expect(navStyle.activeBg).not.toBe("rgba(0, 0, 0, 0)");
      expect(navStyle.activeBg).not.toBe(navStyle.asideBg);
      expect(navStyle.inactiveBg).toBe("rgba(0, 0, 0, 0)");
      await inactiveNav.hover();
      await inactiveNav.evaluate((el) => Promise.all(el.getAnimations().map((a) => a.finished)));
      const hoverBg = await inactiveNav.evaluate((el) => getComputedStyle(el).backgroundColor);
      expect(hoverBg).not.toBe("rgba(0, 0, 0, 0)");
      expect(hoverBg).not.toBe(navStyle.activeBg);
      const form = page.locator('form[action^="/settings/credentials/_actions/git-identity"]');
      const name = form.getByLabel("Commit author name", { exact: true });
      const email = form.getByLabel("Commit author email", { exact: true });
      const originalName = await name.inputValue();
      const originalEmail = await email.inputValue();
      try {
        await name.fill("SSR Git Identity");
        await email.fill(`ssr-git-${runId}@example.test`);
        await page.getByRole("button", { name: "Save commit identity" }).click();
        await expect(page.getByRole("status")).toContainText("Git commit identity saved");
        await expect(page).toHaveURL("/settings/credentials/?message=identity-saved#git-identity");
        await expect(page.getByLabel("Commit author name", { exact: true }).last()).toHaveValue("SSR Git Identity");
      } finally {
        // Restore even when a post-save assertion fails; exercise the retained
        // legacy POST contract without a redirect that would discard its body.
        await page.goto(`/settings/credentials/${context}`);
        const identity = page.locator('form[action^="/settings/credentials/_actions/git-identity"]');
        const csrf = await identity.locator('[name="_csrf"]').inputValue();
        const response = await page.context().request.post(`/settings/_actions/git-identity${context}`, {
          form: { _csrf: csrf, git_name: originalName, git_email: originalEmail },
          headers: { Origin: new URL(page.url()).origin }, maxRedirects: 0,
        });
        expect(response.status()).toBe(303);
        expect(response.headers().location).not.toContain("org=");
        expect(response.headers().location).toContain("message=identity-saved#git-identity");
        await page.goto(response.headers().location);
        await expect(page.getByLabel("Commit author name", { exact: true }).last()).toHaveValue(originalName);
        await expect(page.getByLabel("Commit author email", { exact: true }).last()).toHaveValue(originalEmail);
      }
      expect(browserServiceCalls).toEqual([]);
    } finally {
      await cleanupTestOrg(org.slug);
    }
  });

  test("toggles product updates email preference on Account Settings", { tag: "@smoke" }, async ({ page, isMobile }) => {
    test.skip(!!isMobile, "desktop settings mutation contract");
    const browserServiceCalls = watchBrowserServiceCalls(page);

    await page.goto("/settings/");
    const section = page.locator("#email-preferences");
    await expect(section).toBeVisible();
    const initialAction = section.locator('form[action="/settings/_actions/email-preferences"] button[type="submit"]');
    const startedSubscribed = (await initialAction.textContent())?.trim() === "Unsubscribe";

    try {
      if (startedSubscribed) {
        await initialAction.click();
        await expect(page).toHaveURL(/\/settings\/\?message=email-preferences-unsubscribed#email-preferences$/);
        await expect(section.getByRole("status")).toContainText("unsubscribed");
        await expect(section.locator(".cw-status")).toHaveText("Unsubscribed");

        await section.getByRole("button", { name: "Subscribe" }).click();
        await expect(page).toHaveURL(/\/settings\/\?message=email-preferences-subscribed#email-preferences$/);
        await expect(section.getByRole("status")).toContainText("subscribed");
        await expect(section.locator(".cw-status")).toHaveText("Subscribed");
      } else {
        await initialAction.click();
        await expect(page).toHaveURL(/\/settings\/\?message=email-preferences-subscribed#email-preferences$/);
        await expect(section.locator(".cw-status")).toHaveText("Subscribed");
      }
      expect(browserServiceCalls).toEqual([]);
    } finally {
      await page.goto("/settings/");
      const current = await section
        .locator('form[action="/settings/_actions/email-preferences"] button[type="submit"]')
        .textContent();
      const isSubscribed = current?.trim() === "Unsubscribe";
      if (isSubscribed !== startedSubscribed) {
        await section
          .locator('form[action="/settings/_actions/email-preferences"] button[type="submit"]')
          .click();
      }
    }
  });
});
