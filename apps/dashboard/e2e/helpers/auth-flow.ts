import { expect, type Page } from "@playwright/test";
import * as OTPAuth from "otpauth";

export const fillField = async (page: Page, selector: string, value: string) => {
  const field = page.locator(selector);
  await field.waitFor({ state: "attached" });
  await field.click();
  await field.fill("");
  await field.pressSequentially(value, { delay: 20 });
};

export const readTotpSetupSecret = async (page: Page) => {
  const secretEl = page.getByTestId("totp-secret");
  return (
    (await secretEl.getAttribute("data-raw-secret"))?.trim()
    || (await secretEl.textContent())?.trim()
    || ""
  );
};

export const completeTwoFactorSetup = async (page: Page) => {
  await expect(page.getByRole("heading", { name: /secure your account/i }))
    .toBeVisible({ timeout: 15000 });

  const secret = await readTotpSetupSecret(page);
  if (!secret) throw new Error("2FA setup secret was not visible");

  const code = new OTPAuth.TOTP({ secret }).generate();
  await fillField(page, "#code", code);
  await page.getByRole("button", { name: /enable two-factor authentication/i }).click();
  await expect(page.getByRole("heading", { name: /two-factor authentication enabled/i }))
    .toBeVisible({ timeout: 15000 });
  await expect(page.getByTestId("recovery-code")).toHaveCount(10);
  await page.getByRole("link", { name: /continue to codewire/i }).click();
  await page.waitForURL(/\/dashboard/, { timeout: 15000 });
};

export const completeSetupIfRequired = async (page: Page) => {
  const setupHeading = page.getByRole("heading", {
    name: /secure your account/i,
  });
  if (await setupHeading.isVisible({ timeout: 15000 }).catch(() => false)) {
    await completeTwoFactorSetup(page);
  }
};

export const completeTwoFactorSetupFromSession = async (page: Page) => {
  await page.goto("/setup-2fa", { waitUntil: "commit" });
  await completeTwoFactorSetup(page);
};
