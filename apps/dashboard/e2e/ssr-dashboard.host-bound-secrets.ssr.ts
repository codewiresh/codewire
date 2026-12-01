import { artifactScreenshot, expect, test, type Locator, type Page } from "./helpers/fixture-test";

test.use({ storageState: { cookies: [], origins: [] } });

const fixture = (name: string) => `${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/${name}.html`;
const fits = async (page: Page, owner?: Locator) => {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  if (owner) expect(await owner.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
};

test.beforeEach(async () => {
  test.skip(!process.env.CODEWIRE_DESIGN_ORIGIN, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN");
});

test("project secrets show Back above title, Add secret modal with uncollapsed proxy section, Delivery labels, Protect/Hosts panels, wildcard error and failure state", { tag: "@mobile" }, async ({ page }) => {
  await page.goto(fixture("project-secrets-bound"));
  const title = page.getByRole("heading", { name: "myapp", exact: true });
  const back = page.locator("a.cw-back-link");
  await expect(title).toBeVisible();
  await expect(back).toBeVisible();
  const [backBox, titleBox] = await Promise.all([back.boundingBox(), title.boundingBox()]);
  expect(backBox && titleBox).toBeTruthy();
  expect(backBox!.y + backBox!.height).toBeLessThanOrEqual(titleBox!.y);

  // Add secret opens a native modal with vertically centered inputs and uncollapsed proxy UX.
  await page.getByRole("button", { name: "Add secret", exact: true }).click();
  const modal = page.getByRole("dialog", { name: "Set secret", exact: true });
  await expect(modal).toBeVisible();
  const keyInput = modal.getByLabel("Key", { exact: true });
  const valueInput = modal.getByLabel("Value", { exact: true });
  await expect(keyInput).toBeVisible();
  await expect(valueInput).toBeVisible();
  const [keyBox, valueBox] = await Promise.all([keyInput.boundingBox(), valueInput.boundingBox()]);
  expect(Math.abs(keyBox!.height - valueBox!.height)).toBeLessThanOrEqual(1);
  await expect(modal).toContainText("Use the credential and secrets proxy with this secret");
  await expect(modal).not.toContainText("Send only to specific hosts");
  await expect(modal.getByLabel(/Preset/)).toBeVisible();
  await expect(modal.getByLabel(/Allowed hosts/)).toBeVisible();
  await fits(page, modal);
  await modal.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(modal).toBeHidden();

  const rows = page.getByRole("list", { name: "Configured secrets", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(3);

  const plainRow = rows.filter({ hasText: "DATABASE_URL" });
  await expect(plainRow.locator(".cw-secret-delivery")).toHaveText("Plain in environment");
  await expect(plainRow.getByText("Protect", { exact: true })).toBeVisible();
  await expect(plainRow.getByText("Rename", { exact: true })).toBeVisible();

  const multiRow = rows.filter({ hasText: "FANCY_TOKEN" });
  await expect(multiRow.locator(".cw-secret-delivery")).toHaveText("Bound to api.fancy.com +1");
  await expect(multiRow.getByText("Hosts", { exact: true })).toBeVisible();
  await expect(multiRow.getByText("Rename", { exact: true })).toHaveCount(0);

  const presetRow = rows.filter({ hasText: "STRIPE_KEY" });
  await expect(presetRow.locator(".cw-secret-delivery")).toHaveText("Bound to api.stripe.com · preset stripe");

  // Protect panel exposes Hosts, Preset, Sent as (Header/Scheme/Prefix), required Value, and cloud refusal notice.
  const protectForm = page.getByRole("form", { name: "Protect DATABASE_URL", exact: true });
  await expect(protectForm.getByLabel("Hosts", { exact: true })).toHaveValue("api.fancy.com");
  await expect(protectForm.getByLabel("Preset", { exact: true })).toBeVisible();
  await expect(protectForm.getByLabel("Header", { exact: true })).toBeVisible();
  await expect(protectForm.getByLabel("Scheme", { exact: true })).toBeVisible();
  await expect(protectForm.getByLabel("Placeholder prefix", { exact: true })).toBeVisible();
  await expect(protectForm.getByLabel("Value", { exact: true })).toHaveAttribute("required", "");
  await expect(protectForm).toContainText("In a cloud Sandbox, requests to these hosts without this secret are refused.");

  // Hosts panel lists bound hosts, wildcard validation error, and Make plain disclosure.
  const hostsList = page.getByRole("list", { name: "Bound hosts for FANCY_TOKEN", exact: true }).getByRole("listitem");
  await expect(hostsList).toHaveCount(2);
  const editHostsForm = page.getByRole("form", { name: "Edit hosts for FANCY_TOKEN", exact: true });
  await expect(editHostsForm.getByLabel("Hosts", { exact: true })).toHaveAttribute("aria-invalid", "true");
  await expect(editHostsForm.getByRole("alert")).toHaveText("Name each host exactly, with no wildcard.");

  // Failure state banner is distinct and explicit.
  await expect(page.getByRole("alert").filter({ hasText: "Codewire couldn't save the secret. Nothing changed; try again." })).toBeVisible();

  await fits(page);
  await artifactScreenshot(page, "project-secrets-bound.png");
});

test("personal secrets Protect dialog submits host binding fields with required value re-entry", { tag: "@mobile" }, async ({ page }) => {
  const posts: { path: string; fields: Record<string, string> }[] = [];
  await page.route("**/settings/secrets/_actions/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    posts.push({ path: url.pathname, fields: Object.fromEntries(new URLSearchParams(request.postData() || "")) });
    await route.fulfill({ status: 204 });
  });

  await page.goto(fixture("settings-secrets"));
  const row = page.locator(".cw-personal-secret-row").filter({ has: page.getByRole("heading", { name: "DATABASE_URL", exact: true }) });
  await expect(row).toContainText("Plain in environment");
  await row.getByRole("button", { name: "Protect", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Protect DATABASE_URL", exact: true });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Hosts", { exact: true }).fill("api.fancy.com");
  await dialog.getByLabel("Preset", { exact: true }).selectOption("stripe");
  await dialog.locator("summary", { hasText: "Sent as" }).click();
  await dialog.getByLabel("Header", { exact: true }).fill("X-Api-Key");
  await dialog.getByLabel("Scheme", { exact: true }).fill("none");
  await dialog.getByLabel("Placeholder prefix", { exact: true }).fill("ft_");
  await dialog.getByLabel("Value", { exact: true }).fill("synthetic-protect-value");
  await fits(page, dialog);
  await dialog.getByRole("button", { name: "Protect secret", exact: true }).click();

  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0]).toEqual({
    path: "/settings/secrets/_actions/set",
    fields: {
      _csrf: "design-fixture-only",
      account_id: "fixture-personal-account",
      key: "DATABASE_URL",
      mode: "protect",
      hosts: "api.fancy.com",
      preset: "stripe",
      header: "X-Api-Key",
      scheme: "none",
      prefix: "ft_",
      value: "synthetic-protect-value",
    },
  });
});
