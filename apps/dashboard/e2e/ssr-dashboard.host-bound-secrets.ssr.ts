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
  await plainRow.getByLabel("Actions for DATABASE_URL").click();
  await expect(plainRow.getByRole("button", { name: "Edit", exact: true })).toBeVisible();
  await expect(plainRow.getByRole("button", { name: "Rename", exact: true })).toBeVisible();
  await expect(plainRow.getByRole("button", { name: "Delete", exact: true })).toBeVisible();
  await plainRow.getByLabel("Actions for DATABASE_URL").click();

  const multiRow = rows.filter({ hasText: "FANCY_TOKEN" });
  await expect(multiRow.locator(".cw-secret-delivery")).toHaveText("Bound to api.fancy.com +1");
  await multiRow.getByLabel("Actions for FANCY_TOKEN").click();
  await expect(multiRow.getByRole("button", { name: "Edit", exact: true })).toBeVisible();
  await expect(multiRow.getByRole("button", { name: "Rename", exact: true })).toHaveCount(0);
  await multiRow.getByLabel("Actions for FANCY_TOKEN").click();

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

test("personal secrets Edit dialog opens cleanly for plain secrets, upgrades to proxy-injected with zero toggles, and preserves custom hosts", { tag: "@mobile" }, async ({ page }) => {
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
  await row.getByLabel("Actions for DATABASE_URL").click();
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Edit DATABASE_URL", exact: true });
  await expect(dialog).toBeVisible();
  await expect(dialog.locator("details")).toHaveCount(0);
  // Plain secret starts in plain Delivery mode with proxy fields hidden & disabled.
  await expect(dialog.getByLabel("Delivery", { exact: true })).toHaveValue("plain");
  await expect(dialog.locator("[data-secret-binding-section]")).toBeHidden();
  await expect(dialog.getByLabel("Value", { exact: true })).toHaveAttribute("required", "");
  await fits(page, dialog);

  // Switching Delivery to proxy-injected reveals controls and keeps custom hosts on preset pick.
  await dialog.getByLabel("Delivery", { exact: true }).selectOption("bound");
  await expect(dialog.locator("[data-secret-binding-section]")).toBeVisible();
  await dialog.getByLabel("Allowed hosts", { exact: true }).fill("api.fancy.com");
  await dialog.getByLabel(/Preset/).selectOption("stripe");
  await expect(dialog.getByLabel("Allowed hosts", { exact: true })).toHaveValue("api.fancy.com");
  await expect(dialog.getByLabel(/Header name\(s\)/)).toHaveValue("Authorization");
  await expect(dialog.getByLabel(/Scheme/)).toHaveValue("Bearer");
  await expect(dialog.getByLabel(/Placeholder prefix/)).toHaveValue("sk_");
  await dialog.getByLabel(/Header name\(s\)/).fill("X-Api-Key");
  await dialog.getByLabel(/Scheme/).fill("none");
  await dialog.getByLabel(/Placeholder prefix/).fill("ft_");
  await dialog.getByLabel("Value", { exact: true }).fill("synthetic-protect-value");
  await expect(dialog.locator("[data-secret-preview]")).toContainText("ft_cwp1_...");
  await expect(dialog.locator("[data-secret-preview]")).toContainText("X-Api-Key");
  await fits(page, dialog);
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();

  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0]).toEqual({
    path: "/settings/secrets/_actions/set",
    fields: {
      _csrf: "design-fixture-only",
      account_id: "fixture-personal-account",
      key: "DATABASE_URL",
      new_key: "DATABASE_URL",
      mode: "edit",
      delivery: "bound",
      preset: "stripe",
      presentation: "header",
      hosts: "api.fancy.com",
      header: "X-Api-Key",
      scheme: "none",
      prefix: "ft_",
      value: "synthetic-protect-value",
    },
  });
});

test("personal secrets Add dialog switches smoothly between plain and host-bound with live preset auto-fill", { tag: "@mobile" }, async ({ page }) => {
  const posts: { path: string; fields: Record<string, string> }[] = [];
  await page.route("**/settings/secrets/_actions/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    posts.push({ path: url.pathname, fields: Object.fromEntries(new URLSearchParams(request.postData() || "")) });
    await route.fulfill({ status: 204 });
  });

  await page.goto(fixture("settings-secrets"));
  await page.getByRole("button", { name: "Add secret", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add secret", exact: true });
  await expect(dialog).toBeVisible();
  await expect(dialog.locator("details")).toHaveCount(0);

  // 1. Default plain mode hides & disables host-bound fields.
  const delivery = dialog.getByLabel("Delivery", { exact: true });
  const bindingSection = dialog.locator("[data-secret-binding-section]");
  await expect(delivery).toHaveValue("plain");
  await expect(bindingSection).toBeHidden();
  await expect(dialog.locator("#add-secret-hosts")).toBeDisabled();

  // 2. Switching to host-bound reveals controls and preset auto-fill works across presets.
  await delivery.selectOption("bound");
  await expect(bindingSection).toBeVisible();
  await expect(dialog.locator("#add-secret-hosts")).toBeEnabled();
  await dialog.getByLabel("Key", { exact: true }).fill("STRIPE_SECRET");
  await dialog.getByLabel("Value", { exact: true }).fill("synthetic-stripe-key");
  await dialog.getByLabel(/Preset/).selectOption("stripe");
  await expect(dialog.locator("#add-secret-hosts")).toHaveValue("api.stripe.com");
  await expect(dialog.locator("#add-secret-header")).toHaveValue("Authorization");
  await expect(dialog.locator("#add-secret-scheme")).toHaveValue("Bearer");
  await expect(dialog.locator("#add-secret-prefix")).toHaveValue("sk_");
  await expect(dialog.locator("[data-secret-preview]")).toContainText("$STRIPE_SECRET (sk_cwp1_...)");
  await expect(dialog.locator("[data-secret-preview]")).toContainText("api.stripe.com");
  const [hostsLabelBox, previewBox] = await Promise.all([
    dialog.locator('label[for="add-secret-hosts"]').boundingBox(),
    dialog.locator("[data-secret-preview]").boundingBox(),
  ]);
  expect(hostsLabelBox && previewBox).toBeTruthy();
  expect(Math.abs(previewBox!.x - hostsLabelBox!.x)).toBeLessThanOrEqual(1);

  // Switching preset to linear updates auto-filled fields cleanly (empty prefix = no prefix).
  await dialog.getByLabel(/Preset/).selectOption("linear");
  await expect(dialog.locator("#add-secret-hosts")).toHaveValue("api.linear.app");
  await expect(dialog.locator("#add-secret-scheme")).toHaveValue("");
  await expect(dialog.locator("#add-secret-prefix")).toHaveValue("lin_api_");

  // Switching presentation to basic hides header/scheme, updates Sent as help, and enables username.
  await dialog.getByLabel("Sent as", { exact: true }).selectOption("basic");
  await expect(dialog.locator("[data-secret-presentation-help]")).toContainText("Authorization: Basic (username + secret)");
  await expect(dialog.locator("[data-secret-header-fields]")).toBeHidden();
  await expect(dialog.locator("[data-secret-basic-fields]")).toBeVisible();
  await dialog.locator("#add-secret-username").fill("billing-bot");
  await expect(dialog.locator("[data-secret-preview]")).toContainText("Authorization: Basic (billing-bot)");
  await expect(dialog.locator("[data-secret-value-help]")).toContainText("printable ASCII");
  await fits(page, dialog);
  await artifactScreenshot(page, "personal-secret-add-bound.png");

  await dialog.getByRole("button", { name: "Add secret", exact: true }).click();
  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0].fields).toEqual({
    _csrf: "design-fixture-only",
    account_id: "fixture-personal-account",
    mode: "add",
    key: "STRIPE_SECRET",
    value: "synthetic-stripe-key",
    delivery: "bound",
    preset: "linear",
    presentation: "basic",
    hosts: "api.linear.app",
    username: "billing-bot",
    prefix: "lin_api_",
  });

  // 3. Bound personal secret rows open the unified Edit dialog with Key, one Allowed hosts box (no duplicate Remove list, no standalone Replace value or Rename), and Delivery toggle back to plain.
  await page.goto(fixture("settings-secrets"));
  await expect(page.getByRole("button", { name: "Replace value", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Rename", exact: true })).toHaveCount(0);
  const fancyRow = page.locator(".cw-personal-secret-row").filter({ has: page.getByRole("heading", { name: "FANCY_TOKEN", exact: true }) });
  await expect(fancyRow).toContainText("Bound to api.fancy.com +1");
  await expect(fancyRow).toContainText("X-Api-Key");
  await fancyRow.getByLabel("Actions for FANCY_TOKEN").click();
  await fancyRow.getByRole("button", { name: "Edit", exact: true }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit FANCY_TOKEN", exact: true });
  await expect(editDialog).toBeVisible();
  await expect(editDialog.locator("details")).toHaveCount(0);
  await expect(editDialog.getByRole("button", { name: "Remove", exact: true })).toHaveCount(0);
  await expect(editDialog.getByLabel("Key", { exact: true })).toHaveValue("FANCY_TOKEN");
  await expect(editDialog.getByLabel("Allowed hosts", { exact: true })).toHaveValue("api.fancy.com\napi2.fancy.com");
  await expect(editDialog.locator("#secret-4-edit-scheme")).toHaveValue("");
  await expect(editDialog.getByLabel("Value", { exact: true })).not.toHaveAttribute("required", "");
  await expect(editDialog.getByLabel("Value", { exact: true })).toHaveAttribute("placeholder", "••••••••••••");
  await expect(editDialog.locator("[data-secret-value-help]")).toHaveText("Leave blank to keep current value.");
  await expect(editDialog.locator("[data-secret-preview]")).toContainText("send X-Api-Key.");
  await fits(page, editDialog);
  await artifactScreenshot(page, "personal-secret-edit-bound.png");

  // Editing hosts, header, and leaving prefix + value blank submits without requiring value.
  await editDialog.getByLabel("Allowed hosts", { exact: true }).fill("api.elevenlabs.io");
  await editDialog.locator("#secret-4-edit-header").fill("xi-api-key");
  await expect(editDialog.locator("#secret-4-edit-scheme")).toHaveValue("");
  await expect(editDialog.locator("[data-secret-preview]")).toContainText("send xi-api-key.");
  await editDialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect.poll(() => posts.length).toBe(2);
  expect(posts[1].fields).toEqual({
    _csrf: "design-fixture-only",
    account_id: "fixture-personal-account",
    key: "FANCY_TOKEN",
    new_key: "FANCY_TOKEN",
    mode: "edit",
    delivery: "bound",
    preset: "",
    presentation: "header",
    hosts: "api.elevenlabs.io",
    header: "xi-api-key",
    scheme: "",
    prefix: "ft_",
    value: "",
  });

  // Replacing value when non-empty still submits the new value.
  await editDialog.getByLabel("Value", { exact: true }).fill("synthetic-replaced-value");
  await editDialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect.poll(() => posts.length).toBe(3);
  expect(posts[2].fields.value).toBe("synthetic-replaced-value");
  await editDialog.getByLabel("Value", { exact: true }).fill("");

  // Editing Key on a bound secret updates the live preview and requires re-entering Value.
  await editDialog.getByLabel("Key", { exact: true }).fill("FANCY_TOKEN_NEW");
  await expect(editDialog.locator("[data-secret-preview]")).toContainText("$FANCY_TOKEN_NEW (ft_cwp1_...)");
  await expect(editDialog.getByLabel("Value", { exact: true })).toHaveAttribute("required", "");
  await expect(editDialog.locator("[data-secret-value-help]")).toContainText("rename a proxy-injected secret");
  await editDialog.getByLabel("Key", { exact: true }).fill("FANCY_TOKEN");
  await expect(editDialog.getByLabel("Value", { exact: true })).not.toHaveAttribute("required", "");

  // Switching Delivery to plain hides binding controls and requires re-entering Value.
  await editDialog.getByLabel("Delivery", { exact: true }).selectOption("plain");
  await expect(editDialog.locator("[data-secret-binding-section]")).toBeHidden();
  await expect(editDialog.getByLabel("Value", { exact: true })).toHaveAttribute("required", "");
  await expect(editDialog.locator("[data-secret-value-help]")).toContainText("switch back to a plain environment variable");
});
