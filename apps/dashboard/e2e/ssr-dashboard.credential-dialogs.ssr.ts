import { artifactScreenshot, expect, test, type Locator, type Page } from "./helpers/fixture-test";

// Editable fixture + production scripts. Provider authorization/publication and
// authenticated error rendering remain separate managed browser proof.
test.use({ storageState: { cookies: [], origins: [] } });

test.beforeEach(async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
  await page.goto(`${origin}/reference/fixtures/settings-credentials.html`);
});

test("explicit Create return carries only its draft handle while credential inputs stay private", async ({ page }) => {
  const returnLink = page.getByRole("link", { name: "Return to Create Sandbox", exact: true });
  await expect(returnLink).toHaveAttribute("href", "/fixture-org/new/?creation_draft=00000000-0000-4000-8000-000000000003");
  await choose(page, "Add OpenAI key");
  const dialog = page.getByRole("dialog", { name: "Add OpenAI API key", exact: true });
  const privateCanary = "synthetic-draft-return-write-only-canary";
  await dialog.getByLabel("API key", { exact: true }).fill(privateCanary);
  await expect(returnLink).toHaveAttribute("href", "/fixture-org/new/?creation_draft=00000000-0000-4000-8000-000000000003");
  expect(await page.locator("a[href]").evaluateAll((links) => links.map((link) => link.getAttribute("href")).join("\n"))).not.toContain(privateCanary);
});

const dialog = (page: Page, name: string) => page.getByRole("dialog", { name, exact: true });
const action = (owner: Page | Locator, name: string) => owner.getByRole("button", { name, exact: true });
const prompt = (page: Page) => dialog(page, "Discard changes?");
const choose = async (page: Page, name: string) => {
  await action(page, "Add credential").click();
  await action(dialog(page, "Add credential"), name).click();
};
const discard = async (page: Page) => action(prompt(page), "Discard changes").click();
// Each credential and profile row opens its actions from a trailing ⋯ menu.
const rowMenu = async (row: Locator) => {
  const menu = row.locator("details.cw-menu");
  await menu.locator(":scope > summary").click();
  await expect(menu).toHaveAttribute("open", "");
  return menu;
};
const menuItems = (menu: Locator) => menu.locator(".cw-menu-panel").getByRole("button");
const fits = async (page: Page, owner: Locator) => {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(await owner.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
};
const footer = async (owner: Locator, primary?: string, destructive = false) => {
  await expect(owner.locator("[data-dialog-close]")).toHaveCount(1);
  if (destructive) {
    await expect(owner.locator(".cw-dialog-header [data-dialog-close]")).toHaveCount(0);
    await expect(owner.locator(".cw-dialog-actions").getByRole("button", { name: "Cancel", exact: true })).toBeVisible();
  } else {
    await expect(owner.locator(".cw-dialog-header [data-dialog-close]")).toHaveCount(1);
    await expect(owner.locator(".cw-dialog-actions").getByRole("button", { name: "Cancel", exact: true })).toHaveCount(0);
  }
  await expect(owner.locator('button[type="submit"]:not([data-dialog-open], [data-dialog-close])')).toHaveCount(primary ? 1 : 0);
  if (primary) {
    const submit = owner.locator(".cw-dialog-actions").getByRole("button", { name: primary, exact: true });
    await expect(submit).toBeVisible();
    expect(await submit.evaluate((node: HTMLButtonElement) => node.form?.closest("dialog") === node.closest("dialog"))).toBe(true);
  }
};

test("ten full-row choices open focused provider editors with Back and one footer", { tag: "@mobile" }, async ({ page }) => {
  const errors: string[] = [];
  const posts: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("request", (request) => { if (request.method() === "POST") posts.push(request.url()); });
  const add = action(page, "Add credential");
  await add.click();
  const chooser = dialog(page, "Add credential");
  await expect(chooser.locator(".cw-credential-types > li")).toHaveCount(10);
  await expect(action(chooser, "Connect Claude")).toHaveCount(0);
  for (const icon of ["icon-github", "icon-antigravity", "icon-codex", "icon-claude", "icon-openai", "icon-gemini", "icon-box", "icon-shield"]) {
    await expect(chooser.locator(`use[href*="#${icon}"]`).first()).toBeAttached();
  }
  await footer(chooser);
  await fits(page, chooser);
  await artifactScreenshot(page, "credential-chooser.png");
  for (const [name, title, primary, provider] of [
    // The fixture account already has its one GitHub connection, so the
    // picker shows Connected as @verified-user and opens GitHub connection.
    ["Connected as @verified-user", "GitHub connection", "", ""],
    ["Connect Antigravity", "Connect Antigravity", "Continue", ""],
    ["Connect Codex", "Connect Codex", "Connect Codex", "codex"],
    ["Add Claude token", "Connect Claude (token)", "Add token", ""],
    ["Add OpenAI key", "Add OpenAI API key", "Add API key", "openai"],
    ["Add Anthropic key", "Add Anthropic API key", "Add API key", "anthropic"],
    ["Add Gemini key", "Add Gemini API key", "Add API key", "google"],
    ["Add registry", "Add container registry", "Add registry", ""],
    ["Add token", "Add proxy-injected token", "Add proxy-injected token", ""],
  ]) {
    const row = action(chooser, name);
    await row.click();
    const editor = dialog(page, title);
    await expect(page.locator("dialog[open]")).toHaveCount(1);
    await footer(editor, primary || undefined);
    // Back opens the chooser through its own form; it never submits the editor's values.
    expect(await action(editor, "Back").evaluate((button: HTMLButtonElement) => button.form?.matches(".cw-dialog-launcher")
      && [...button.form.elements].every((field) => field === button || ["creation_draft", "dialog"].includes((field as HTMLInputElement).name)))).toBe(true);
    if (provider) await expect(editor.locator('[name="provider"]')).toHaveValue(provider);
    if (name === "Connected as @verified-user") {
      await expect(editor.locator('input[name="name"]')).toHaveCount(0);
      await expect(action(editor, "Close")).toBeFocused();
      await expect(action(editor, "Continue to GitHub")).toHaveCount(0);
      // The one account-level connection is stated plainly; the actions let the
      // user configure GitHub access, reconnect, or disconnect.
      await expect(editor).toContainText("Your GitHub account @verified-user is connected.");
      await expect(editor).toContainText("Active");
      await expect(editor.getByRole("link", { name: "Configure GitHub access", exact: true }))
        .toHaveAttribute("href", "https://github.com/apps/codewire-fixture/installations/new");
      await expect(action(editor, "Reconnect")).toBeVisible();
      await expect(action(editor, "Disconnect")).toBeVisible();
      await expect(editor.getByRole("heading", { level: 3 })).toHaveCount(0);
      await artifactScreenshot(page, "github-saved-connections.png");
    }
    if (name.includes("key")) {
      await expect(editor.getByRole("combobox")).toHaveCount(0);
      await expect(editor.getByLabel("Credential name", { exact: true })).toBeFocused();
      await expect(editor.getByLabel("Expiry date (UTC)", { exact: true })).not.toBeVisible();
    }
    if (name === "Connect Antigravity") {
      // The name first; the sign-in starts on Continue, so no code field yet.
      await expect(editor.getByLabel("Credential name", { exact: true })).toBeFocused();
      await expect(editor.locator('[name="code"], [name="provider"], [name="credential_id"]')).toHaveCount(0);
    }
    if (name === "Add Claude token") {
      // Paste only: the owner runs claude setup-token; the service sets the expiry.
      await expect(editor.getByLabel("Credential name", { exact: true })).toBeFocused();
      await expect(editor.getByLabel("Token", { exact: true })).toHaveAttribute("type", "password");
      await expect(editor.locator('[name="provider"], [name="expiration_utc"], [name="credential_id"]')).toHaveCount(0);
      await expect(editor.locator("code")).toHaveText("claude setup-token");
      await expect(editor).toContainText("Run claude setup-token, then paste the token here.");
      await expect(editor).toContainText("Requires a Claude Pro, Max, Team or Enterprise plan.");
      await expect(editor).toContainText("never delivered to a Sandbox");
      await artifactScreenshot(page, "claude-subscription-token-dialog.png");
    }
    await fits(page, editor);
    await action(editor, "Back").click();
    await expect(chooser).toBeVisible();
    await expect(row).toBeFocused();
    await expect(page.locator("dialog[open]")).toHaveCount(1);
  }
  await action(chooser, "Close").click();
  await expect(add).toBeFocused();
  expect(posts).toEqual([]);
  expect(errors).toEqual([]);
});

test("saved GitHub connection opens its exact reconnect dialog without submitting", async ({ page }) => {
  let posts = 0;
  page.on("request", (request) => { if (request.method() === "POST") posts += 1; });
  await choose(page, "Connected as @verified-user");
  const connect = dialog(page, "GitHub connection");
  await action(connect, "Reconnect").click();
  const reconnect = dialog(page, "Reconnect verified-user");
  await expect(reconnect).toBeVisible();
  await expect(connect).not.toBeVisible();
  await expect(page.locator("dialog[open]")).toHaveCount(1);
  await expect(reconnect.locator('[name="credential_id"]')).toHaveValue("fixture-github");
  expect(posts).toBe(0);
});

// #4905: Create Sandbox's "Connect GitHub" link lands here with the dialog
// already open, so there is no Add credential step to find.
test("arriving from Connect GitHub opens its dialog with no Add credential step", async ({ page }) => {
  let posts = 0;
  page.on("request", (request) => { if (request.method() === "POST") posts += 1; });
  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/settings-credentials-connect-github.html`);
  const connect = dialog(page, "Connect GitHub");
  await expect(connect).toBeVisible();
  await expect(page.locator("dialog[open]")).toHaveCount(1);
  await expect(action(connect, "Continue to GitHub")).toBeFocused();
  await expect(page.getByRole("link", { name: "Return to Create Sandbox", exact: true }))
    .toHaveAttribute("href", "/fixture-org/new/?creation_draft=00000000-0000-4000-8000-000000000003");
  expect(posts).toBe(0);
});

test("SSH chooses Generate or Import and Back clears private values only after discard", { tag: "@mobile" }, async ({ page }) => {
  let posts = 0;
  page.on("request", (request) => { if (request.method() === "POST") posts += 1; });
  await choose(page, "Add SSH key");
  const method = dialog(page, "Add SSH key");
  await expect(method.getByRole("textbox")).toHaveCount(0);
  await footer(method);
  await action(method, "Generate").click();
  const generate = dialog(page, "Generate SSH key");
  await footer(generate, "Generate SSH key");
  await expect(generate.locator('[name="private_key"]')).toHaveCount(0);
  await action(generate, "Back").click();
  await action(method, "Import").click();
  const imported = dialog(page, "Import SSH key");
  await footer(imported, "Import SSH key");
  await expect(page.locator("dialog[open]")).toHaveCount(1);
  await imported.getByLabel("OpenSSH private key", { exact: true }).fill("synthetic-write-only-private-key");
  await imported.getByLabel("Passphrase (optional)", { exact: true }).fill("synthetic-passphrase");
  await artifactScreenshot(page, "ssh-import-dialog.png");
  await fits(page, imported);
  await action(imported, "Back").click();
  await action(prompt(page), "Keep editing").click();
  await expect(imported.getByLabel("OpenSSH private key", { exact: true })).toHaveValue("synthetic-write-only-private-key");
  await action(imported, "Back").click();
  await discard(page);
  await expect(method).toBeVisible();
  await action(method, "Import").click();
  await expect(imported.locator('[name="private_key"]')).toHaveValue("");
  await expect(imported.locator('[name="passphrase"]')).toHaveValue("");
  await action(imported, "Close").click();
  await expect(action(page, "Add credential")).toBeFocused();
  expect(posts).toBe(0);
});

test("rows keep status and expiry visible and open focused editors straight from their menu", { tag: "@mobile" }, async ({ page }) => {
  // Anchored on the menu's name, which stays put when the label text is replaced below.
  const row = page.locator(".cw-credential-row").filter({ has: page.locator('summary[aria-label="Actions for Work API"]') });
  await expect(row.locator(".cw-credential-identity")).toContainText("Expires December 31, 2026");
  await expect(row.locator(".cw-credential-status")).toHaveText("Active");
  await expect(row).not.toContainText("Generation");
  // No intermediary manage step: the row menu holds the actions themselves.
  await expect(row.getByRole("button", { name: /^Manage /u })).toHaveCount(0);
  const trigger = row.locator("details.cw-menu > summary");
  await expect(trigger).toHaveAccessibleName("Actions for Work API");
  const menu = await rowMenu(row);
  await expect(menuItems(menu)).toHaveText(["Rename", "Rotate API key", "Revoke", "Delete"]);
  await action(menu, "Rotate API key").click();
  const rotate = dialog(page, "Rotate Work API");
  await footer(rotate, "Rotate API key");
  await expect(action(rotate, "Back")).toHaveCount(0);
  await expect(rotate.locator('[name="credential_id"]')).toHaveValue("fixture-openai");
  await expect(rotate.locator('[name="expected_revocation_generation"]')).toHaveValue("3");
  await expect(rotate.getByLabel("Replacement API key", { exact: true })).toBeFocused();
  await action(rotate, "Close").click();
  await expect(action(menu, "Rotate API key")).toBeFocused();
  await action(menu, "Rename").click();
  const rename = dialog(page, "Rename Work API");
  await footer(rename, "Save name");
  await expect(rename.getByLabel("New name")).toHaveValue("Work API");
  await expect(rename.locator('[name="expected_name"]')).toHaveValue("Work API");
  await action(rename, "Close").click();
  await expect(action(menu, "Rename")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(menu).not.toHaveAttribute("open", "");
  await expect(trigger).toBeFocused();
  await artifactScreenshot(page, "credentials-list.png");
  // Credential labels may be 256 characters with no whitespace. The row and
  // its dialog titles must stay bounded at the mobile viewport too.
  await row.locator(".cw-credential-identity strong").evaluate((node) => { node.textContent = "a".repeat(256); });
  await fits(page, row);
  await rowMenu(row);
  await action(row, "Rename").click();
  await rename.getByRole("heading").evaluate((node) => { node.textContent = `Rename ${"a".repeat(256)}`; });
  await fits(page, page.locator("#credential-fixture-openai-rename"));
});

// At a 390-pixel window, as the Dev walk sets it, nothing on the page scrolls
// sideways, an SSH key's 50-character fingerprint included (#6330). A phone
// emulation would zoom out to fit a wide page instead, so the window is set
// here and the page is measured against it.
test("at 390 pixels the credentials page, an SSH key's fingerprint included, never scrolls sideways", { tag: "@mobile" }, async ({ page }) => {
  const sshRow = page.locator(".cw-credential-row").filter({ has: page.locator(".cw-public-key") });
  const titleX = (await sshRow.locator(".cw-credential-identity strong").boundingBox())!.x;
  for (const selector of [".cw-public-key > span", ".cw-public-key > code", ".cw-public-key > small"]) {
    const x = (await sshRow.locator(selector).boundingBox())!.x;
    expect(Math.abs(x - titleX), selector).toBeLessThanOrEqual(1);
  }
  await page.setViewportSize({ width: 390, height: 900 });
  const fingerprint = page.locator(".cw-public-key > small");
  await expect(fingerprint).toHaveText(/^SHA256:\S{43}$/);
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  const box = (await fingerprint.boundingBox())!;
  expect(box.x + box.width).toBeLessThanOrEqual(390);
});

test("a Claude subscription token reads its expiry and is replaced by paste from its menu", { tag: "@mobile" }, async ({ page }) => {
  const posts: { path: string; fields: Record<string, string> }[] = [];
  await page.route("**/settings/credentials/_actions/**", async (route) => {
    const request = route.request();
    posts.push({ path: new URL(request.url()).pathname, fields: Object.fromEntries(new URLSearchParams(request.postData() || "")) });
    await route.fulfill({ status: 204 });
  });
  const row = page.locator(".cw-credential-row").filter({ has: page.locator('summary[aria-label="Actions for Claude Max"]') });
  await expect(row.locator(".cw-credential-identity strong + span")).toHaveText("Claude (token)");
  await expect(row.locator(".cw-credential-identity")).toContainText("Expires October 20, 2026");
  await expect(row.locator(".cw-credential-status")).toHaveText("Expires soon");
  await expect(row.locator(".cw-credential-status")).toHaveAttribute("data-tone", "warning");
  // Expiring soon still works, so its actions stay in the menu.
  await expect(row.locator(".cw-credential-identity .cw-credential-reconnect")).toHaveCount(0);
  const menu = await rowMenu(row);
  await expect(menuItems(menu)).toHaveText(["Rename", "Replace token", "Revoke", "Delete"]);
  await action(menu, "Replace token").click();
  const replace = dialog(page, "Replace Claude Max");
  await footer(replace, "Replace token");
  await expect(page.locator("dialog[open]")).toHaveCount(1);
  await expect(replace).toContainText("Run claude setup-token, then paste the new token here.");
  await expect(replace).toContainText("its one-year expiry restarts");
  const token = replace.getByLabel("Token", { exact: true });
  await expect(token).toBeFocused();
  await expect(token).toHaveAttribute("type", "password");
  await expect(replace.locator('[name="expiration_utc"]')).toHaveCount(0);
  await token.fill("synthetic-subscription-token-canary");
  await action(replace, "Close").click();
  await action(prompt(page), "Keep editing").click();
  await expect(token).toHaveValue("synthetic-subscription-token-canary");
  await fits(page, replace);
  await artifactScreenshot(page, "claude-subscription-token-replace.png");
  expect(posts).toEqual([]);
  await action(replace, "Replace token").click();
  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0]).toEqual({ path: "/settings/credentials/_actions/credentials/claude-subscription-token/add", fields: {
    _csrf: "design-fixture-only", credential_id: "fixture-claude", expected_revocation_generation: "2",
    name: "Claude Max", token: "synthetic-subscription-token-canary",
  } });
  expect(await page.locator("a[href]").evaluateAll((links) => links.map((link) => link.getAttribute("href")).join("\n")))
    .not.toContain("synthetic-subscription-token-canary");
});

test("a credential whose refresh failed says Reconnect needed and reconnects from its row", { tag: "@mobile" }, async ({ page }) => {
  let posts = 0;
  page.on("request", (request) => { if (request.method() === "POST") posts += 1; });
  const row = page.locator(".cw-credential-row").filter({ has: page.locator('summary[aria-label="Actions for Work Codex"]') });
  await expect(row.locator(".cw-credential-status")).toHaveText("Reconnect needed");
  await expect(row.locator(".cw-credential-status")).toHaveAttribute("data-tone", "warning");
  // The action is under the credential's name, not only inside the ⋯ menu.
  const reconnect = row.locator(".cw-credential-identity .cw-credential-reconnect");
  await expect(reconnect).toBeVisible();
  await expect(reconnect).toHaveAccessibleName("Reconnect Work Codex");
  // Active rows keep their actions in the menu alone.
  await expect(page.locator(".cw-credential-reconnect")).toHaveCount(1);
  await fits(page, row);
  await artifactScreenshot(page, "credential-reconnect-needed.png");
  await reconnect.click();
  const editor = dialog(page, "Reconnect Work Codex");
  await expect(editor).toBeVisible();
  await expect(page.locator("dialog[open]")).toHaveCount(1);
  await expect(editor.locator('[name="credential_id"]')).toHaveValue("fixture-codex");
  await action(editor, "Close").click();
  await expect(editor).not.toBeVisible();
  await expect(reconnect).toBeFocused();
  expect(posts).toBe(0);
});

test("profile rows open exact-revision editors from their menu with native validation", { tag: "@mobile" }, async ({ page }) => {
  let posts = 0;
  page.on("request", (request) => { if (request.method() === "POST") posts += 1; });
  const create = action(page, "Create profile");
  const row = page.locator(".cw-profile-row");
  await expect(row.locator(":scope > header")).toContainText("Codex: Work Codex Reconnect needed, Container registry: GHCR Work, GitHub: @verified-user, Proxy-injected token: Forgejo API, SSH: Work SSH");
  await expect(row.locator(":scope > header")).not.toContainText("Revision");
  // Only identities that are not active carry a status in the summary.
  await expect(row.locator(":scope > header .cw-credential-status")).toHaveText(["Reconnect needed", "Revoked"]);
  await create.click();
  const editor = dialog(page, "Create profile");
  await footer(editor, "Create profile");
  // Codex, OpenAI, Anthropic, Gemini, Antigravity and SSH; GitHub is always the account connection.
  await expect(editor.getByRole("combobox")).toHaveCount(6);
  await expect(editor.getByRole("combobox", { name: "Antigravity", exact: true })).toBeVisible();
  await expect(editor.getByRole("combobox", { name: "Gemini", exact: true })).toBeVisible();
  await expect(editor.getByRole("combobox", { name: "GitHub", exact: true })).toHaveCount(0);
  await expect(editor.getByLabel("Profile name", { exact: true })).toBeFocused();
  await editor.getByLabel("Profile name", { exact: true }).fill("Not a valid name");
  await action(editor, "Create profile").click();
  await expect(editor).toBeVisible();
  expect(await editor.locator("form:not(.cw-dialog-launcher)").evaluate((form: HTMLFormElement) => form.checkValidity())).toBe(false);
  await fits(page, editor);
  await artifactScreenshot(page, "create-profile-dialog.png");
  await action(editor, "Close").click();
  await discard(page);
  await expect(create).toBeFocused();
  const menu = await rowMenu(row);
  await expect(menuItems(menu)).toHaveText(["Rename", "Edit credentials", "Delete"]);
  await action(menu, "Edit credentials").click();
  const edit = dialog(page, "Edit work");
  await footer(edit, "Save profile");
  await expect(edit.getByText("Revision 7. Saving creates a new revision; existing Sandboxes keep their bound revision.", { exact: true })).not.toBeVisible();
  await expect(edit.locator('[name="expected_revision"]')).toHaveValue("7");
  await expect(edit.getByRole("combobox", { name: "GitHub", exact: true })).toHaveCount(0);
  const codex = edit.getByRole("combobox", { name: "Codex", exact: true });
  await expect(codex).toHaveValue("fixture-codex");
  // Reverted values are clean; untouched/default selects do not warn.
  await codex.selectOption("");
  await codex.selectOption("fixture-codex");
  await action(edit, "Close").click();
  await expect(prompt(page)).not.toBeVisible();
  await expect(action(menu, "Edit credentials")).toBeFocused();
  await action(menu, "Edit credentials").click();
  await edit.locator('[name="expected_revision"]').evaluate((node: HTMLInputElement) => { node.value = "8"; });
  await codex.selectOption("");
  await action(edit, "Close").click();
  await discard(page);
  await action(menu, "Edit credentials").click();
  await expect(codex).toHaveValue("fixture-codex");
  await expect(edit.locator('[name="expected_revision"]')).toHaveValue("8");
  expect(posts).toBe(0);
});

test("profile Rename edits one name at the observed revision and posts only the label", { tag: "@mobile" }, async ({ page }) => {
  const posts: { path: string; fields: Record<string, string> }[] = [];
  await page.route("**/settings/credentials/_actions/**", async (route) => {
    const request = route.request();
    posts.push({ path: new URL(request.url()).pathname, fields: Object.fromEntries(new URLSearchParams(request.postData() || "")) });
    await route.fulfill({ status: 204 });
  });
  const menu = await rowMenu(page.locator(".cw-profile-row"));
  await action(menu, "Rename").click();
  const rename = dialog(page, "Rename work");
  await footer(rename, "Save name");
  await expect(page.locator("dialog[open]")).toHaveCount(1);
  const field = rename.getByLabel("New name", { exact: true });
  await expect(field).toBeFocused();
  await expect(field).toHaveValue("work");
  await expect(rename.getByRole("textbox")).toHaveCount(1);
  await expect(rename.getByRole("combobox")).toHaveCount(0);
  await expect(rename.locator('[name="profile_id"]')).toHaveValue("fixture-profile");
  await expect(rename.locator('[name="expected_revision"]')).toHaveValue("7");
  await expect(rename.locator('[name="expected_name"]')).toHaveValue("work");
  // Create profile's native name rules apply before anything is sent.
  await field.fill("Not a valid name");
  await action(rename, "Save name").click();
  await expect(rename).toBeVisible();
  expect(await rename.locator("form:not(.cw-dialog-launcher)").evaluate((form: HTMLFormElement) => form.checkValidity())).toBe(false);
  expect(posts).toEqual([]);
  // An edited name asks before Close discards it, then returns to the menu.
  await action(rename, "Close").click();
  await discard(page);
  await expect(action(menu, "Rename")).toBeFocused();
  await action(menu, "Rename").click();
  await expect(field).toHaveValue("work");
  await field.fill("personal");
  await fits(page, rename);
  await artifactScreenshot(page, "profile-rename-dialog.png");
  await action(rename, "Save name").click();
  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0]).toEqual({ path: "/settings/credentials/_actions/profiles/rename", fields: {
    _csrf: "design-fixture-only", profile_id: "fixture-profile", expected_revision: "7", expected_name: "work", name: "personal",
  } });
});

test("Keep editing, Escape and backdrop retain private DOM and fresh hidden authority", async ({ page }) => {
  let posts = 0;
  page.on("request", (request) => { if (request.method() === "POST") posts += 1; });
  await choose(page, "Add OpenAI key");
  const api = dialog(page, "Add OpenAI API key");
  const key = api.getByLabel("API key", { exact: true });
  await key.fill("synthetic-kept-private-value");
  await api.locator('[name="_csrf"]').evaluate((node: HTMLInputElement) => { node.value = "fresh-csrf-fence"; });
  await page.keyboard.press("Escape");
  await expect(action(prompt(page), "Keep editing")).toBeFocused();
  await artifactScreenshot(page, "discard-changes-dialog.png");
  await page.keyboard.press("Escape");
  await expect(key).toBeFocused();
  await expect(key).toHaveValue("synthetic-kept-private-value");
  await action(api, "Close").click();
  await action(prompt(page), "Keep editing").click();
  await expect(action(api, "Close")).toBeFocused();
  await page.mouse.click(2, 2);
  await expect(prompt(page)).toBeVisible();
  await page.mouse.click(2, 2);
  await expect(prompt(page)).not.toBeVisible();
  await expect(key).toHaveValue("synthetic-kept-private-value");
  await action(api, "Close").click();
  await discard(page);
  await expect(page.locator("#openai-api-key-value")).toHaveValue("");
  await expect(page.locator('#add-openai-api-key [name="_csrf"]')).toHaveValue("fresh-csrf-fence");
  expect(posts).toBe(0);
});

test("inner form replacement fences pending dismissal and preserves new validation", async ({ page }) => {
  await choose(page, "Add Anthropic key");
  const api = dialog(page, "Add Anthropic API key");
  await api.getByLabel("API key", { exact: true }).fill("synthetic-old-draft");
  await action(api, "Close").click();
  await expect(prompt(page)).toBeVisible();
  // Emulate a late owner-form HTMX replacement from test code only.
  await api.locator("form:not(.cw-dialog-launcher)").evaluate((form) => {
    const replacement = form.cloneNode(true) as HTMLFormElement;
    (replacement.elements.namedItem("value") as HTMLInputElement).value = "";
    const error = document.createElement("p");
    error.setAttribute("role", "alert");
    error.textContent = "The credential changed. Review the current form.";
    replacement.prepend(error);
    form.replaceWith(replacement);
  });
  await expect(prompt(page)).not.toBeVisible();
  await expect(api).toBeVisible();
  await expect(api.getByRole("alert")).toHaveText("The credential changed. Review the current form.");
  await expect(api.getByLabel("API key", { exact: true })).toHaveValue("");
  await action(api, "Close").click();
  await expect(api).not.toBeVisible();
});

test("reconnect consent and destructive confirms preserve exact authority and never submit on navigation", { tag: "@mobile" }, async ({ page }) => {
  const posts: { path: string; fields: Record<string, string> }[] = [];
  await page.route("**/settings/credentials/_actions/**", async (route) => {
    const request = route.request();
    posts.push({ path: new URL(request.url()).pathname, fields: Object.fromEntries(new URLSearchParams(request.postData() || "")) });
    await route.fulfill({ status: 204 });
  });
  const github = await rowMenu(page.locator(".cw-credential-row").filter({ hasText: "verified-user" }));
  await expect(github.locator(".cw-menu-panel").getByRole("link", { name: "Configure GitHub access", exact: true }))
    .toHaveAttribute("href", "https://github.com/apps/codewire-fixture/installations/new");
  await expect(menuItems(github)).toHaveText(["Reconnect", "Disconnect GitHub"]);
  await action(github, "Reconnect").click();
  const reconnect = dialog(page, "Reconnect verified-user");
  await footer(reconnect, "Continue to GitHub");
  const consent = reconnect.getByRole("checkbox");
  await consent.check();
  await action(reconnect, "Close").click();
  await action(prompt(page), "Keep editing").click();
  await expect(consent).toBeChecked();
  await action(reconnect, "Close").click();
  await discard(page);
  await action(github, "Reconnect").click();
  await expect(consent).not.toBeChecked();
  await expect(reconnect.locator('[name="expected_revocation_generation"]')).toHaveValue("1");
  await action(reconnect, "Close").click();
  // GitHub has no separate revoke step: one confirmed Disconnect revokes and removes the connection.
  await expect(action(github, "Revoke")).toHaveCount(0);
  await action(github, "Disconnect GitHub").click();
  const removal = dialog(page, "Disconnect GitHub?");
  await footer(removal, "Disconnect GitHub", true);
  await expect(action(removal, "Cancel")).toBeFocused();
  await expect(removal).toContainText("You won't be able to browse your GitHub repositories in Codewire, or clone private ones into your sandboxes, until you connect GitHub again.");
  await expect(removal).toContainText("The Codewire app stays installed on GitHub. To remove it, uninstall it under Applications in your GitHub settings.");
  await artifactScreenshot(page, "github-delete-confirmation.png");
  await fits(page, removal);
  expect(posts).toEqual([]);
  await action(removal, "Disconnect GitHub").click();
  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0]).toEqual({ path: "/settings/credentials/_actions/credentials/delete", fields: {
    _csrf: "design-fixture-only", credential_id: "fixture-github", expected_revocation_generation: "1",
  } });
  await action(removal, "Cancel").click();
  await github.locator(":scope > summary").click();
  // An active non-GitHub credential offers Delete directly alongside Revoke (#7263).
  const active = await rowMenu(page.locator(".cw-credential-row").filter({ hasText: "Work Codex" }));
  await expect(menuItems(active)).toHaveText(["Rename", "Reconnect", "Revoke", "Delete"]);
  await action(active, "Delete").click();
  const activeDeleted = dialog(page, "Delete Work Codex?");
  await footer(activeDeleted, "Delete credential", true);
  await expect(activeDeleted).toContainText("removes it from profile work.");
  await expect(activeDeleted).toContainText("It may stay valid at the provider until you revoke it there.");
  await action(activeDeleted, "Cancel").click();
  // A revoked credential offers Delete without Revoke, with plain copy naming affected profiles.
  const revoked = await rowMenu(page.locator(".cw-credential-row").filter({ hasText: "Old Anthropic" }));
  await expect(menuItems(revoked)).toHaveText(["Rename", "Rotate API key", "Delete"]);
  await action(revoked, "Delete").click();
  const deleted = dialog(page, "Delete Old Anthropic?");
  await footer(deleted, "Delete credential", true);
  await expect(deleted).toContainText("from your Codewire account and from profile work.");
  await expect(deleted).not.toContainText("Only revoked credentials");
  await action(deleted, "Cancel").click();
  expect(posts).toHaveLength(1);
});

test("leaving a retained document clears private values without changing hidden bindings", async ({ page }) => {
  await choose(page, "Add OpenAI key");
  const api = dialog(page, "Add OpenAI API key");
  await api.getByLabel("API key", { exact: true }).fill("synthetic-navigation-private-value");
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  await expect(api.getByLabel("API key", { exact: true })).toHaveValue("");
  await expect(api.locator('[name="_csrf"]')).toHaveValue("design-fixture-only");
  await expect(api.locator('[name="provider"]')).toHaveValue("openai");
});

test("explicit leaving-page Discard fences a dialog request that began after the prompt opened", async ({ page }) => {
  await choose(page, "Add OpenAI key");
  const api = dialog(page, "Add OpenAI API key");
  await api.getByLabel("API key", { exact: true }).fill("private-discard-canary");
  // Controller-unit proof, using the actual HTMX lifecycle/version fence.
  // A background request may start while the native prompt is open. No real
  // mutation is aborted, retried or fabricated by this static fixture.
  const obsoleteResponsePrevented = page.evaluate(() => new Promise<boolean>((resolve) => {
    const owner = document.querySelector("#add-openai-api-key")!;
    const target = owner.querySelector("form")!;
    const xhr = {};
    document.dispatchEvent(new CustomEvent("codewire:guard-navigation", {
      cancelable: true,
      detail: { owner, perform: () => {
        const response = new CustomEvent("htmx:beforeOnLoad", { cancelable: true, detail: { xhr } });
        resolve(!document.dispatchEvent(response));
      } },
    }));
    document.dispatchEvent(new CustomEvent("htmx:beforeRequest", { detail: { target, xhr } }));
  }));
  const prompt = page.getByRole("dialog", { name: "Discard changes?", exact: true });
  await expect(prompt).toBeVisible();
  await prompt.getByRole("button", { name: "Discard changes", exact: true }).click();
  expect(await obsoleteResponsePrevented).toBe(true);
  await expect(api.getByLabel("API key", { exact: true })).toHaveValue("");
});

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false });

  test("each dialog opens and cancels through a native GET form that keeps the Create draft", async ({ page }) => {
    const opened = page.waitForRequest((request) => request.url().includes("dialog=add-credential"));
    await page.route("**/settings-credentials.html?**", (route) => route.fulfill({ status: 204 }));
    await action(page, "Add credential").click();
    const url = new URL((await opened).url());
    // The fragment brings the dialog into view on the reloaded page.
    await expect(page.locator("form.cw-dialog-launcher").filter({ has: page.locator('input[name="dialog"][value="add-credential"]') }).first())
      .toHaveAttribute("action", "settings-credentials.html#add-credential");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      creation_draft: "00000000-0000-4000-8000-000000000003", dialog: "add-credential",
    });
    for (const form of await page.locator("form.cw-dialog-launcher").all()) {
      await expect(form).toHaveAttribute("method", "get");
      await expect(form.locator('input[name="creation_draft"]')).toHaveValue("00000000-0000-4000-8000-000000000003");
    }
    await expect(page.locator('button[type="button"][data-dialog-open], button[type="button"][data-dialog-close]')).toHaveCount(0);
  });
});

test("a started Claude sign-in opens Claude in a new tab and takes the code it shows, never echoed", { tag: "@mobile" }, async ({ page }) => {
  const posts: string[] = [];
  page.on("request", (request) => { if (request.method() === "POST") posts.push(request.url()); });
  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/settings-credentials-claude-sign-in.html`);
  const editor = dialog(page, "Connect Claude");
  await expect(editor).toBeVisible();
  const link = editor.getByRole("link", { name: "Open Claude to sign in", exact: true });
  await expect(link).toHaveAttribute("href", /^https:\/\/claude\.com\/cai\/oauth\/authorize\?/);
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", "noopener noreferrer");
  const code = editor.getByLabel("Code from Claude", { exact: true });
  await expect(code).toBeFocused();
  await expect(code).toHaveAttribute("type", "password");
  await expect(code).toHaveAttribute("autocomplete", "off");
  await expect(code).toHaveValue("");
  // The handle stays in its cookie: no field of the form that posts carries it.
  expect(await editor.locator('form[method="post"] input').evaluateAll((inputs) => inputs.map((input) => (input as HTMLInputElement).name).sort()))
    .toEqual(["_csrf", "code", "name"]);
  await footer(editor, "Connect Claude");
  await fits(page, editor);
  await artifactScreenshot(page, "claude-sign-in-code-step.png");
  expect(posts).toEqual([]);
});

test("a paste that isn't Claude's code is refused before it is sent, and the field is ready again", { tag: "@mobile" }, async ({ page }) => {
  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/settings-credentials-claude-sign-in-code-invalid.html`);
  const editor = dialog(page, "Connect Claude");
  await expect(editor.getByRole("alert")).toHaveText("That isn't the code Claude shows; copy the whole code and paste it again.");
  // The sign-in is still running, so the page asks for the code again and not for Claude's page.
  await expect(editor.getByRole("link", { name: "Open Claude to sign in" })).toHaveCount(0);
  const code = editor.getByLabel("Code from Claude", { exact: true });
  await expect(code).toBeFocused();
  await expect(code).toHaveAttribute("type", "password");
  await expect(code).toHaveValue("");
  await footer(editor, "Connect Claude");
  await fits(page, editor);
  await artifactScreenshot(page, "claude-sign-in-code-invalid.png");
});

test("an ended or refused Claude sign-in says to start again, keeping the name", { tag: "@mobile" }, async ({ page }) => {
  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/settings-credentials-claude-sign-in-ended.html`);
  const editor = dialog(page, "Connect Claude");
  await expect(editor.getByRole("alert")).toHaveText("This sign-in ended after 15 minutes; start again.");
  await expect(editor.getByLabel("Credential name", { exact: true })).toHaveValue("Work Claude");
  await expect(editor.locator('[name="code"]')).toHaveCount(0);
  await footer(editor, "Continue");
  await fits(page, editor);
  await artifactScreenshot(page, "claude-sign-in-ended.png");
});

test("a profile edit that delivers a sign-in asks first, lists where it goes and sends exactly that list back", { tag: "@mobile" }, async ({ page }) => {
  const posts: string[] = [];
  page.on("request", (request) => { if (request.method() === "POST") posts.push(request.url()); });
  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/settings-credentials-profile-sign-in.html`);
  const confirm = dialog(page, 'Edit profile "work"');
  await expect(confirm).toBeVisible();
  await expect(confirm.locator(".cw-dialog-body > p")).toHaveText(
    "Anyone who can open an environment using profile \"work\" will be able to read this sign-in, including billing-api, which others can open. Continue?",
  );
  await expect(confirm.getByRole("heading", { level: 3 })).toHaveText("Reaches 2 environments");
  const environments = confirm.getByRole("list", { name: "Environments", exact: true }).getByRole("listitem");
  await expect(environments).toHaveText(["billing-api Others can open", "notes"]);
  // Cancel is the safe default; Continue sends the edit and the listed ids, nothing typed.
  await expect(confirm.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await expect(confirm.locator('form[method="post"] input[name="confirmed_environments"]')).toHaveValue("fixture-environment-billing fixture-environment-notes");
  await expect(confirm.locator('input:not([type="hidden"])')).toHaveCount(0);
  await footer(confirm, "Continue", true);
  await fits(page, confirm);
  await artifactScreenshot(page, "profile-sign-in-confirm.png");
  await confirm.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(confirm).toBeHidden();
  expect(posts).toEqual([]);
});

test("a Claude sign-in row names its account and Reconnect starts a new sign-in for it", { tag: "@mobile" }, async ({ page }) => {
  const row = page.locator(".cw-credential-row").filter({ hasText: "Personal Claude" });
  await expect(row.locator(".cw-credential-identity strong + span")).toHaveText("Claude");
  await expect(row).toContainText("owner@example.test");
  const menu = await rowMenu(row);
  await expect(menuItems(menu)).toContainText(["Reconnect"]);
  await menuItems(menu).filter({ hasText: "Reconnect" }).click();
  const editor = dialog(page, "Reconnect Personal Claude");
  await expect(editor).toBeVisible();
  await expect(editor).toContainText("Sign in to Claude again.");
  // The same identity at the generation the row showed; nothing to type before Claude's page.
  await expect(editor.locator('input[name="credential_id"]')).toHaveValue("fixture-claude-sign-in");
  await expect(editor.locator('input[name="expected_revocation_generation"]')).toHaveValue("4");
  await expect(editor.locator('input:not([type="hidden"])')).toHaveCount(0);
  await footer(editor, "Continue");
  await fits(page, editor);
});

// Each sign-in state hides the form and its Connect button, so focus moves
// into the view that replaces it instead of falling to the page (#4533).
test("device sign-in moves focus into each view it shows", async ({ page }) => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/settings/credentials/_actions/credentials/oauth/enroll", async (route) => {
    await gate;
    await route.fulfill({ status: 200, headers: { "content-type": "text/event-stream" },
      body: `event: failed\ndata: ${JSON.stringify({ message: "Synthetic sign-in refusal.", uncertain: false })}\n\n` });
  });
  await action(page, "Reconnect Work Codex").click();
  const reconnect = dialog(page, "Reconnect Work Codex");
  const confirm = reconnect.getByRole("checkbox");
  await confirm.check();
  await action(reconnect, "Reconnect Codex").focus();
  await page.keyboard.press("Enter");
  const view = reconnect.locator(".cw-device-enrollment");
  await expect(view).toContainText("Requesting a sign-in code…");
  await expect(view).toBeFocused();
  release();
  const again = action(reconnect, "Try again");
  await expect(again).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(confirm).toBeFocused();
});

// Settings sections are drawn with space and type, never a box (#6350): no
// border, fill or radius around a section, its actions or a row's status.
// Separators stay: a hairline divides each section's header from its content.
// A dialog keeps its box and everything in it, because the box is the dialog.
const boxless = async (owner: Locator) => {
  const boxes = await owner.evaluateAll((nodes) => nodes.map((node) => {
    const style = getComputedStyle(node);
    return {
      text: node.textContent?.trim().slice(0, 40),
      border: ["Top", "Right", "Bottom", "Left"].some((side) => parseFloat(style.getPropertyValue(`border-${side.toLowerCase()}-width`)) > 0 && !(node.matches(".cw-row-list") && (side === "Top" || side === "Bottom"))),
      fill: style.backgroundColor !== "rgba(0, 0, 0, 0)",
      radius: parseFloat(style.borderTopLeftRadius) > 0,
    };
  }));
  expect(boxes.filter((box) => box.border || box.fill || box.radius)).toEqual([]);
  return boxes.length;
};

test("credentials sections, their actions and row statuses draw no box", { tag: "@mobile" }, async ({ page }) => {
  const content = page.locator(".cw-settings-content");
  expect(await boxless(content.locator(":scope > .cw-section"))).toBe(3);
  expect(await boxless(content.locator(".cw-section > .cw-row-list"))).toBe(2);
  expect(await boxless(content.locator(".cw-text-action"))).toBe(5);
  expect(await boxless(content.locator(".cw-credential-status:not(dialog *)"))).toBeGreaterThan(0);
  const rules = await content.locator(":scope > .cw-section > .cw-section-header").evaluateAll((nodes) =>
    nodes.map((node) => parseFloat(getComputedStyle(node).borderBottomWidth)));
  expect(rules).toEqual([1, 1, 1]);
  await expect(content.locator(".cw-card")).toHaveCount(0);
  await fits(page, content);
});

test("an empty credentials page keeps both add actions and says what to do", async ({ page }) => {
  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/settings-credentials-empty.html`);
  const credentials = page.getByRole("region", { name: "Credentials", exact: true });
  const profiles = page.getByRole("region", { name: "Profiles", exact: true });
  await expect(credentials).toContainText("No credentials yet. Add a sign-in, API key or SSH key to get started.");
  await expect(profiles).toContainText("No profiles yet. Create a profile from your credentials, then select it for a Sandbox.");
  await expect(action(credentials, "Add credential")).toBeVisible();
  await expect(action(profiles, "Create profile")).toBeVisible();
  expect(await boxless(page.locator(".cw-settings-content > .cw-section"))).toBe(3);
});

test("Add credential renders its providers directly inside the modal with separators and descriptions", { tag: "@mobile" }, async ({ page }) => {
  await page.goto(`${process.env.CODEWIRE_DESIGN_ORIGIN}/reference/fixtures/settings-credentials-add-credential.html`);
  const add = dialog(page, "Add credential");
  await expect(add).toBeVisible();
  await expect(add.locator(".cw-dialog-header [data-dialog-close]")).toHaveCount(1);
  await expect(add.locator(".cw-dialog-actions")).toHaveCount(0);
  const listStyle = await add.locator(".cw-credential-types").evaluate((node) => {
    const s = getComputedStyle(node);
    return {
      topBorder: parseFloat(s.borderTopWidth),
      sideBorder: parseFloat(s.borderLeftWidth) + parseFloat(s.borderRightWidth) + parseFloat(s.borderBottomWidth),
      radius: parseFloat(s.borderTopLeftRadius),
    };
  });
  expect(listStyle.topBorder).toBeGreaterThan(0);
  expect(listStyle.sideBorder).toBe(0);
  expect(listStyle.radius).toBe(0);
  const rows = await add.locator(".cw-credential-choice").evaluateAll((nodes) => nodes.map((node) => {
    const style = getComputedStyle(node);
    return {
      topBorder: parseFloat(style.borderTopWidth) > 0,
      hasDescription: (node.querySelector("div > span")?.textContent?.trim().length ?? 0) > 0,
    };
  }));
  expect(rows).toHaveLength(10);
  expect(rows.map((r) => r.topBorder)).toEqual([false, ...Array(9).fill(true)]);
  expect(rows.every((r) => r.hasDescription)).toBe(true);
  await fits(page, add);
});

test("each credential row vertically centers its icon with its text, status and actions menu", { tag: "@mobile" }, async ({ page }) => {
  const rows = page.locator(".cw-credential-row");
  const count = await rows.count();
  expect(count).toBeGreaterThanOrEqual(6);
  for (let i = 0; i < count; i += 1) {
    const row = rows.nth(i);
    const name = (await row.locator(".cw-credential-identity strong").textContent())?.trim() ?? `row ${i}`;
    const icon = (await row.locator(".cw-credential-identity > svg.cw-icon").boundingBox())!;
    const text = (await row.locator(".cw-credential-identity > div").boundingBox())!;
    const status = (await row.locator(":scope > .cw-credential-status").boundingBox())!;
    const trigger = (await row.locator(":scope > details.cw-menu > summary").boundingBox())!;
    const iconCenter = icon.y + icon.height / 2;
    const textCenter = text.y + text.height / 2;
    const statusCenter = status.y + status.height / 2;
    const triggerCenter = trigger.y + trigger.height / 2;
    expect(Math.abs(iconCenter - textCenter), `${name}: icon vs text`).toBeLessThanOrEqual(1);
    expect(Math.abs(iconCenter - statusCenter), `${name}: icon vs status`).toBeLessThanOrEqual(1);
    expect(Math.abs(iconCenter - triggerCenter), `${name}: icon vs menu`).toBeLessThanOrEqual(1);
  }
});

test("container registry dialog has zero toggles and updates conditional fields automatically", { tag: "@mobile" }, async ({ page }) => {
  await choose(page, "Add registry");
  const reg = dialog(page, "Add container registry");
  await expect(reg).toBeVisible();
  // Zero <details> toggles anywhere in the container registry dialog.
  await expect(reg.locator("details")).toHaveCount(0);

  const preset = reg.getByLabel("Registry", { exact: true });
  const customSection = reg.locator("[data-registry-custom-fields]");
  const hosts = reg.locator("#registry-hosts");
  const tokenEndpoint = reg.locator("#registry-token-endpoint");
  const expiry = reg.locator("#registry-expiry");

  // 1. Default Docker Hub state: custom fields hidden & disabled, expiry visible directly.
  await expect(preset).toHaveValue("docker-hub");
  await expect(preset).toBeFocused();
  await expect(customSection).toBeHidden();
  await expect(hosts).toBeDisabled();
  await expect(tokenEndpoint).toBeDisabled();
  await expect(hosts).not.toHaveAttribute("required", "");
  await expect(reg.getByLabel("Docker Hub username", { exact: true })).toBeVisible();
  await expect(reg.getByLabel("Access token", { exact: true })).toBeVisible();
  await expect(reg).toContainText("Binds registry-1.docker.io and auth.docker.io automatically.");
  await expect(expiry).toBeVisible();
  await fits(page, reg);
  await artifactScreenshot(page, "registry-dialog-docker-hub.png");

  // 2. GHCR state: custom fields stay hidden & disabled, labels and hints adapt to GitHub.
  await preset.selectOption("ghcr");
  await expect(customSection).toBeHidden();
  await expect(hosts).toBeDisabled();
  await expect(tokenEndpoint).toBeDisabled();
  await expect(reg.getByLabel("GitHub username", { exact: true })).toBeVisible();
  await expect(reg.getByLabel("Personal access token", { exact: true })).toBeVisible();
  await expect(reg).toContainText("Binds ghcr.io and its token endpoint automatically.");
  await expect(reg).toContainText("Needs read:packages (and write:packages to push images).");
  await fits(page, reg);
  await artifactScreenshot(page, "registry-dialog-ghcr.png");

  // 3. Custom private registry state: custom fields automatically appear, hosts required.
  await preset.selectOption("custom");
  await expect(customSection).toBeVisible();
  await expect(hosts).toBeEnabled();
  await expect(hosts).toHaveAttribute("required", "");
  await expect(tokenEndpoint).toBeEnabled();
  await expect(tokenEndpoint).not.toHaveAttribute("required", "");
  await expect(reg.getByLabel("Username", { exact: true })).toBeVisible();
  await expect(reg.getByLabel("Password or access token", { exact: true })).toBeVisible();
  await expect(reg).toContainText("Enter your private registry hostname(s) and optional Bearer token endpoint.");
  await fits(page, reg);
  await artifactScreenshot(page, "registry-dialog-custom.png");

  // 4. Switching back from Custom to Docker Hub disables hidden custom fields
  // so stale custom values are never submitted or validated.
  await hosts.fill("registry.example.com");
  await tokenEndpoint.fill("https://auth.example.com/token");
  await reg.locator("#registry-name").fill("my-docker-hub");
  await reg.locator("#registry-username").fill("octocat");
  await reg.locator("#registry-password").fill("synthetic-token-value");
  await preset.selectOption("docker-hub");
  await expect(customSection).toBeHidden();
  await expect(hosts).toBeDisabled();
  await expect(tokenEndpoint).toBeDisabled();
  await expect(hosts).not.toHaveAttribute("required", "");
  const submitted = await reg.locator("#add-registry-form").evaluate((form: HTMLFormElement) => ({
    valid: form.checkValidity(),
    keys: Array.from(new FormData(form).keys()),
  }));
  expect(submitted.valid).toBe(true);
  expect(submitted.keys).not.toContain("registry_hosts");
  expect(submitted.keys).not.toContain("token_endpoint");
});

test.describe("container registry dialog without JavaScript", () => {
  test.use({ javaScriptEnabled: false });

  test("keeps custom fields accessible and has zero toggles without JavaScript", async ({ page }) => {
    const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
    test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
    await page.goto(`${origin}/reference/fixtures/settings-credentials.html`);
    const reg = page.locator("#add-registry");
    await expect(reg.locator("details")).toHaveCount(0);
    await expect(reg.locator("[data-registry-custom-fields]")).not.toHaveAttribute("hidden", "");
    await expect(reg.locator("#registry-hosts")).toBeEnabled();
    await expect(reg.locator("#registry-hosts")).not.toHaveAttribute("required", "");
    await expect(reg.locator("#registry-token-endpoint")).toBeEnabled();
    await expect(reg.locator("#registry-expiry")).toHaveAttribute("type", "datetime-local");
  });
});

test("host-bound token dialog has zero toggles and switches header/basic fields cleanly", { tag: "@mobile" }, async ({ page }) => {
  await choose(page, "Add token");
  const bound = dialog(page, "Add proxy-injected token");
  await expect(bound).toBeVisible();
  await expect(bound.locator("details")).toHaveCount(0);

  const presentation = bound.getByLabel("Sent as", { exact: true });
  const headerFields = bound.locator("[data-bound-header-fields]");
  const basicFields = bound.locator("[data-bound-basic-fields]");
  const nameInput = bound.locator("#bound-name");
  const hostsInput = bound.locator("#bound-hosts");
  const headersInput = bound.locator("#bound-headers");
  const schemeInput = bound.locator("#bound-scheme");
  const envVarInput = bound.locator("#bound-env-var");
  const prefixInput = bound.locator("#bound-prefix");
  const usernameInput = bound.locator("#bound-username");
  const tokenInput = bound.locator("#bound-token");
  const preview = bound.locator("[data-bound-preview]");

  // 1. Default header mode: name focused, header inputs visible/enabled, basic hidden/disabled.
  await expect(presentation).toHaveValue("header");
  await expect(nameInput).toBeFocused();
  await expect(bound.getByLabel("Allowed hosts", { exact: true })).toBeVisible();
  await expect(headerFields).toBeVisible();
  await expect(basicFields).toBeHidden();
  await expect(headersInput).toBeEnabled();
  await expect(usernameInput).toBeDisabled();

  // Typing name, hosts, scheme, env var updates placeholder and live preview.
  await nameInput.fill("forgejo-api");
  await expect(envVarInput).toHaveAttribute("placeholder", "e.g. FORGEJO_API");
  await hostsInput.fill("git.example.com");
  await schemeInput.fill("token");
  await envVarInput.fill("FORGEJO_API");
  await prefixInput.fill("fj_");
  await tokenInput.fill("synthetic-bound-token");
  await expect(preview).toContainText("$FORGEJO_API");
  await expect(preview).toContainText("fj_cwp1_...");
  await expect(preview).toContainText("git.example.com");
  await expect(preview).toContainText("Authorization: token");
  const [hostsLabelBox, previewBox] = await Promise.all([
    bound.locator('label[for="bound-hosts"]').boundingBox(),
    preview.boundingBox(),
  ]);
  expect(hostsLabelBox && previewBox).toBeTruthy();
  expect(Math.abs(previewBox!.x - hostsLabelBox!.x)).toBeLessThanOrEqual(1);
  await fits(page, bound);
  await artifactScreenshot(page, "bound-dialog-header.png");

  // 2. Switching to basic hides/disables header inputs and omits them from FormData.
  await presentation.selectOption("basic");
  await expect(headerFields).toBeHidden();
  await expect(basicFields).toBeVisible();
  await expect(headersInput).toBeDisabled();
  await expect(envVarInput).toBeDisabled();
  await expect(usernameInput).toBeEnabled();
  await usernameInput.fill("forge-bot");
  await expect(preview).toContainText("Authorization: Basic (forge-bot)");
  await expect(preview).toContainText("git.example.com");
  const basicForm = await bound.locator("#add-bound-form").evaluate((form: HTMLFormElement) => ({
    valid: form.checkValidity(),
    keys: Array.from(new FormData(form).keys()),
  }));
  expect(basicForm.valid).toBe(true);
  expect(basicForm.keys).toContain("username");
  expect(basicForm.keys).not.toContain("headers");
  expect(basicForm.keys).not.toContain("scheme");
  expect(basicForm.keys).not.toContain("env_var");
  expect(basicForm.keys).not.toContain("prefix");
  await fits(page, bound);
  await artifactScreenshot(page, "bound-dialog-basic.png");

  // 3. Switching back to header disables username so it is omitted from FormData.
  await presentation.selectOption("header");
  await expect(usernameInput).toBeDisabled();
  const headerForm = await bound.locator("#add-bound-form").evaluate((form: HTMLFormElement) => ({
    valid: form.checkValidity(),
    keys: Array.from(new FormData(form).keys()),
  }));
  expect(headerForm.valid).toBe(true);
  expect(headerForm.keys).not.toContain("username");
  expect(headerForm.keys).toContain("env_var");
});

test("host-bound rows offer Edit and Rotate token and profiles expose registry and host-bound checkboxes", { tag: "@mobile" }, async ({ page }) => {
  const apiRow = page.locator(".cw-credential-row").filter({ has: page.locator('summary[aria-label="Actions for Forgejo API"]') });
  await expect(apiRow).toContainText("Proxy-injected token");
  await expect(apiRow).toContainText("$FORGEJO_API · Authorization: token · git.example.com");

  // Edit dialog opens pre-populated with non-secret metadata and optional token rotation.
  const editMenu = await rowMenu(apiRow);
  await action(editMenu, "Edit").click();
  const boundEdit = dialog(page, "Edit Forgejo API");
  await expect(boundEdit).toBeVisible();
  await expect(boundEdit.locator("#credential-fixture-bound-api-edit-name")).toHaveValue("Forgejo API");
  await expect(boundEdit.locator("#credential-fixture-bound-api-edit-presentation")).toHaveValue("header");
  await expect(boundEdit.locator("#credential-fixture-bound-api-edit-hosts")).toHaveValue("git.example.com");
  await expect(boundEdit.locator("#credential-fixture-bound-api-edit-headers")).toHaveValue("Authorization");
  await expect(boundEdit.locator("#credential-fixture-bound-api-edit-scheme")).toHaveValue("token");
  await expect(boundEdit.locator("#credential-fixture-bound-api-edit-env-var")).toHaveValue("FORGEJO_API");
  const editToken = boundEdit.locator("#credential-fixture-bound-api-edit-token");
  await expect(editToken).toHaveValue("");
  await expect(editToken).not.toHaveAttribute("required", "");

  await boundEdit.locator("#credential-fixture-bound-api-edit-scheme").fill("Bearer");
  await expect(boundEdit.locator("[data-bound-preview]")).toContainText("Authorization: Bearer");
  const editFormState = await boundEdit.locator("#credential-fixture-bound-api-edit-form").evaluate((form: HTMLFormElement) => ({
    valid: form.checkValidity(),
    action: form.getAttribute("action"),
    entries: Array.from(new FormData(form).entries()),
  }));
  expect(editFormState.valid).toBe(true);
  expect(editFormState.action).toBe("/settings/credentials/_actions/credentials/bound/edit");
  expect(editFormState.entries).toContainEqual(["credential_id", "fixture-bound-api"]);
  expect(editFormState.entries).toContainEqual(["expected_revocation_generation", "1"]);
  expect(editFormState.entries).toContainEqual(["scheme", "Bearer"]);
  expect(editFormState.entries).toContainEqual(["token", ""]);
  await fits(page, boundEdit);
  await action(boundEdit, "Close").click();
  await discard(page);
  await expect(boundEdit).toBeHidden();
  if (await editMenu.getAttribute("open") !== null) {
    await editMenu.locator(":scope > summary").click();
  }

  // Basic-mode bound credential opens Edit with basic fields active and header fields disabled.
  const gitRow = page.locator(".cw-credential-row").filter({ has: page.locator('summary[aria-label="Actions for Forgejo Git"]') });
  const gitMenu = await rowMenu(gitRow);
  await action(gitMenu, "Edit").click();
  const gitEdit = dialog(page, "Edit Forgejo Git");
  await expect(gitEdit).toBeVisible();
  await expect(gitEdit.locator("#credential-fixture-bound-git-edit-presentation")).toHaveValue("basic");
  await expect(gitEdit.locator("[data-bound-header-fields]")).toBeHidden();
  await expect(gitEdit.locator("[data-bound-basic-fields]")).toBeVisible();
  await expect(gitEdit.locator("#credential-fixture-bound-git-edit-username")).toHaveValue("forge-bot");
  await fits(page, gitEdit);
  await action(gitEdit, "Close").click();
  if (await gitMenu.getAttribute("open") !== null) {
    await gitMenu.locator(":scope > summary").click();
  }

  const menu = await rowMenu(apiRow);
  await action(menu, "Rotate token").click();
  const rotate = dialog(page, "Rotate Forgejo API");
  await expect(rotate).toBeVisible();
  await expect(rotate.getByLabel("Replacement token", { exact: true })).toHaveAttribute("maxlength", "8192");
  await fits(page, rotate);
  await action(rotate, "Close").click();

  const profileRow = page.locator(".cw-profile-row").filter({ has: page.locator('summary[aria-label="Actions for work"]') });
  await expect(profileRow).toContainText("Proxy-injected token: Forgejo API");
  const profileMenu = await rowMenu(profileRow);
  await action(profileMenu, "Edit credentials").click();
  const edit = dialog(page, "Edit work");
  await expect(edit).toBeVisible();
  const ghcrBox = edit.locator('input[type="checkbox"][name="registry"][value="fixture-ghcr"]');
  const apiBox = edit.locator('input[type="checkbox"][name="bound_token"][value="fixture-bound-api"]');
  const gitBox = edit.locator('input[type="checkbox"][name="bound_token"][value="fixture-bound-git"]');
  await expect(ghcrBox).toBeChecked();
  await expect(apiBox).toBeChecked();
  await expect(gitBox).not.toBeChecked();
  await gitBox.check();
  const formEntries = await edit.locator("#profile-fixture-profile-edit-form").evaluate((form: HTMLFormElement) => Array.from(new FormData(form).entries()));
  expect(formEntries).toContainEqual(["registries_present", "1"]);
  expect(formEntries).toContainEqual(["bound_tokens_present", "1"]);
  expect(formEntries).toContainEqual(["registry", "fixture-ghcr"]);
  expect(formEntries).toContainEqual(["bound_token", "fixture-bound-api"]);
  expect(formEntries).toContainEqual(["bound_token", "fixture-bound-git"]);
  await fits(page, edit);
});

test.describe("host-bound token dialog without JavaScript", () => {
  test.use({ javaScriptEnabled: false });

  test("keeps header and basic fields accessible and has zero toggles without JavaScript", async ({ page }) => {
    const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
    test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for fixture checks");
    await page.goto(`${origin}/reference/fixtures/settings-credentials.html`);
    const bound = page.locator("#add-bound");
    await expect(bound.locator("details")).toHaveCount(0);
    await expect(bound.locator("[data-bound-header-fields]")).not.toHaveAttribute("hidden", "");
    await expect(bound.locator("[data-bound-basic-fields]")).not.toHaveAttribute("hidden", "");
    await expect(bound.locator("#bound-headers")).toBeEnabled();
    await expect(bound.locator("#bound-env-var")).toBeEnabled();
    await expect(bound.locator("#bound-username")).toBeEnabled();
    await expect(bound.locator("#bound-expiry")).toHaveAttribute("type", "datetime-local");
  });
});
