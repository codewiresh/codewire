import { artifactScreenshot, expect, test } from "./helpers/fixture-test";

// The Create sheet slides in; with motion a help trigger can move out from under
// the pointer, hover-hide its popover, and let Escape close the sheet instead.
// Reduced motion removes that race; a rarer one under heavy load remains.
test.use({ storageState: { cookies: [], origins: [] }, contextOptions: { reducedMotion: "reduce" } });

test("Create resource help stays readable without editing or closing the form", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/create-sandbox.html`);

  const rows = await page.locator(".cw-create-resources > .cw-field").evaluateAll((fields) =>
    fields.map((field) => Math.round(field.getBoundingClientRect().top)));
  expect(rows).toHaveLength(7);
  if ((page.viewportSize()?.width || 0) > 672) {
    expect(new Set(rows.slice(0, 4)).size).toBe(1);
    expect(new Set(rows.slice(4)).size).toBe(1);
    expect(rows[4]).toBeGreaterThan(rows[0]);
  } else {
    expect(rows[0]).toBe(rows[1]);
    expect(rows[2]).toBe(rows[3]);
    expect(rows[4]).toBe(rows[5]);
    expect(rows[2]).toBeGreaterThan(rows[0]);
    expect(rows[4]).toBeGreaterThan(rows[2]);
    expect(rows[6]).toBeGreaterThan(rows[4]);
  }

  const cpu = page.getByRole("button", { name: "About CPU" });
  const help = page.locator("#fixture-cpu-help");
  if ((page.viewportSize()?.width || 0) > 672) await cpu.hover();
  else await cpu.tap();
  await expect(help).toBeVisible();
  await expect(help).not.toBeEmpty();
  const bounds = await help.boundingBox();
  expect(bounds).not.toBeNull();
  expect(bounds!.x).toBeGreaterThanOrEqual(0);
  expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(page.viewportSize()!.width);
  expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(page.viewportSize()!.height);
  await artifactScreenshot(page, "create-resource-help.png");

  await page.keyboard.press("Escape");
  await expect(help).not.toBeVisible();
  await expect(page.locator("[data-drawer]")).toBeVisible();
  await expect(page.locator("[data-create-draft-status]")).toHaveText("");
  expect(await page.evaluate(() => Object.keys(sessionStorage).filter((key) => key.startsWith("codewire.create-selections.v1:")).length)).toBe(0);

  // Keyboard users reach the first resource help from the field before it.
  await page.getByRole("textbox", { name: "Name", exact: true }).focus();
  await page.keyboard.press("Tab");
  await expect(cpu).toBeFocused();
  await expect(help).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(help).not.toBeVisible();
  await expect(page.locator("[data-drawer]")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

for (const fixture of ["create-sandbox.html", "edit-sandbox-sources.html"]) {
  test(`${fixture} keeps source detail behind accessible help`, { tag: "@mobile" }, async ({ page }) => {
    const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
    test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
    await page.goto(`${origin}/reference/fixtures/${fixture}`);

    const secretHelp = page.getByRole("button", { name: "About application secrets" });
    const triggerStyle = await secretHelp.evaluate((button) => {
      const style = getComputedStyle(button);
      return { width: button.getBoundingClientRect().width, border: style.borderTopWidth };
    });
    expect(triggerStyle.width).toBeGreaterThanOrEqual(24);
    expect(parseFloat(triggerStyle.border)).toBeGreaterThan(0);
    await secretHelp.click();
    await expect(page.locator("[id$='-secrets-help']")).toBeVisible();
    await expect(page.locator("[id$='-secrets-help']")).toContainText("Sandbox processes and root can read them");
    await page.keyboard.press("Escape");
    await expect(page.locator("[id$='-secrets-help']")).not.toBeVisible();

    await page.getByRole("button", { name: "About provider credentials" }).click();
    await expect(page.locator("[id$='-credentials-help']")).toContainText("Private keys and tokens stay outside the Sandbox");
    // The one documented direct-delivery exception is disclosed where it applies.
    await expect(page.locator("[id$='-credentials-help']")).toContainText("except a personal Codex ChatGPT sign-in, which Codex receives inside the Sandbox");
    await expect(page.getByRole("link", { name: "Manage personal secrets" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Manage organization secrets" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Manage secret projects" })).toBeVisible();
    await page.keyboard.press("Escape");
    await artifactScreenshot(page.locator(".cw-create-panel").filter({ has: page.getByRole("heading", { name: "Application secrets", exact: true }) }), `${fixture}-secret-panel.png`);
  });
}

test("source help without a trigger id stays open while its container scrolls", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/create-sandbox.html`);

  const trigger = page.getByRole("button", { name: "About application secrets" });
  await expect(trigger).not.toHaveAttribute("id");
  await trigger.click();
  const help = page.locator("#environment-create-secrets-help");
  await expect(help).toBeVisible();
  // Focusing or scrolling to a trigger scrolls the drawer; the open help must
  // follow its trigger rather than close.
  await page.locator(".cw-drawer-body").evaluate((body) => body.dispatchEvent(new Event("scroll")));
  await expect(help).toBeVisible();
  await expect(help).not.toHaveAttribute("data-field-help-trigger");
});

test("locked Create Sandbox renders only the lock icon and explanation with zero form fields", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");

  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("response", (response) => {
    if (response.status() >= 400) {
      errors.push(`${response.status()} ${new URL(response.url()).pathname}`);
    }
  });

  await page.goto(`${origin}/reference/fixtures/create-sandbox-locked.html`);
  const favicon = await page.request.get(`${origin}/favicon.ico`);
  expect(favicon.status()).toBe(200);

  const card = page.locator("#environment-create-card");
  await expect(card).toBeVisible();
  await expect(card.getByRole("heading", { level: 2, name: "Create Machine", exact: true })).toBeVisible();

  const locked = card.locator(".cw-create-locked");
  await expect(locked).toBeVisible();
  const lockIcon = locked.locator(".cw-create-locked-icon svg");
  await expect(lockIcon).toBeVisible();
  await expect(lockIcon.locator("use")).toHaveAttribute("href", /#icon-lock$/);
  const iconBox = (await lockIcon.boundingBox())!;
  expect(iconBox.width).toBeGreaterThanOrEqual(40);
  expect(iconBox.height).toBeGreaterThanOrEqual(40);

  await expect(locked.getByRole("heading", { level: 3, name: "Account locked while waiting for activation", exact: true })).toBeVisible();
  await expect(locked.locator(".cw-create-locked-copy")).toContainText("We’ll email you as soon as your account is activated so you can access the cloud.");
  await expect(locked.locator(".cw-create-locked-hint")).toContainText("While you wait, install the CLI and create free local sandboxes.");
  await expect(locked.getByRole("link", { name: "install the CLI", exact: true })).toHaveAttribute("href", "/docs/install");

  // Zero form fields, zero create form, zero submit/create controls.
  await expect(card.locator("form, [data-environment-form], input, select, textarea, fieldset")).toHaveCount(0);
  await expect(card.locator("button")).toHaveCount(0);
  await expect(page.locator("template")).toHaveCount(0);

  // Clean geometry at both desktop and mobile viewports.
  const viewport = page.viewportSize()!;
  const cardBox = (await card.boundingBox())!;
  expect(cardBox.x).toBeGreaterThanOrEqual(0);
  expect(cardBox.y).toBeGreaterThanOrEqual(0);
  expect(cardBox.x + cardBox.width).toBeLessThanOrEqual(viewport.width + 1);
  expect(cardBox.y + cardBox.height).toBeLessThanOrEqual(viewport.height + 1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);

  await artifactScreenshot(page, "create-sandbox-locked.png");
  expect(errors).toEqual([]);
});

test("create sandbox plan gate renders inline 4-card picker for owners/admins with PAYG dialog and zero skip controls", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");

  const errors: string[] = [];
  page.on("pageerror", (err) => errors.push(err.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push(msg.text());
  });
  page.on("response", (response) => {
    if (response.status() >= 400) {
      errors.push(`${response.status()} ${new URL(response.url()).pathname}`);
    }
  });

  await page.goto(`${origin}/reference/fixtures/create-sandbox-plan-gate.html`);

  const card = page.locator("#environment-create-card");
  await expect(card).toBeVisible();
  await expect(card).toHaveAttribute("data-plan-gate", "none");
  await expect(card.getByRole("heading", { level: 2, name: "Choose a plan", exact: true })).toBeVisible();
  await expect(card.locator(".cw-onboarding-plan")).toHaveCount(4);
  await expect(card.getByRole("button", { name: /skip/i })).toHaveCount(0);
  await expect(card.getByRole("link", { name: /Create on an enrolled host/ })).toBeVisible();

  const viewport = page.viewportSize()!;
  const cardBox = (await card.boundingBox())!;
  expect(cardBox.x).toBeGreaterThanOrEqual(0);
  expect(cardBox.x + cardBox.width).toBeLessThanOrEqual(viewport.width + 1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);

  // Clicking Choose PAYG opens the in-page Stripe card dialog without any Skip button.
  await card.getByRole("button", { name: "Choose PAYG", exact: true }).click();
  const dialog = page.locator("#payg-card-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: /skip/i })).toHaveCount(0);
  await expect(dialog.locator("[data-card-submit]")).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toBeHidden();

  expect(errors).toEqual([]);
});

test("create sandbox plan gate renders read-only lock notice for non-admin members with zero Stripe controls", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");

  const errors: string[] = [];
  page.on("pageerror", (err) => errors.push(err.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push(msg.text());
  });

  await page.goto(`${origin}/reference/fixtures/create-sandbox-plan-gate-member.html`);

  const card = page.locator("#environment-create-card");
  await expect(card).toBeVisible();
  await expect(card).toHaveAttribute("data-plan-gate", "none");
  const locked = card.locator(".cw-create-locked");
  await expect(locked).toBeVisible();
  await expect(locked.getByRole("heading", { level: 3, name: "Plan required for cloud sandboxes", exact: true })).toBeVisible();
  await expect(locked.locator(".cw-create-locked-copy")).toContainText("Ask an organization owner or admin to choose a plan on Billing");
  await expect(card.locator("form, [data-environment-form], [data-card-setup], input, select, textarea, button")).toHaveCount(0);

  const viewport = page.viewportSize()!;
  const cardBox = (await card.boundingBox())!;
  expect(cardBox.x).toBeGreaterThanOrEqual(0);
  expect(cardBox.x + cardBox.width).toBeLessThanOrEqual(viewport.width + 1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(errors).toEqual([]);
});

test("workspace image choices open as a listbox, filter, and pick by keyboard or pointer", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/create-sandbox.html`);
  const image = page.getByRole("combobox", { name: "Workspace image", exact: true });
  const choices = page.getByRole("listbox", { name: "Suggested images", exact: true });
  // The native datalist popup is replaced; the datalist stays the source of choices.
  await expect(image).not.toHaveAttribute("list");
  await expect(image).toHaveAttribute("aria-expanded", "false");
  await image.click();
  await expect(choices).toBeVisible();
  await expect(choices.getByRole("option")).toHaveCount(3);
  await expect(choices.getByRole("option").first()).toContainText("Codewire workspace");
  await expect(choices.getByRole("option").first()).toContainText("Official");
  await artifactScreenshot(page, "image-combobox.png");

  // Clearing or typing an exact choice leaves nothing to suggest.
  await image.fill("");
  await expect(choices).toBeHidden();
  await image.fill("ghcr.io/example/node-22:1.4.0");
  await expect(choices).toBeHidden();
  await image.fill("python");
  await expect(choices.getByRole("option")).toHaveText([/Python 3\.13/]);
  await image.press("ArrowDown");
  await expect(image).toHaveAttribute("aria-activedescendant", "fixture-image-choices-0");
  await expect(choices.getByRole("option").first()).toHaveAttribute("aria-selected", "true");
  await image.press("Enter");
  await expect(image).toHaveValue("docker.io/library/python:3.13-slim");
  await expect(choices).toBeHidden();
  await expect(image).toBeFocused();

  // Escape closes only the list; the Create sheet stays open.
  await image.press("ArrowDown");
  await expect(choices).toBeVisible();
  await image.press("Escape");
  await expect(choices).toBeHidden();
  await expect(page.getByRole("heading", { name: "Create Machine", exact: true })).toBeVisible();

  await image.click();
  await choices.getByRole("option").filter({ hasText: "Node 22" }).click();
  await expect(image).toHaveValue("ghcr.io/example/node-22:1.4.0");
  await expect(image).toBeFocused();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false });

  test("workspace image keeps the native datalist", async ({ page }) => {
    const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
    test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
    await page.goto(`${origin}/reference/fixtures/create-sandbox.html`);
    await expect(page.locator("#fixture-image")).toHaveAttribute("list", "workspace-image-options");
    await expect(page.locator("#workspace-image-options option")).toHaveCount(3);
  });
});

test("Create Sandbox preview restores manual settings when a preset is cleared", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/sandbox-preview.html#sandbox`);
  const modal = page.getByRole("dialog", { name: "Create Machine", exact: true });
  await expect(modal).toBeInViewport();
  await expect(modal.getByRole("textbox", { name: "Name", exact: true })).toHaveValue(/^[a-z]+-[a-z]+$/);
  const preset = modal.getByLabel("Preset", { exact: true });
  const cpu = modal.getByLabel("CPU", { exact: true });
  await cpu.selectOption("4000");
  await preset.selectOption("team-web");
  await expect(modal.locator("[data-sandbox-preset-summary]")).toContainText("16 GiB RAM");
  await expect(cpu).toBeHidden();
  await preset.selectOption("");
  await expect(cpu).toHaveValue("4000");

  const network = modal.getByRole("button", { name: /^Network policy/ });
  await network.click();
  await expect(page.getByRole("heading", { name: "Network policy", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Create Machine", exact: true })).toBeHidden();
  await page.getByRole("radio", { name: "locked", exact: true }).check();
  await page.getByRole("button", { name: "Back to Sandbox settings" }).click();
  await expect(network).toContainText("locked");
});

test("Sandbox workspace preview edits ports, network policy, and credential sources together", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/edit-sandbox-sources-preview.html`);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const editor = page.getByRole("dialog", { name: "Edit Machine", exact: true });
  await expect(editor).toBeInViewport();
  await editor.getByLabel("Internal port", { exact: true }).fill("8080");
  await editor.getByRole("button", { name: /^Network policy/ }).click();
  await page.getByRole("radio", { name: "review-only", exact: true }).check();
  await page.getByRole("button", { name: "Back to Sandbox settings" }).click();
  await editor.getByLabel("Include organization secrets", { exact: true }).check();
  const save = editor.getByRole("button", { name: "Save changes", exact: true });
  await expect(save).toBeDisabled();
  await editor.getByLabel("I confirm the restart", { exact: true }).check();
  await save.click();
  await expect(page.getByText("Sandbox settings saved in this preview.")).toBeVisible();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(editor.getByLabel("Internal port", { exact: true })).toHaveValue("8080");
  await expect(editor.getByRole("button", { name: /^Network policy/ })).toContainText("review-only");
  await expect(editor.getByLabel("Include organization secrets", { exact: true })).toBeChecked();
});

test("Create section headings read like field labels in dark and light mode", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  const textStyle = (locator: ReturnType<typeof page.locator>) => locator.evaluate((node) => {
    const style = getComputedStyle(node);
    return `${style.color} ${style.fontSize} ${style.fontWeight}`;
  });
  await page.goto(`${origin}/reference/fixtures/create-sandbox.html`);
  const card = page.locator("#environment-create-card");
  await expect(card).toBeVisible();
  expect(await card.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
  for (const theme of ["dark", "light"] as const) {
    await page.evaluate((mode) => document.documentElement.setAttribute("data-theme", mode), theme);
    const label = await textStyle(card.locator('label[for="environment-name"]'));
    for (const heading of ["#create-resources-title", "#create-repositories-title"]) {
      expect(await textStyle(card.locator(heading)), `${heading} in ${theme} mode`).toBe(label);
    }
  }
});

test("field help ignores synthetic hover under a stationary click point", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/create-sandbox.html`);

  const trigger = page.locator("#fixture-ttl-help-trigger");
  const help = page.locator("#fixture-ttl-help");
  const box = (await trigger.boundingBox())!;
  const x = box.x + box.width / 2;
  const y = box.y + box.height / 2;

  // Simulate a screen swap that places a help trigger directly beneath the
  // cursor that just clicked a section button, without any pointer movement.
  await trigger.evaluate((node, coords) => {
    node.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, pointerType: "mouse", clientX: coords.x, clientY: coords.y }));
    node.dispatchEvent(new PointerEvent("pointerover", { bubbles: true, pointerType: "mouse", clientX: coords.x, clientY: coords.y }));
  }, { x, y });
  await expect(help).toBeHidden();

  // Moving the pointer to a distinct position re-enables hover help as usual.
  if ((page.viewportSize()?.width || 0) > 672) {
    await page.mouse.move(Math.max(1, x - 20), Math.max(1, y - 20));
    await trigger.hover();
    await expect(help).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(help).toBeHidden();
  }
});

test("Escape closes untouched Create Machine directly and unwinds nested popovers/menus/subscreens first", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/create-sandbox-repository-picker.html`);

  const drawer = page.locator("[data-drawer]");
  await expect(drawer).toBeVisible();
  // Display-only radios (start_from, profile_choice, etc.) must not mark an
  // untouched Create Machine form dirty: Escape closes it without a discard prompt.
  await page.keyboard.press("Escape");
  await expect(page.locator("dialog.cw-discard-dialog[open]")).toHaveCount(0);
  await expect(drawer).toBeHidden();

  // Reopen Create Machine, drill into Credentials & secrets, open a nested
  // help popover and nested cw-menu: Escape unwinds popover -> menu -> subscreen -> drawer.
  await page.getByRole("link", { name: "Create Machine", exact: true }).click();
  await expect(drawer).toBeVisible();
  await drawer.locator('[data-sandbox-open="sources"]').click();
  await expect(drawer.locator('[data-sandbox-detail="sources"]')).toBeVisible();

  await drawer.getByRole("button", { name: "About application secrets" }).click();
  const help = drawer.locator("#environment-create-secrets-help");
  await expect(help).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(help).toBeHidden();
  await expect(drawer.locator('[data-sandbox-detail="sources"]')).toBeVisible();

  // Mirror production's Manage secrets <details class="cw-menu"> inside Credentials & secrets.
  await drawer.locator('[data-sandbox-detail="sources"]').evaluate((section) => {
    const details = document.createElement("details");
    details.className = "cw-menu";
    details.setAttribute("open", "");
    const summary = document.createElement("summary");
    summary.textContent = "Manage secrets";
    details.append(summary);
    section.append(details);
    summary.focus();
  });
  const manageSecrets = drawer.locator('[data-sandbox-detail="sources"] details.cw-menu');
  await expect(manageSecrets).toHaveAttribute("open", "");

  await page.keyboard.press("Escape");
  await expect(manageSecrets).not.toHaveAttribute("open", "");
  await expect(drawer.locator('[data-sandbox-detail="sources"]')).toBeVisible();
  await expect(drawer).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(drawer.locator('[data-sandbox-detail="sources"]')).toBeHidden();
  await expect(drawer).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
});

test("Escape closes nested menus inside native modal dialogs before closing the dialog", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system with CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/edit-sandbox-sources-preview.html`);

  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Edit Machine", exact: true });
  await expect(dialog).toBeVisible();

  await dialog.evaluate((el) => {
    const details = document.createElement("details");
    details.className = "cw-menu";
    details.setAttribute("open", "");
    const summary = document.createElement("summary");
    summary.textContent = "Manage secrets";
    details.append(summary);
    el.append(details);
    summary.focus();
  });
  const manageSecrets = dialog.locator("details.cw-menu");
  await expect(manageSecrets).toHaveAttribute("open", "");

  // 1st Escape: closes nested menu only; dialog stays open.
  await page.keyboard.press("Escape");
  await expect(manageSecrets).not.toHaveAttribute("open", "");
  await expect(dialog).toBeVisible();

  // 2nd Escape: closes the native modal dialog.
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
});
