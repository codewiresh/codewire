import { artifactScreenshot, checkReadinessNow, expect, pauseClock, test, type Locator, type Page } from "./helpers/fixture-test";

// Synthetic private-controller proof, not managed auth/daemon qualification.
test.use({ storageState: { cookies: [], origins: [] }, screenshot: "off", trace: "off" });
const environment = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const requestId = "0123456789abcdef0123456789abcdef";
const operationId = "fedcba9876543210fedcba9876543210";
const storageKey = `codewire.resize.v1:account-a:fixture-org:${environment}`;
const desired = { cpuMillicores: 2000, memoryMib: 4096, diskGib: 20 };

async function transport(page: Page) {
  const state = { plans: 0, applies: 0, observations: 0, lost: false, restart: false, foreign: false,
    oversized: false, operationState: "applying", observationUnavailable: false,
    // undefined answers like a server from before setupRunning existed.
    setupRunning: false as boolean | undefined,
    planRefusal: null as Record<string, unknown> | null, planGate: Promise.resolve(), applyGate: Promise.resolve() };
  // Only the opted-in readiness request is answered.
  await page.route("**/_fragments/terminal-readiness?fields=mesh", (route) => route.fulfill({ json: {
    environmentId: environment, running: true, setupComplete: state.setupRunning !== true,
    ...(state.setupRunning === undefined ? {} : { setupRunning: state.setupRunning }),
    detail: { state: "running", desiredState: "started", tone: "success", lastEvent: "just now",
      resources: "1 vCPU · 2 GiB · 10 GiB", cpuMillicores: 1000, memoryMib: 2048, diskGib: 10,
      startEligible: false, stopEligible: true, deleteEligible: true, deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: false },
  } }));
  await page.route("**/_actions/resize/plan", async (route) => {
    state.plans += 1;
    const form = new URLSearchParams(route.request().postData() || "");
    expect([...form.keys()].sort()).toEqual(["_csrf", "account_id", "cpu_millicores", "disk_gb", "memory_mb"]);
    expect(form.get("account_id")).toBe("account-a");
    await state.planGate;
    if (state.planRefusal) { await route.fulfill({ status: 409, json: state.planRefusal }); return; }
    await route.fulfill({ json: { accountId: state.foreign ? "account-b" : "account-a", environmentId: environment,
      requestId, previousResources: { cpuMillicores: 1000, memoryMib: 2048, diskGib: 10 }, desiredResources: desired,
      mode: state.restart ? "restart" : "in-place", restartRequired: state.restart,
      sessionsWillTerminate: state.restart, activeSessionCount: state.restart ? 2 : 0,
      ...(state.oversized ? { privateReason: "x".repeat(3000) } : {}),
    } });
  });
  await page.route("**/_actions/resize/apply", async (route) => {
    state.applies += 1;
    const form = new URLSearchParams(route.request().postData() || "");
    expect([...form.keys()].sort()).toEqual(["_csrf", "account_id", "allow_restart", "cpu_millicores", "disk_gb", "force", "memory_mb", "request_id"]);
    expect(form.get("request_id")).toBe(requestId);
    expect(form.get("allow_restart")).toBe(String(state.restart));
    expect(form.get("force")).toBe(String(state.restart));
    expect(await page.evaluate((key) => sessionStorage.getItem(key), storageKey)).not.toBeNull();
    await state.applyGate;
    if (state.lost) { await route.abort(); return; }
    await route.fulfill({ json: { accountId: "account-a", environmentId: environment, operationId, requestId,
      desiredResources: desired, policy: state.restart ? "allow-restart" : "live-only", state: "applying" } });
  });
  await page.route("**/_fragments/resize-operation?**", (route) => {
    state.observations += 1;
    expect(new URL(route.request().url()).searchParams.get("account_id")).toBe("account-a");
    expect(new URL(route.request().url()).searchParams.get("operation_id")).toBe(operationId);
    return route.fulfill({ status: state.observationUnavailable ? 503 : 200, json: {
      accountId: state.foreign ? "account-b" : "account-a", environmentId: environment, operationId, requestId,
      desiredResources: desired, policy: state.restart ? "allow-restart" : "live-only", state: state.operationState,
    } });
  });
  return state;
}

async function open(page: Page) {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN");
  await page.goto(`${origin}/reference/fixtures/sandbox-resize.html`);
  // Resize enables after the first readiness poll settles; under a loaded
  // machine page start-up alone can exceed the default expect timeout.
  await expect(page.getByRole("button", { name: "Resize", exact: true })).toBeEnabled({ timeout: 15_000 });
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  return page.getByRole("dialog", { name: "Resize Fixture Sandbox" });
}

// The visible footer actions, in order. Hidden buttons are not in the
// accessibility tree, so this is exactly the set a user can reach.
const footer = (dialog: Locator) => dialog.locator("footer").getByRole("button");

// A submitted or unrecoverable change is read-only: its fields are disabled
// and Done is the only action, so no new review can start.
async function expectReadOnly(dialog: Locator) {
  await expect(footer(dialog)).toHaveText(["Done"]);
  await expect(dialog.getByLabel("CPU", { exact: true })).toBeDisabled();
}

async function review(page: Page) {
  const dialog = page.getByRole("dialog", { name: "Resize Fixture Sandbox" });
  await dialog.getByLabel("CPU", { exact: true }).selectOption("2000");
  await dialog.getByLabel("Memory", { exact: true }).selectOption("4096");
  await dialog.getByLabel("Disk (GiB)", { exact: true }).fill("20");
  await dialog.getByRole("button", { name: "Review resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-plan]")).toBeVisible();
  return dialog;
}

// A press waits for its own answer. The route reads `state` only when the
// request arrives, and the status may still show the previous press's text, so
// a change made too early answers this press instead of the next one.
async function checkStatus(dialog: Locator, state: { observations: number }) {
  const answered = state.observations;
  await dialog.getByRole("button", { name: "Check resize status" }).click();
  await expect.poll(() => state.observations).toBeGreaterThan(answered);
  await expect(dialog.locator("[data-resize-content]")).toHaveAttribute("aria-busy", "false");
}

test("reviews consequences and resolves only a matching operation observation", { tag: "@mobile" }, async ({ page }) => {
  const state = await transport(page);
  const opened = await open(page);
  // Choosing is an editor: Cancel plus its one primary action, no Back.
  await expect(footer(opened)).toHaveText(["Cancel", "Review resize"]);
  await expect(opened.getByRole("button", { name: "Back", exact: true })).toBeHidden();
  const choosing = (await opened.boundingBox())!;
  const memory = (await opened.getByLabel("Memory", { exact: true }).boundingBox())!;
  expect(memory.x + memory.width).toBeLessThanOrEqual(choosing.x + choosing.width);
  const dialog = await review(page);
  await expect(dialog.locator("[data-resize-summary]")).toContainText("1 vCPU · 2 GiB memory · 10 GiB disk → 2 vCPU · 4 GiB memory");
  await expect(dialog.locator("[data-resize-disk-warning]")).toBeVisible();
  await expect(dialog.locator("[data-resize-restart-consent]")).not.toBeVisible();
  await expect(dialog.locator("[data-resize-session-consent]")).not.toBeVisible();
  // Reviewing is a nested step: Back, then Cancel plus Apply in one footer.
  await expect(dialog.getByRole("button", { name: "Back", exact: true })).toBeFocused();
  await expect(footer(dialog)).toHaveText(["Cancel", "Apply resize"]);
  await expect(dialog.getByLabel("CPU", { exact: true })).toBeHidden();
  const bounds = (await dialog.boundingBox())!;
  expect(bounds.width).toBeLessThanOrEqual(page.viewportSize()!.width);
  await expect(dialog.getByRole("button", { name: "Check resize status" })).not.toBeVisible();
  const apply = (await dialog.getByRole("button", { name: "Apply resize", exact: true }).boundingBox())!;
  expect(apply.y).toBeGreaterThanOrEqual(0);
  expect(apply.y + apply.height).toBeLessThanOrEqual(page.viewportSize()!.height);
  const reviewImage = await artifactScreenshot(dialog, "resize-resource-review.png");
  await test.info().attach("Resize resource review", { path: reviewImage, contentType: "image/png" });
  expect(state.applies).toBe(0);
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("Resize applying");
  await expect(page.locator('[data-sandbox-action="stop"]')).toBeDisabled();
  // A submitted change cannot be edited or cancelled here: Done dismisses it.
  await expectReadOnly(dialog);
  await expect(dialog.getByRole("button", { name: "Done", exact: true })).toBeFocused();
  state.observationUnavailable = true;
  await checkStatus(dialog, state);
  await expect(dialog.locator("[data-resize-status]")).toContainText("stays locked");
  await expectReadOnly(dialog);
  state.observationUnavailable = false;
  state.foreign = true;
  state.operationState = "completed";
  await checkStatus(dialog, state);
  await expect(dialog.locator("[data-resize-status]")).toContainText("stays locked");
  expect(await page.evaluate((key) => sessionStorage.getItem(key), storageKey)).not.toBeNull();
  state.foreign = false;
  await checkStatus(dialog, state);
  await expect(dialog.locator("[data-resize-status]")).toContainText("Resize completed");
  expect(await page.evaluate((key) => sessionStorage.getItem(key), storageKey)).toBeNull();
  await expect(page.locator('[data-sandbox-action="stop"]')).toBeEnabled();
  // The outcome is read-only: a single Done closes it, and reopening starts over.
  await expect(footer(dialog)).toHaveText(["Done"]);
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await expect(dialog).toBeHidden();
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  await expect(footer(dialog)).toHaveText(["Cancel", "Review resize"]);
  await expect(dialog.locator("[data-resize-status]")).toBeEmpty();
  expect(state.applies).toBe(1);
});

// #2333: the server refuses Resize while setup owns the running Sandbox.
test("Resize waits for setup with a visible reason and returns when setup finishes", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN");
  const state = await transport(page);
  state.setupRunning = true;
  await page.goto(`${origin}/reference/fixtures/sandbox-resize.html`);
  const opener = page.getByRole("button", { name: "Resize", exact: true });
  const reason = page.getByText("Resize is available when setup finishes.", { exact: true });
  await expect(reason).toBeVisible({ timeout: 15_000 });
  await expect(opener).toBeVisible();
  await expect(opener).toBeDisabled();
  await expect(opener).toHaveAccessibleDescription("Resize is available when setup finishes.");
  const bounds = (await reason.boundingBox())!;
  expect(bounds.x + bounds.width).toBeLessThanOrEqual(page.viewportSize()!.width);
  state.setupRunning = false;
  await checkReadinessNow(page);
  await expect(opener).toBeEnabled();
  await expect(reason).toBeHidden();
  await expect(opener).toHaveAccessibleDescription("");
  // A server from before setupRunning omits it: Resize works as it did.
  state.setupRunning = true;
  await checkReadinessNow(page);
  await expect(opener).toBeDisabled();
  state.setupRunning = undefined;
  await checkReadinessNow(page);
  await expect(opener).toBeEnabled();
  await expect(reason).toBeHidden();
  await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
  expect(state.plans).toBe(0);
});

test("a Review that races setup says setup is still running, never server text", async ({ page }) => {
  const state = await transport(page);
  const dialog = await open(page);
  await dialog.getByLabel("CPU", { exact: true }).selectOption("2000");
  const status = dialog.locator("[data-resize-status]");
  state.planRefusal = { error: "setup-in-progress" };
  await dialog.getByRole("button", { name: "Review resize", exact: true }).click();
  await expect(status).toHaveText("Setup is still running. Nothing was applied. You can resize when it finishes.");
  await expect(dialog.locator("[data-resize-plan]")).toBeHidden();
  await expect(footer(dialog)).toHaveText(["Cancel", "Review resize"]);
  // Only the closed code is trusted: other refusals stay generic.
  for (const [index, refusal] of [{ error: "setup-in-progress", detail: "private server text" }, { error: "account-changed" }].entries()) {
    state.planRefusal = refusal;
    await dialog.getByRole("button", { name: "Review resize", exact: true }).click();
    await expect.poll(() => state.plans).toBe(index + 2);
    await expect(status).toHaveText("The resize could not be reviewed. Nothing was applied. Check current status before reviewing again.");
  }
  await expect(dialog).not.toContainText("private server text");
  expect(state.plans).toBe(3);
  expect(state.applies).toBe(0);
});

test("Back keeps the chosen values and Cancel closes without a request", async ({ page }) => {
  const state = await transport(page);
  await open(page);
  const dialog = await review(page);
  await dialog.getByRole("button", { name: "Back", exact: true }).click();
  await expect(dialog.locator("[data-resize-plan]")).toBeHidden();
  await expect(footer(dialog)).toHaveText(["Cancel", "Review resize"]);
  await expect(dialog.getByLabel("CPU", { exact: true })).toBeFocused();
  await expect(dialog.getByLabel("CPU", { exact: true })).toHaveValue("2000");
  await expect(dialog.getByLabel("Memory", { exact: true })).toHaveValue("4096");
  await expect(dialog.getByLabel("Disk (GiB)", { exact: true })).toHaveValue("20");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(state.plans).toBe(1);
  expect(state.applies).toBe(0);
});

test("lost Apply acknowledgement remains locked across dismissal, readiness and reload", async ({ page }) => {
  const state = await transport(page);
  state.lost = true;
  await open(page);
  const dialog = await review(page);
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("outcome is unknown");
  // Synthetic lifecycle delivery exercises the controller's persisted-page
  // handlers; this does not claim actual browser BFcache admission.
  await page.evaluate(() => {
    window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }));
    window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
  });
  await expectReadOnly(dialog);
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await checkReadinessNow(page);
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  await expectReadOnly(dialog);
  await page.reload();
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText(requestId);
  await expectReadOnly(dialog);
  await expect(page.locator('[data-sandbox-action="stop"]')).toBeDisabled();
  await expect(page.locator("details[data-sandbox-resize]")).toBeHidden();
  expect(state.plans).toBe(1);
  expect(state.applies).toBe(1);
  expect(state.observations).toBe(0);
});

test("requires separate restart and session termination consents", async ({ page }) => {
  const state = await transport(page);
  state.restart = true;
  await open(page);
  const dialog = await review(page);
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("Confirm the required");
  expect(state.applies).toBe(0);
  await dialog.getByLabel("Allow a restart of this Sandbox.", { exact: true }).check();
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  expect(state.applies).toBe(0);
  await dialog.getByLabel("Allow the active terminal sessions shown in this review to end.", { exact: true }).check();
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("Resize applying");
  expect(state.applies).toBe(1);
});

test("late or foreign review cannot install a stale plan", async ({ page }) => {
  const state = await transport(page);
  let release = () => {};
  state.planGate = new Promise<void>((resolve) => { release = resolve; });
  const dialog = await open(page);
  await dialog.getByLabel("CPU", { exact: true }).selectOption("2000");
  await dialog.getByLabel("Memory", { exact: true }).selectOption("4096");
  await dialog.getByLabel("Disk (GiB)", { exact: true }).fill("20");
  await dialog.getByRole("button", { name: "Review resize", exact: true }).click();
  await expect.poll(() => state.plans).toBe(1);
  await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeEnabled();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  release();
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-plan]")).toBeHidden();
  state.foreign = true;
  await dialog.getByRole("button", { name: "Review resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("could not be reviewed");
  await expect(dialog.locator("[data-resize-plan]")).toBeHidden();
  expect(state.applies).toBe(0);
});

test("malformed pending storage fails closed without dispatch", async ({ page }) => {
  const state = await transport(page);
  await page.addInitScript((key) => { sessionStorage.setItem(key, "malformed"); }, storageKey);
  const dialog = await open(page);
  await expect(dialog.locator("[data-resize-status]")).toContainText("cannot be safely recovered");
  await expectReadOnly(dialog);
  expect(state.applies).toBe(0);
  expect(state.plans).toBe(0);
});

test("known operation resumes read-only after reload", async ({ page }) => {
  const state = await transport(page);
  await open(page);
  const dialog = await review(page);
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("Resize applying");
  await page.reload();
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("Resize applying");
  expect(state.applies).toBe(1);
  expect(state.plans).toBe(1);
  expect(state.observations).toBeGreaterThan(0);
});

test("dismissal during Apply keeps uncertainty and rejects its late acknowledgement", async ({ page }) => {
  const state = await transport(page);
  let release = () => {};
  state.applyGate = new Promise<void>((resolve) => { release = resolve; });
  await open(page);
  const dialog = await review(page);
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  await expect.poll(() => state.applies).toBe(1);
  await expect(dialog.getByRole("button", { name: "Done", exact: true })).toBeEnabled();
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  release();
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("outcome is unknown");
  await expectReadOnly(dialog);
  expect(state.observations).toBe(0);
  expect(state.applies).toBe(1);
});

test("storage write failure prevents dispatch even after a valid review", async ({ page }) => {
  const state = await transport(page);
  await open(page);
  const dialog = await review(page);
  await page.evaluate(() => { Storage.prototype.setItem = () => { throw new Error("Synthetic storage failure"); }; });
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("cannot be safely recovered");
  expect(state.applies).toBe(0);
  await expectReadOnly(dialog);
});

test("oversized review is rejected without forwarding backend text", async ({ page }) => {
  const state = await transport(page);
  state.oversized = true;
  const dialog = await open(page);
  await dialog.getByLabel("CPU", { exact: true }).selectOption("2000");
  await dialog.getByLabel("Memory", { exact: true }).selectOption("4096");
  await dialog.getByLabel("Disk (GiB)", { exact: true }).fill("20");
  await dialog.getByRole("button", { name: "Review resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("could not be reviewed");
  await expect(dialog.locator("[data-resize-plan]")).toBeHidden();
  expect(state.applies).toBe(0);
});

test("readiness updates while closed invalidate an older reviewed tuple on reopen", async ({ page }) => {
  const state = await transport(page);
  await open(page);
  const dialog = await review(page);
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await checkReadinessNow(page);
  await expect(page.locator('#sandbox-resize [name="cpu_millicores"]')).toHaveValue("1000");
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-plan]")).toBeHidden();
  await expect(dialog.locator("[data-resize-status]")).toContainText("resources changed");
  expect(state.plans).toBe(1);
  expect(state.applies).toBe(0);
});

test("a current value outside the fixed choices stays selected as its own choice across live polls", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN");
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  const live = { cpuMillicores: 1500, memoryMib: 3072 };
  await page.route("**/_fragments/terminal-readiness?fields=mesh", async (route) => {
    await held;
    await route.fulfill({ json: {
      environmentId: environment, running: true, setupComplete: true, setupRunning: false,
      detail: { state: "running", desiredState: "started", tone: "success", lastEvent: "just now",
        resources: "live", ...live, diskGib: 10, startEligible: false, stopEligible: true, deleteEligible: true,
        deletionState: "unscheduled", shutdownAt: null, actionsAllowed: true, pending: false },
    } });
  });
  await page.goto(`${origin}/reference/fixtures/sandbox-resize.html`);
  // The closed dialog is not in the accessibility tree; its fields still are in the form.
  const dialog = page.locator("#sandbox-resize");
  const cpu = dialog.getByLabel("CPU", { exact: true });
  const memory = dialog.getByLabel("Memory", { exact: true });
  // Rendered before any poll: the Sandbox's own value is the selected choice.
  await expect(cpu).toHaveValue("750");
  await expect(cpu.locator("option")).toHaveText(["750 millicores (current)", "1 vCPU", "2 vCPU", "4 vCPU", "8 vCPU"]);
  await expect(cpu.locator("option:checked")).toHaveText("750 millicores (current)");
  await expect(memory.locator("option:checked")).toHaveText("1536 MiB (current)");
  release();
  // A different off-catalog live value replaces the one current choice
  // instead of blanking the select or keeping a stale "(current)".
  await expect(cpu).toHaveValue("1500");
  await expect(cpu.locator("option:checked")).toHaveText("1500 millicores (current)");
  await expect(cpu.locator("option", { hasText: "(current)" })).toHaveCount(1);
  await expect(memory).toHaveValue("3072");
  await expect(memory.locator("option:checked")).toHaveText("3072 MiB (current)");
  await expect(page.getByRole("button", { name: "Resize", exact: true })).toBeEnabled({ timeout: 15_000 });
  await page.getByRole("button", { name: "Resize", exact: true }).click();
  await expect(cpu).toBeVisible();
  await expect(cpu.locator("option:checked")).toHaveText("1500 millicores (current)");
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  // A catalog value selects that choice and drops the extra option.
  Object.assign(live, { cpuMillicores: 2000, memoryMib: 4096 });
  await checkReadinessNow(page);
  await expect(cpu).toHaveValue("2000");
  await expect(cpu.locator("option")).toHaveText(["1 vCPU", "2 vCPU", "4 vCPU", "8 vCPU"]);
  await expect(memory.locator("option:checked")).toHaveText("4 GiB");
  await expect(memory.locator("option")).toHaveText(["2 GiB", "4 GiB", "8 GiB", "16 GiB"]);
  Object.assign(live, { cpuMillicores: 750, memoryMib: 1536 });
  await checkReadinessNow(page);
  await expect(cpu).toHaveValue("750");
  await expect(cpu.locator("option")).toHaveText(["750 millicores (current)", "1 vCPU", "2 vCPU", "4 vCPU", "8 vCPU"]);
  await expect(memory.locator("option:checked")).toHaveText("1536 MiB (current)");
});

// Review resize waits as aria-disabled, so a keyboard user keeps their place
// through the plan request; Enter in a field hands focus to Review, because
// the fields go inert while it runs (#4533).
test("Review resize keeps keyboard focus while its plan is pending, on success and refusal", async ({ page }) => {
  const state = await transport(page);
  let release!: () => void;
  state.planGate = new Promise<void>((resolve) => { release = resolve; });
  const dialog = await open(page);
  await dialog.getByLabel("CPU", { exact: true }).selectOption("2000");
  await dialog.getByLabel("Memory", { exact: true }).selectOption("4096");
  await dialog.getByLabel("Disk (GiB)", { exact: true }).fill("20");
  const reviewButton = dialog.getByRole("button", { name: "Review resize", exact: true });
  await reviewButton.focus();
  await page.keyboard.press("Enter");
  await expect(reviewButton).toHaveAttribute("aria-disabled", "true");
  await expect(reviewButton).toBeFocused();
  await page.keyboard.press("Enter");
  release();
  await expect(dialog.locator("[data-resize-plan]")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Back", exact: true })).toBeFocused();
  expect(state.plans).toBe(1);
  await page.keyboard.press("Enter");
  state.planRefusal = { error: "setup-in-progress" };
  state.planGate = new Promise<void>((resolve) => { release = resolve; });
  await dialog.getByLabel("Disk (GiB)", { exact: true }).focus();
  await page.keyboard.press("Enter");
  await expect(reviewButton).toBeFocused();
  release();
  await expect(reviewButton).not.toHaveAttribute("aria-disabled", "true");
  await expect(reviewButton).toBeFocused();
  expect(state.plans).toBe(2);
});

// An event from the live stream, as live.js dispatches it (#4762).
const sendLive = (page: Page, kind: "resize" | "sandbox" | "resync", id = environment) => page.evaluate(({ kind, id }) =>
  document.body.dispatchEvent(new CustomEvent(`codewire:live:${kind}`, { detail: { organization: "org_fixture", environment: id } })), { kind, id });

test("an applied resize is read on its Sandbox's resize events and on resync, and a failed read is retried (#4762)", async ({ page }) => {
  await page.clock.install();
  const state = await transport(page);
  await open(page);
  await pauseClock(page);
  const dialog = await review(page);
  const settled = async () => expect(dialog.locator("[data-resize-content]")).toHaveAttribute("aria-busy", "false");
  await dialog.getByRole("button", { name: "Apply resize", exact: true }).click();
  await expect(dialog.locator("[data-resize-status]")).toContainText("Resize applying");
  // Apply's answer is read once.
  await expect.poll(() => state.observations).toBe(1);
  await settled();
  // A minute with no change, another Sandbox's resize, and a Sandbox change
  // that is not a resize read nothing.
  await page.clock.fastForward(60_000);
  await sendLive(page, "resize", "cccccccc-cccc-cccc-cccc-cccccccccccc");
  await sendLive(page, "sandbox");
  // A resync reads it.
  await sendLive(page, "resync");
  await expect.poll(() => state.observations).toBe(2);
  await settled();
  // A failed read is retried after 5 s, and again after 10 s.
  state.observationUnavailable = true;
  await sendLive(page, "resize");
  await expect.poll(() => state.observations).toBe(3);
  await settled();
  await expect(dialog.locator("[data-resize-status]")).toContainText("stays locked");
  await page.clock.fastForward(4_999);
  expect(state.observations).toBe(3);
  await page.clock.fastForward(1);
  await expect.poll(() => state.observations).toBe(4);
  await settled();
  state.observationUnavailable = false;
  await page.clock.fastForward(10_000);
  await expect.poll(() => state.observations).toBe(5);
  await settled();
  await page.clock.fastForward(60_000);
  expect(state.observations).toBe(5);
  // This Sandbox's resize event brings the outcome.
  state.operationState = "completed";
  await sendLive(page, "resize");
  await expect(dialog.locator("[data-resize-status]")).toContainText("Resize completed");
  expect(state.observations).toBe(6);
});

test("Resize enables when readiness reported before its script arrived (#4762)", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN");
  await transport(page);
  // The Resize script arrives only after readiness has reported, as a slow
  // download would; nothing reports again on a timer.
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/sandbox-resize.js", async (route) => { await held; await route.continue(); });
  await page.goto(`${origin}/reference/fixtures/sandbox-resize.html`, { waitUntil: "commit" });
  await expect(page.locator('[data-sandbox-action="stop"]')).toBeEnabled({ timeout: 15_000 });
  await expect(page.locator("[data-resize-open]")).toBeHidden();
  release();
  await expect(page.getByRole("button", { name: "Resize", exact: true })).toBeEnabled();
});

test("embedded Resize in Edit Sandbox routes header Back from Review to Choose and detaches on HTMX swap without leaking listeners", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN");
  await transport(page);
  await page.goto(`${origin}/reference/fixtures/sandbox-resize.html`);
  await expect(page.getByRole("button", { name: "Resize", exact: true })).toBeEnabled();

  await page.evaluate(() => {
    const dialog = document.createElement("dialog");
    dialog.className = "cw-dialog cw-port-dialog cw-sandbox-workspace-settings";
    dialog.id = "sandbox-ports";
    dialog.dataset.dialog = "";
    dialog.innerHTML = `
      <header class="cw-dialog-header">
        <button class="cw-icon-button" type="button" hidden data-workspace-back aria-label="Back to Sandbox settings"></button>
        <h2 data-workspace-settings-title>Edit Sandbox</h2>
        <button class="cw-icon-button cw-dialog-close" type="button" data-dialog-close aria-label="Close Edit Sandbox"></button>
      </header>
      <div class="cw-dialog-body cw-sandbox-inline" id="sandbox-settings-content">
        <div class="cw-sandbox-overview" data-workspace-settings-overview>
          <button class="cw-row-button cw-sandbox-section-toggle" type="button" data-workspace-detail-open="resources">
            <span class="cw-sandbox-section-name">Resources</span>
            <span class="cw-sandbox-section-value">1 vCPU · 2 GiB · 10 GiB</span>
          </button>
        </div>
        <section class="cw-sandbox-inline" data-workspace-detail="resources" hidden>
          <div class="cw-sandbox-inline" data-workspace-resize-slot>
            <p class="cw-field-help" data-workspace-resize-fallback>Fallback</p>
          </div>
        </section>
      </div>
    `;
    document.body.append(dialog);
  });
  await page.addScriptTag({ url: `${origin}/sandbox-settings.js` });

  const editDialog = page.locator("#sandbox-ports");
  await page.evaluate(() => {
    const dialog = document.getElementById("sandbox-ports") as HTMLDialogElement;
    dialog.showModal();
    dialog.dispatchEvent(new Event("codewire:dialog-open", { bubbles: true }));
  });
  await editDialog.locator('[data-workspace-detail-open="resources"]').click();
  await expect(editDialog.locator("[data-workspace-settings-title]")).toHaveText("Resources");
  await expect(editDialog.locator("[data-resize-plan-form]")).toBeVisible();

  await editDialog.getByLabel("CPU", { exact: true }).selectOption("2000");
  await editDialog.getByLabel("Memory", { exact: true }).selectOption("4096");
  await editDialog.getByLabel("Disk (GiB)", { exact: true }).fill("20");
  await editDialog.getByRole("button", { name: "Review resize", exact: true }).click();
  await expect(editDialog.locator("[data-resize-plan]")).toBeVisible();
  await expect(editDialog.getByRole("button", { name: "Apply resize", exact: true })).toBeVisible();

  // First Back click returns from Review step to Choose step without leaving Resources.
  await editDialog.locator("[data-workspace-back]").click();
  await expect(editDialog.locator("[data-resize-plan]")).toBeHidden();
  await expect(editDialog.locator("[data-resize-plan-form]")).toBeVisible();
  await expect(editDialog.locator("[data-workspace-settings-title]")).toHaveText("Resources");

  // Second Back click returns to Edit Sandbox overview and restores Resize nodes to #sandbox-resize.
  await editDialog.locator("[data-workspace-back]").click();
  await expect(editDialog.locator("[data-workspace-settings-title]")).toHaveText("Edit Sandbox");
  await expect(page.locator("#sandbox-resize [data-resize-content]")).toHaveCount(1);

  // Re-open Resources and simulate repeated HTMX swaps: detach runs once per swap with no listener leak.
  const detachEvents = await page.evaluate(() => {
    let count = 0;
    const resize = document.getElementById("sandbox-resize")!;
    resize.addEventListener("codewire:resize-embed-close", () => { count += 1; });
    const content = document.getElementById("sandbox-settings-content")!;
    const template = content.innerHTML;
    const swapAndRemount = () => {
      content.dispatchEvent(new CustomEvent("htmx:beforeSwap", { bubbles: true }));
      content.innerHTML = template;
      document.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
    };
    (content.querySelector('[data-workspace-detail-open="resources"]') as HTMLButtonElement).click();
    swapAndRemount();
    (content.querySelector('[data-workspace-detail-open="resources"]') as HTMLButtonElement).click();
    swapAndRemount();
    return { count, restored: resize.querySelectorAll("[data-resize-content]").length };
  });
  expect(detachEvents.count).toBe(2);
  expect(detachEvents.restored).toBe(1);
});
