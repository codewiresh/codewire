// Runs ONLY inside the existing protected Dev auth helper. No traces, page
// dumps, screenshots, stored browser sessions, or provider authorizations.
import { expect, request, type Locator, type Page, type WebSocketRoute } from "@playwright/test";
import { DevUxError, expectedProfileMenuItems, failureClassOf, holds, mustHold, setupRowsSeen, type Expectation, type OwnedUxSandbox } from "./dev-ux-ownership";

const ORIGIN = "https://codewire-dev.sh";
// Re-attaching a surviving terminal after navigation, reload, reconnect, or
// closing another tab takes a few seconds on Dev; the 5s expect default is
// shorter than that real round trip.
const TERMINAL_ATTACH_MS = 30_000;
const button = (owner: Page | Locator, name: string) => owner.getByRole("button", { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole("dialog", { name, exact: true });
// The selected terminal's connection status. An attached terminal reads
// Connected and offers no control; Reconnect shows only while it is detached.
const terminalConnection = (page: Page) => page.locator("[data-terminal-session-status]:not([hidden]) [data-terminal-connection]");
const attachedTerminal = (page: Page, timeout: number) => expect(terminalConnection(page)).toHaveText("Connected", { timeout });
// The Sandbox workspace keeps terminal actions and Sandbox actions in two
// menus; open one, as a person does, before using what it holds.
async function workspaceMenu(page: Page, menu: "Terminal actions" | "More actions"): Promise<Locator> {
  const details = page.locator(menu === "Terminal actions" ? "[data-terminal-menu]" : "[data-sandbox-menu]");
  if (!(await details.evaluate((node) => (node as HTMLDetailsElement).open))) await details.locator(":scope > summary").click();
  await expect(details).toHaveJSProperty("open", true);
  return details;
}

function passed(name: string, started: number): void {
  console.error(`[dev-ux] ${name}:passed duration_ms=${Date.now() - started}`);
}

// `started` defaults to the call; pass an earlier instant to time from an
// event that precedes the step, such as the server accepting Create.
async function stage(name: string, operation: () => Promise<void>, started = Date.now()): Promise<void> {
  // A step may raise a narrower fixed label; anything else maps to the step,
  // keeping only the value-blind class of what failed.
  try { await operation(); } catch (error) {
    throw error instanceof DevUxError && error.stage.startsWith(`${name}-`) ? error
      : new DevUxError(name, failureClassOf(error));
  }
  passed(name, started);
}

// The start list (#3772; `sandbox-start-list` in docs/journeys/cloud-sandbox.md).
// Its first row is the start itself and project setup adds only its named
// steps, so any other row belongs to another run. The list keeps its rows
// once the page hides it, so reading them after the Sandbox runs gives every
// row that start showed.
const START_ROW = "Starting the Sandbox";
const SETUP_ROWS = new Set(["Checking sidecar readiness", "Configuring environment", "Cloning repositories",
  "Running install command", "Running startup script", "Registering ports"]);
const startListRows = (page: Page) =>
  page.locator("[data-setup-progress] [data-setup-stages] > .cw-setup-stage > .cw-setup-row > .cw-setup-stage-label");

// The page an action has just sent to a starting Sandbox: the list is up with
// its start row, and no alert above it repeats what the list says.
const startListShown = (page: Page, alert: string): Expectation[] => [
  ["list-visible", () => expect(page.getByRole("region", { name: "Starting your Sandbox", exact: true })).toBeVisible()],
  ["first-row", () => expect(startListRows(page).first()).toHaveText(START_ROW)],
  ["no-alert", () => expect(page.getByText(alert, { exact: true })).toHaveCount(0)],
];

// The start-list checks could not run against Dev before they merged, so one
// that fails is reported by `holds` and does not fail the walk yet (#3772).

// Why a shell command's marker did not appear, from fixed tokens only: the
// selected terminal was paused by the Sandbox readiness check or account
// check, or detached, at that moment; or the command's own echo is on screen
// with no output, with different values, or not at all. Each read is
// immediate, so a terminal that reconnects later is not mistaken for one
// that stayed attached.
async function shellFailure(page: Page, rows: Locator, echo: string, marker: RegExp): Promise<string> {
  const status = page.locator("[data-terminal-session-status]:not([hidden])");
  const read = async (locator: Locator) => (await locator.textContent({ timeout: 1_000 }).catch(() => "")) ?? "";
  const connection = (await read(status.locator("[data-terminal-connection]"))).trim();
  const text = await rows.innerText({ timeout: 1_000 }).catch(() => "");
  if (/^(Sandbox status is unavailable|Checking )/.test(connection)) return "paused";
  if (connection !== "Connected") return "detached";
  if (marker.test(text)) return "mismatch";
  return text.includes(echo) ? "no-output" : "no-echo";
}

async function visit(page: Page, path: string): Promise<void> {
  await page.goto(`${ORIGIN}${path}`, { waitUntil: "domcontentloaded" });
  const actual = new URL(page.url());
  if (actual.origin !== ORIGIN || actual.pathname !== path.split("?")[0]) throw new DevUxError("ux-route", "navigation");
}

// Layout settles after resizes, dialog transitions, and terminal refits; poll
// until it fits instead of sampling one mid-transition frame.
async function fits(page: Page, owner?: Locator): Promise<void> {
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), { timeout: 5_000 }).toBe(true);
  if (owner) await expect.poll(() => owner.evaluate((node) => node.scrollWidth <= node.clientWidth + 1), { timeout: 5_000 }).toBe(true);
}

// Read-only page checks below never open a create or destructive action. Rows
// and names are the Dev account's own data: each check holds for whatever rows
// exist and never assumes a count or a name.

// No unset value renders in place of a name, and every status is in words.
async function noUnsetValues(page: Page): Promise<void> {
  const modal = page.locator("dialog[data-settings-modal][open]");
  const surface = (await modal.count()) ? modal : page.locator("main");
  await expect(surface).not.toContainText("null · null");
  await expect(surface.getByText(/^(?:null|undefined)$/)).toHaveCount(0);
  await expect(surface.locator(".cw-status").filter({ hasNotText: /\S/ })).toHaveCount(0);
}

// One Settings modal headed exactly "Settings", whose only current rail link
// is this page within its own group.
async function settingsShell(page: Page, group: "personal" | "organization", current: string): Promise<void> {
  const modal = page.locator("dialog[data-settings-modal]");
  await expect(modal).toBeVisible();
  await expect(modal.locator(".cw-settings-modal-header h2")).toHaveText("Settings");
  await expect(modal.getByRole("heading", { name: "Settings", exact: true, level: 2 })).toBeVisible();
  const rail = modal.locator(".cw-context-nav");
  await expect(rail.locator('a[aria-current="page"]')).toHaveCount(1);
  await expect(rail.locator(`ul[aria-labelledby="settings-${group}-title"] a[aria-current="page"]`)).toHaveAttribute("href", current);
}

// A page title as written, never uppercased.
async function pageTitle(header: Locator, title: string): Promise<void> {
  const heading = header.getByRole("heading", { level: 1 });
  await expect(heading).toHaveText(title);
  await expect(heading).toHaveCSS("text-transform", "none");
}

// GitHub reconnects or disconnects; other credentials rename, optionally
// reconnect, rotate or replace their token, then revoke (while active) and delete (#7263).
const CREDENTIAL_MENU = /^(?:(?:Configure GitHub access,)?Reconnect,Disconnect GitHub|Rename(?:,Reconnect)?(?:,Rotate API key)?(?:,Rotate token)?(?:,Replace token)?(?:,Revoke)?,Delete)$/;
const menuItems = (rows: Locator) => rows.evaluateAll((nodes) => nodes.map((row) => Array.from(
  row.querySelectorAll(":scope > details.cw-menu .cw-menu-item"), (item) => item.textContent?.trim()).join(",")));
const profileMenus = (rows: Locator) => rows.evaluateAll((nodes) => nodes.map((row) => ({
  isDefault: Array.from(row.querySelectorAll(":scope > header .cw-badge"))
    .some((badge) => badge.textContent?.trim() === "Default"),
  items: Array.from(row.querySelectorAll(":scope > details.cw-menu .cw-menu-item"), (item) => item.textContent?.trim()).join(","),
})));

// Credential rows show an icon, a name, a status in words and one actions menu
// holding only that row's actions: no Manage step, generation or revision.
// Profile rows show the account's GitHub connection, or that it is missing.
// The keyboard opens the first row menu, which fits the page; Escape closes it
// and returns focus. Nothing in the menu is chosen. Each check is named, so a
// failure says which one (#6330).
function credentialRows(page: Page): Expectation[] {
  const credentials = page.locator(".cw-credential-row");
  const menu = page.locator(".cw-credential-row > details.cw-menu").first();
  const trigger = menu.locator(":scope > summary");
  let credentialMenus: string[] = [];
  return [
    ["row-parts", async () => {
      const count = await credentials.count();
      if (!count) {
        await expect(page.getByRole("heading", { name: "No credentials yet", exact: true })).toBeVisible();
      }
      await expect(page.locator(".cw-credential-row > .cw-credential-identity > .cw-credential-row-icon > svg.cw-icon")).toHaveCount(count);
      await expect(page.locator(".cw-credential-row > .cw-credential-identity strong").filter({ hasText: /\S/ })).toHaveCount(count);
      await expect(page.locator(".cw-credential-row .cw-credential-status").filter({ hasText: /\S/ })).toHaveCount(count);
      await expect(page.locator('.cw-credential-row > details.cw-menu > summary[aria-label^="Actions for "]')).toHaveCount(count);
      await expect(credentials.filter({ hasText: /Generation|Revision/ })).toHaveCount(0);
    }],
    ["row-menus", async () => {
      credentialMenus = await menuItems(credentials);
      for (const items of credentialMenus) expect(items).toMatch(CREDENTIAL_MENU);
    }],
    ["profile-rows", async () => {
      await expect(page.locator(".cw-credentials-tabs a.cw-credentials-tab", { hasText: "Profiles" })).toBeVisible();
      await expect(credentials.getByRole("button", { name: /^Manage\b/ })).toHaveCount(0);
    }],
    ["menu-opens", async () => {
      if (!await menu.count()) return;
      await trigger.focus();
      await page.keyboard.press("Enter");
      await expect(menu).toHaveAttribute("open", "");
      await expect(menu.locator(".cw-menu-item").first()).toBeVisible();
    }],
    ["menu-fits", async () => { if (await menu.count()) await fits(page); }],
    ["menu-closes", async () => {
      if (!await menu.count()) return;
      await page.keyboard.press("Escape");
      await expect(menu).not.toHaveAttribute("open", "");
      await expect(trigger).toBeFocused();
    }],
  ];
}

// Settings lists the account's own keys across its organizations, each linked
// to that organization's inventory, and Create asks which organization a key
// belongs to. Create is never opened here.
async function personalApiKeys(page: Page): Promise<void> {
  const header = page.locator(".cw-settings-content > .cw-page-header");
  await pageTitle(header, "API keys");
  await expect(header.locator(".cw-page-title-row .cw-badge")).toHaveText(/^\d+ keys?$/);
  await expect(header.locator(".cw-page-description")).toHaveText("Your API keys and user tokens for the CLI and SDK. Each key belongs to one organization.");
  await expect(button(header, "Create key")).toBeEnabled();
  const organization = page.locator("#create-personal-api-key-org");
  await expect(organization).toHaveAttribute("required", "");
  await expect(organization.locator("option").first()).toHaveAttribute("value", "");
  await expect(organization.locator("option").filter({ hasText: /^(?:null|undefined)$|null · null/ })).toHaveCount(0);
  await expect(page.getByRole("search", { name: "Filter API keys", exact: true })).toBeVisible();
  await apiKeyTable(page, "Your API keys", ["Name", "Organization", "Expires"], "You have no API keys yet. Create one to use the Codewire CLI or SDK.");
  const owners = await page.locator(".cw-api-key-row").evaluateAll((rows) => rows.map((row) => row.querySelector(":scope > td:nth-child(2) > a")?.getAttribute("href") ?? ""));
  for (const owner of owners) expect(owner).toMatch(/^\/[a-z0-9]+(?:-[a-z0-9]+)*\/api-keys\/$/);
}

// The organization's own inventory stays separate and scoped to it.
async function organizationApiKeys(page: Page, slug: string): Promise<void> {
  await visit(page, `/${slug}/api-keys/`);
  const header = page.locator("#organization-content > .cw-page-header");
  await pageTitle(header, "API keys");
  await expect(header.locator(".cw-page-title-row .cw-badge")).toHaveText(/^\d+ keys?$/);
  await expect(header.locator(".cw-page-description")).toHaveText(/^Codewire API keys for \S.*, for the CLI and SDK\.$/);
  await settingsShell(page, "organization", `/${slug}/api-keys/`);
  await expect(page.locator("dialog[data-settings-modal] #settings-organization-title")).toHaveText(/^Organization · \S/);
  await apiKeyTable(page, /^API keys in \S/, ["Name", "Created by", "Expires"], "No API keys yet. Create one for programmatic access.");
  await noUnsetValues(page);
  await fits(page);
}

// The console sidebar's account menu links Updates just above Documentation,
// and that link opens the public page (#5324, docs/journeys/updates.md U1
// step 2). A miss prints not-held and does not fail the walk.
async function updatesLink(page: Page): Promise<void> {
  const started = Date.now();
  // The mobile drawer holds a second copy of the sidebar; read the desktop one.
  const links = page.locator(".cw-sidebar-slot nav.cw-console-sidebar .cw-account-menu .cw-menu-panel a.cw-menu-item");
  if (await holds("updates-link", [
    ["sidebar-link", async () => {
      await visit(page, "/dashboard/");
      await expect(links.filter({ hasText: "Updates" })).toHaveAttribute("href", "/updates");
    }],
    ["above-docs", async () => {
      const hrefs = await links.evaluateAll((nodes) => nodes.map((node) => node.getAttribute("href")));
      expect(hrefs.indexOf("/updates")).toBeGreaterThanOrEqual(0);
      expect(hrefs.indexOf("/docs") - hrefs.indexOf("/updates")).toBe(1);
    }],
    ["opens-page", async () => {
      expect((await page.request.get(`${ORIGIN}/updates`)).status()).toBe(200);
    }],
  ])) passed("updates-link", started);
}

// An organization's Network policies page is in its settings navigation and
// lists the built-in open and locked policies, or says the deployment hasn't
// turned the store on (#5114, docs/journeys/network-and-egress.md
// policy-dashboard). A list that failed to load holds neither. View only:
// nothing is created.
async function networkPolicies(page: Page, slug: string): Promise<void> {
  const started = Date.now();
  if (await holds("network-policies", [
    ["page-title", async () => {
      await visit(page, `/${slug}/network-policies/`);
      await expect(page.locator("dialog[data-settings-modal] h1.cw-page-title")).toHaveText("Network policies");
    }],
    ["nav-link", async () => {
      await expect(page.locator(`dialog[data-settings-modal] a.cw-nav-link[href="/${slug}/network-policies/"]`)).toHaveAttribute("aria-current", "page");
    }],
    ["built-ins", async () => {
      const builtIns = page.locator(".cw-network-policy-list .cw-network-policy-copy > strong");
      const off = page.locator("#network-policies-off-title");
      await expect(builtIns.or(off).first()).toBeVisible();
      if (await off.count()) await expect(off).toHaveText("Network policies aren't available here yet");
      else await expect(builtIns).toHaveText(["open", "web", "locked"]);
    }],
  ])) passed("network-policies", started);
}

// Create's GitHub link opens on Credentials the dialog it names, and Return
// to Create Sandbox comes back (#4905, docs/journeys/cloud-sandbox.md
// sandbox-credential-links). Which link shows depends on the walk account's
// GitHub connection. View only: no dialog is submitted.
const GITHUB_LINK_DIALOG: Record<string, RegExp> = {
  "Connect GitHub": /&dialog=connect-github#connect-github$/,
  "Reconnect GitHub": /&dialog=(credential-[a-z0-9-]+-reconnect)#\1$/,
  "Manage GitHub connection": /^[^&#]*$/,
};
async function credentialLink(page: Page, slug: string): Promise<void> {
  const started = Date.now();
  const link = page.locator("[data-github-setup-link]");
  let label = "";
  if (await holds("sandbox-credential-links", [
    ["link-target", async () => {
      await openRepositoryPicker(page);
      // A connected account names itself in the Create picker.
      label = (await link.innerText()).trim().replace(/^Connected as @.+$/, "Manage GitHub connection");
      const href = (await link.getAttribute("href")) ?? "";
      expect(href).toMatch(/^\/settings\/credentials\/\?creation_draft=[0-9a-f-]{36}/);
      expect(href).toMatch(GITHUB_LINK_DIALOG[label] ?? /^$/);
    }],
    ["dialog-open", async () => {
      await link.click();
      const leave = page.getByRole("dialog", { name: "Leave Create Machine?", exact: true });
      await Promise.race([page.waitForURL(/\/settings\/credentials\//), leave.waitFor()]);
      if (await leave.isVisible()) await button(leave, "Save draft and leave").click();
      await expect(page).toHaveURL(/\/settings\/credentials\/\?creation_draft=/);
      const modal = page.locator("dialog[data-settings-modal]");
      await expect(modal).toBeVisible();
      const secondary = modal.locator("[data-settings-secondary-screen]");
      if (label === "Manage GitHub connection") await expect(secondary).toHaveCount(0);
      else {
        await expect(secondary).toHaveCount(1);
        await expect(secondary.getByRole("heading", { level: 1 })).toHaveText(label === "Connect GitHub" ? "Connect GitHub" : /^Reconnect /);
      }
    }],
    ["returns", async () => {
      const secondary = page.locator("dialog[data-settings-modal] [data-settings-secondary-screen]");
      if (await secondary.count()) {
        await secondary.locator("[data-settings-secondary-back]").first().click();
        await expect(secondary).toHaveCount(0);
      }
      await page.getByRole("link", { name: "Return to Create Sandbox", exact: true }).click();
      await expect(page).toHaveURL(new RegExp(`/${slug}/new/\\?creation_draft=[0-9a-f-]{36}$`));
    }],
  ])) passed("sandbox-credential-links", started);
}

// A Sandboxes row's menu stays open past the list's 5 s refresh, and its
// actions are items that open dialogs, with no caret (#5383,
// docs/journeys/cloud-sandbox.md sandbox-row-menu). View only: the menu is
// opened and closed, and no action is chosen.
async function rowMenu(walk: Page, slug: string, name: string): Promise<void> {
  const started = Date.now();
  // A tab of its own, so the walk's page stays on the Sandbox.
  const page = await walk.context().newPage();
  await page.setViewportSize({ width: 1440, height: 900 });
  const menu = page.locator("details.cw-row-menu").filter({ has: page.getByLabel(`Actions for ${name}`, { exact: true }) });
  if (await holds("sandbox-row-menu", [
    ["opens", async () => {
      await visit(page, `/${slug}/`);
      await menu.locator(":scope > summary").click();
      await expect(menu).toHaveJSProperty("open", true);
    }],
    ["stays-open", async () => {
      // Past a refresh: a check that looks sooner passes on the broken code.
      await page.waitForTimeout(6_000);
      await expect(menu).toHaveJSProperty("open", true);
    }],
    ["dialog-items", async () => {
      const panel = menu.locator(".cw-menu-panel");
      for (const item of ["Edit", "Delete"]) {
        await expect(panel.getByRole("button", { name: item, exact: true })).toHaveAttribute("aria-haspopup", "dialog");
      }
      await expect(panel.locator("details.cw-disclosure:not([data-inventory-stop-fallback])")).toHaveCount(0);
    }],
    ["closes", async () => {
      await page.keyboard.press("Escape");
      await expect(menu).toHaveJSProperty("open", false);
    }],
  ])) passed("sandbox-row-menu", started);
  await page.close();
}

// A table with declared column headers when keys exist, else the empty state.
async function apiKeyTable(page: Page, name: string | RegExp, columns: string[], empty: string): Promise<void> {
  const table = page.getByRole("table", { name });
  if (await table.count()) {
    await expect(table.locator('thead th[scope="col"]')).toHaveText([...columns, "Actions"]);
  } else {
    await expect(page.getByText(empty, { exact: true })).toBeVisible();
  }
}

// The account home, "Welcome to Codewire" (owner, 2026-11-10): the cards load
// after the page, one per organization, each with its figures in words or a
// note that they are unavailable. The checklist is the account's own state, so
// only its shape is checked when it shows.
async function accountHome(page: Page, slug: string): Promise<void> {
  await visit(page, "/dashboard/");
  await pageTitle(page.locator("main .cw-page-header"), "Welcome to Codewire");
  await expect(page.locator(".cw-console-breadcrumb")).toHaveText("home");
  const overview = page.locator("[data-account-overview]");
  await expect(overview).toHaveAttribute("aria-busy", "false");
  const card = overview.locator(".cw-org-overview > li > article.cw-card").filter({
    has: page.locator(`#${slug}-name`),
  });
  await expect(card).toHaveCount(1);
  await expect(card.getByRole("link", { name: "Sandboxes", exact: true })).toHaveAttribute("href", `/${slug}/`);
  // One organization's card spans the list; several share a grid on a wide
  // screen and stack on a phone (#4464).
  const list = overview.locator(".cw-org-overview");
  const items = list.locator(":scope > li");
  const listWidth = (await list.boundingBox())!.width;
  const widths = await items.evaluateAll((nodes) => nodes.map((node) => node.getBoundingClientRect().width));
  // The columns the list lays out at this width: 1 up to 48rem (768 px), 2 above.
  const columns = await list.evaluate((node) => getComputedStyle(node).gridTemplateColumns.trim().split(/\s+/).length);
  expect(columns).toBe(page.viewportSize()!.width > 768 ? 2 : 1);
  for (const width of widths) {
    if (widths.length === 1 || columns === 1) expect(Math.abs(width - listWidth)).toBeLessThanOrEqual(1);
    else expect(width).toBeLessThan(listWidth - 1);
  }
  if (await card.locator("dl.cw-stat-grid").count()) {
    await expect(card.locator("dl.cw-stat-grid dt")).toHaveText(["Balance", "This month", "Running"]);
    // Two decimals, "< $0.01" under a cent, and ∞ (named Unlimited) for an Unlimited organization (#4464).
    const amount = /^(?:-?\$\d+\.\d{2}|< \$0\.01|> -\$0\.01)$/;
    const balance = card.locator("dl.cw-stat-grid dd").nth(0);
    if (await balance.getAttribute("title") === "Unlimited") await expect(balance).toHaveText("∞Unlimited");
    else await expect(balance).toHaveText(amount);
    await expect(card.locator("dl.cw-stat-grid dd").nth(1)).toHaveText(amount);
    await expect(card.locator("dl.cw-stat-grid dd").nth(2)).toHaveText(/^\d+$/);
  } else {
    await expect(card.getByText("Its balance and usage are unavailable right now.", { exact: true })).toBeVisible();
  }
  const checklist = overview.getByRole("region", { name: "Get started" });
  if (await checklist.count()) {
    await expect(checklist.locator(".cw-card-description")).toHaveText(
      /^[0-2] of 3 done\. Each step ticks itself off, and this goes away when all three are\.$/,
    );
    await expect(checklist.locator(".cw-checklist > li strong")).toHaveText([
      "Install the CLI", "Add a card", "Create your first cloud sandbox",
    ]);
  }
  await noUnsetValues(page);
  await fits(page);
}

// View only: never fill or submit this form.
async function createOrganization(page: Page): Promise<void> {
  await visit(page, "/organizations/new/");
  const title = page.getByRole("heading", { name: "Create Organization", exact: true, level: 1 });
  await expect(title).toBeVisible();
  await expect(title).toHaveCSS("text-transform", "none");
  expect(parseFloat(await title.evaluate((node) => getComputedStyle(node).fontSize))).toBeGreaterThanOrEqual(24);
  await expect(page.locator(".cw-form-icon")).toHaveCount(0);
  await expect(page.getByText("Organizations group your Sandboxes and team members together")).toHaveCount(0);
  const panel = (await page.locator(".cw-form-page").boundingBox())!;
  const name = (await page.getByLabel("Organization name", { exact: true }).boundingBox())!;
  expect(panel.width).toBeLessThanOrEqual(512);
  expect(name.width).toBeLessThan(panel.width);
  await fits(page);
}

async function credentials(page: Page, slug: string, width: number): Promise<void> {
  const modal = page.locator("dialog[data-settings-modal]");
  const add = button(modal, "Add credential");
  const chooser = modal.locator('[data-settings-secondary-screen="add-credential"]');
  await stage(`credentials-page-${width}`, async () => {
    await visit(page, `/settings/credentials/?org=${slug}`);
    // Git commit identity is attribution, apart from authentication and profiles.
    const identity = page.locator("#git-identity");
    await mustHold(`credentials-page-${width}`, [
      ["headings", async () => {
        await expect(page.getByRole("heading", { name: "Credentials", exact: true, level: 1 })).toBeVisible();
        await expect(page.locator('.cw-credentials-tabs a.cw-credentials-tab[aria-current="page"]', { hasText: "Credentials" })).toBeVisible();
        await expect(page.locator(".cw-credentials-tabs a.cw-credentials-tab", { hasText: "Profiles" })).toBeVisible();
        await expect(page.locator(".cw-settings-content > .cw-page-header .cw-page-description"))
          .toHaveText("Your personal accounts, keys, and API tokens — all proxied so private values never enter a Sandbox. Group them into Profiles to choose what each Sandbox can access; shared project secrets and environment variables belong in Organization → Secrets.");
      }],
      ["settings-shell", () => settingsShell(page, "personal", "/settings/credentials/")],
      ...credentialRows(page),
      ["git-identity", async () => {
        await expect(identity.getByRole("heading", { name: "Git commit identity", exact: true, level: 2 })).toBeVisible();
        await expect(identity.locator(".cw-section-description"))
          .toHaveText("Author name and email for Sandbox commits. This is commit attribution, not a GitHub sign-in or a credential in a profile.");
        await expect(identity.getByText("Leave a field empty to use your account's name or email. Connecting GitHub does not overwrite your Codewire email.")).toBeVisible();
        for (const field of ["Commit author name", "Commit author email"]) await expect(identity.getByLabel(field, { exact: true })).toBeVisible();
      }],
      ["no-unset", () => noUnsetValues(page)],
    ]);
  });
  const credentialDialogs = [
    ["github", "connect-github", "Connect GitHub"],
    ["codex", "connect-codex", "Connect Codex"],
    ["antigravity", "add-antigravity-sign-in", "Connect Antigravity"],
    ["claude", "add-claude-subscription-token", "Connect Claude (token)"],
    ["gemini", "add-gemini-api-key", "Add Gemini API key"],
    ["amp", "add-amp-api-key", "Add Amp API key"],
    ["kimi", "add-kimi-api-key", "Add Kimi API key"],
    ["zai", "add-zai-api-key", "Add Z.ai / GLM API key"],
    ["openai", "add-openai-api-key", "Add OpenAI API key"],
    ["anthropic", "add-anthropic-api-key", "Add Anthropic API key"],
    ["ssh", "add-ssh", "Add SSH key"],
    ["registry", "add-registry", "Add container registry"],
    ["bound", "add-bound", "Add proxy-injected token"],
  ] as const;
  await stage(`credentials-chooser-${width}`, async () => {
    await add.click();
    await expect(chooser).toBeVisible();
    await expect(chooser.getByRole("heading", { name: "Add credential", exact: true, level: 1 })).toBeVisible();
    await expect(chooser.locator(".cw-credential-add-grid > li")).toHaveCount(credentialDialogs.length);
    await expect(chooser.locator("[data-settings-secondary-back]")).toHaveCount(1);
    await fits(page, chooser);
  });
  for (const [key, dialogId, title] of credentialDialogs) {
    await stage(`credentials-${key}-${width}`, async () => {
      const trigger = chooser.locator(`button[data-dialog-open="${dialogId}"]`);
      const githubConnected = key === "github" && await trigger.getByText(/^Connected as @/).count() > 0;
      await trigger.click();
      const editor = modal.locator(`[data-settings-secondary-screen="${dialogId}"]`);
      await expect(editor).toBeVisible();
      await expect(editor.getByRole("heading", { name: githubConnected ? "GitHub connection" : title, exact: true, level: 1 })).toBeVisible();
      await expect(page.locator("dialog[open]")).toHaveCount(1);
      await expect(editor.locator("[data-settings-secondary-back]")).toHaveCount(1);
      if (key === "github") {
        await expect(editor.locator('input[name="name"]')).toHaveCount(0);
        // One account-level connection: connected accounts see it and can
        // configure access, reconnect, or disconnect; others continue to GitHub.
        if (githubConnected) {
          await expect(button(editor, "Reconnect")).toBeVisible();
          await expect(button(editor, "Disconnect")).toBeVisible();
        } else {
          await expect(button(editor, "Continue to GitHub")).toBeVisible();
        }
      }
      await fits(page, editor);
      await editor.locator("[data-settings-secondary-back]").click();
      await expect(trigger).toBeFocused();
    });
  }
  await stage(`credentials-profile-${width}`, async () => {
    await chooser.locator("[data-settings-secondary-back]").click();
    await expect(add).toBeFocused();
    await page.locator(".cw-credentials-tabs a.cw-credentials-tab", { hasText: "Profiles" }).click();
    await expect(page.locator('.cw-credentials-tabs a.cw-credentials-tab[aria-current="page"]', { hasText: "Profiles" })).toBeVisible();
    const profiles = page.locator(".cw-profile-row");
    await expect(page.locator(".cw-profile-row > header").filter({ hasText: /Generation|Revision/ })).toHaveCount(0);
    for (const { isDefault, items } of await profileMenus(profiles)) {
      expect(items).toBe(expectedProfileMenuItems(isDefault));
    }
    await button(modal, "Create profile").click();
    const profile = modal.locator('[data-settings-secondary-screen="create-profile"]');
    await expect(profile).toBeVisible();
    await expect(profile.getByRole("heading", { name: "Create profile", exact: true, level: 1 })).toBeVisible();
    await expect(profile.getByLabel("Profile name", { exact: true })).toBeFocused();
    for (const provider of ["Codex", "OpenAI API", "Anthropic", "Antigravity", "Gemini", "Amp", "Kimi", "Z.ai / GLM", "SSH"]) {
      await expect(profile.getByLabel(provider, { exact: true })).toBeVisible();
    }
    // GitHub is one account-level connection included in every profile, not a
    // per-profile choice.
    await expect(profile.getByLabel("GitHub", { exact: true })).toHaveCount(0);
    await fits(page, profile);
    await profile.locator("[data-settings-secondary-back]").click();
  });
}

async function settings(page: Page, slug: string, width: number): Promise<void> {
  for (const [scope, query] of [["organization", `?org=${slug}`], ["personal", ""]] as const) {
    await stage(`settings-account-${scope}-${width}`, async () => {
      await visit(page, `/settings/${query}`);
      for (const title of ["Account details", "Security", "Sign-in methods", "Active sessions"]) {
        await expect(page.getByRole("heading", { name: title, exact: true })).toBeVisible();
      }
      // A plain "Account" title and one short description, with no eyebrow.
      const header = page.locator(".cw-settings-content > .cw-page-header");
      await pageTitle(header, "Account");
      await expect(header.locator("p")).toHaveText(["Your account details, organizations, security, sign-in methods and browser sessions."]);
      // The password row leads Sign-in methods; providers follow when configured.
      // Its heading carries the method's state beside the name (#4275).
      const methods = page.locator("#sign-in-methods");
      await expect(methods.locator(".cw-security-row").first().locator("h3")).toHaveText(/^Password (Set|Not set)$/);
      await expect(methods.getByText("Connected providers are unavailable")).toHaveCount(0);
      await expect(header.getByText(/personal/i)).toHaveCount(0);
      await settingsShell(page, "personal", "/settings/");
      // Session controls are available, and this browser leads its page.
      const sessions = page.locator("#sessions");
      await expect(sessions.getByText("Session controls are unavailable")).toHaveCount(0);
      await expect(sessions.locator(".cw-account-sessions")).toHaveCount(1);
      const rows = sessions.locator(".cw-account-session");
      if (await rows.getByRole("heading", { name: "This browser", exact: true }).count()) {
        await expect(rows.first().locator(":scope > header > h3")).toHaveText("This browser");
        await expect(rows.first().locator(":scope > header > p")).toHaveText(/^Signed in .+ · Expires .+$/);
      }
      await noUnsetValues(page);
      await fits(page);
      if (scope === "personal") {
        // Old Security and Sessions links land on their Account sections.
        if (width === 1440) {
          for (const section of ["security", "sessions"]) {
            await page.goto(`${ORIGIN}/settings/${section}/`, { waitUntil: "domcontentloaded" });
            await expect(page).toHaveURL(`${ORIGIN}/settings/#${section}`);
            await expect(page.getByRole("heading", { name: "Account", exact: true, level: 1 })).toBeVisible();
          }
        }
        // No stage owns Create Organization; it is an account page.
        await createOrganization(page);
      }
    });
    for (const [path, title] of [["secrets", "Secrets"], ["api-keys", "API keys"]]) {
      await stage(`settings-${path}-${scope}-${width}`, async () => {
        await visit(page, `/settings/${path}/${query}`);
        await expect(page.getByRole("heading", { name: title, exact: true, level: 1 })).toBeVisible();
        if (path === "secrets") {
          // Personal Secrets was retired from the Personal Settings sidebar (#7824, #7831),
          // while the direct route still renders inside the Settings modal.
          const modal = page.locator("dialog[data-settings-modal]");
          await expect(modal).toBeVisible();
          await expect(modal.locator(".cw-settings-modal-header h2")).toHaveText("Settings");
          await expect(modal.getByRole("heading", { name: "Settings", exact: true, level: 2 })).toBeVisible();
          const rail = modal.locator(".cw-context-nav");
          await expect(rail.locator('ul[aria-labelledby="settings-personal-title"] a[href="/settings/secrets/"]')).toHaveCount(0);
          await expect(rail.locator('a[aria-current="page"]')).toHaveCount(0);
        } else {
          await settingsShell(page, "personal", `/settings/${path}/`);
        }
        if (path === "api-keys") await personalApiKeys(page);
        await noUnsetValues(page);
        await fits(page);
        if (path === "api-keys" && scope === "organization") await organizationApiKeys(page, slug);
      });
    }
  }
}

// The Create Sandbox quick-launch dialog (#7933, docs/journeys/sandbox-settings.md):
// Name and Preset lead the form, followed by Start from (Empty, Repositories,
// Snapshot), the single-row quick-action pill bar (Resources, Isolation,
// Runtime image, Privacy), and direct rows for Credentials & secrets and More
// settings (which nests Network policy, Mesh Network, Ports, Tailscale,
// Runtime image, Runtime commands, and Inbound channels). Secondary screens
// show only Back (no Close or Create).
const SANDBOX_SECTION_SPECS = {
  Preset: { key: "presets", heading: "Preset", scope: "overview" },
  Resources: { key: "resources", heading: "Resources", scope: "bar" },
  Isolation: { key: "isolation", heading: "Resources", scope: "bar" },
  "Runtime image": { key: "image", heading: "Runtime image", scope: "bar" },
  Privacy: { key: "privacy", heading: "Privacy", scope: "bar" },
  "Credentials & secrets": { key: "sources", heading: "Credentials & secrets", scope: "overview" },
  "More settings": { key: "more", heading: "More settings", scope: "overview" },
  "Network policy": { key: "network", heading: "Network policy", scope: "more" },
  "Mesh Network": { key: "mesh", heading: "Mesh Network", scope: "more" },
  Ports: { key: "ports", heading: "Ports", scope: "more" },
  Tailscale: { key: "tailscale", heading: "Tailscale", scope: "more" },
  "Runtime commands": { key: "runtime", heading: "Runtime commands", scope: "more" },
  "Inbound channels": { key: "inbound-channels", heading: "Inbound channels", scope: "more" },
} as const;
type SandboxSection = keyof typeof SANDBOX_SECTION_SPECS;
const sandboxSection = (page: Page, name: SandboxSection): Locator => {
  const card = page.locator("#environment-create-card");
  const spec = SANDBOX_SECTION_SPECS[name];
  if (spec.scope === "bar") return card.locator(`[data-launch-bar] [data-sandbox-open="${spec.key}"]`);
  if (spec.scope === "more") return card.locator(`[data-sandbox-detail="more"] [data-sandbox-open="${spec.key}"]`);
  return card.locator(`[data-sandbox-open="${spec.key}"]`).first();
};
const sandboxBack = (page: Page) => page.locator("#environment-create-card [data-sandbox-back]");
async function selectStartFrom(page: Page, value: "empty" | "repositories" | "snapshot"): Promise<void> {
  const choice = page.locator(`#environment-create-card input[name="start_from"][value="${value}"]`);
  if (!(await choice.isChecked())) await choice.check();
}
async function moreSectionsInOrder(page: Page): Promise<SandboxSection[]> {
  const more = page.locator('#environment-create-card [data-sandbox-detail="more"]');
  const sections: SandboxSection[] = ["Network policy"];
  if (await more.locator('[data-sandbox-open="mesh"]').count()) sections.push("Mesh Network");
  sections.push("Ports");
  if (await more.locator('[data-sandbox-open="tailscale"]').count()) sections.push("Tailscale");
  sections.push("Runtime commands");
  if (await more.locator('[data-sandbox-open="inbound-channels"]').count()) sections.push("Inbound channels");
  return sections;
}
async function openSandboxSection(page: Page, name: SandboxSection): Promise<void> {
  const card = page.locator("#environment-create-card");
  const spec = SANDBOX_SECTION_SPECS[name];
  if (spec.scope === "more") {
    const moreDetail = card.locator('[data-sandbox-detail="more"]');
    if (!(await moreDetail.isVisible())) {
      await sandboxSection(page, "More settings").click();
      await expect(moreDetail).toBeVisible();
    }
  }
  await sandboxSection(page, name).click();
  await expect(card.getByRole("heading", { name: spec.heading, exact: true, level: 2 })).toBeVisible();
}
async function returnToSandboxOverview(page: Page, name: SandboxSection): Promise<void> {
  const spec = SANDBOX_SECTION_SPECS[name];
  await sandboxBack(page).click();
  if (spec.scope === "more") {
    await expect(sandboxSection(page, name)).toBeFocused();
    await sandboxBack(page).click();
    await expect(sandboxSection(page, "More settings")).toBeFocused();
    return;
  }
  await expect(sandboxSection(page, name)).toBeFocused();
}
// The tab's draft is saved silently; wait for it to hold what the form shows.
async function createDraftSaved(page: Page): Promise<void> {
  await expect.poll(() => page.evaluate(() => {
    const form = document.querySelector<HTMLFormElement>("[data-environment-form]");
    const { createDraftActor, createDraftOrganization, createDraftId } = form?.dataset ?? {};
    const stored = sessionStorage.getItem(`codewire.create-selections.v1:${createDraftActor}:${createDraftOrganization}:${createDraftId}`);
    const field = (name: string) => (form?.elements.namedItem(name) as HTMLInputElement | null)?.value ?? "";
    const draft = stored ? JSON.parse(stored) : null;
    return draft?.authored?.name === field("name") && draft?.authored?.ttl === field("ttl") && draft?.selections?.cpu === field("cpu");
  }), { timeout: 5_000 }).toBe(true);
  await expect(page.locator("[data-create-draft-status]")).not.toContainText("Draft saved");
}
async function openRepositoryPicker(page: Page): Promise<Locator> {
  await selectStartFrom(page, "repositories");
  const picker = page.locator("[data-sandbox-repository-picker]");
  if (!(await picker.evaluate((node) => node.matches(":popover-open")))) await button(page, "Add repository").click();
  await expect(picker).toBeVisible();
  return picker;
}

// Each step is its own fixed stage so a Dev failure names the failing step.
async function createForm(page: Page, slug: string, userId: string, orgId: string, width: number): Promise<void> {
  const form = page.locator("[data-environment-form]");
  const card = page.locator("#environment-create-card");
  const github = page.locator("[data-github-browser]");
  await stage(`create-editable-${width}`, async () => {
    await visit(page, `/${slug}/new/`);
    await expect(form).toHaveAttribute("data-create-draft-actor", userId);
    await expect(form).toHaveAttribute("data-create-draft-organization", orgId);
  });
  await stage(`create-options-${width}`, async () => {
    await expect(form).toHaveAttribute("data-create-options-loading", "false", { timeout: 30_000 });
    await expect(form.locator('[name="confirm_personal_credentials"], [name="confirm_personal_secrets"]')).toHaveCount(0);
    await expect(sandboxSection(page, "Credentials & secrets")).toBeVisible();
    await expect(card.locator('[data-sandbox-detail="sources"]')).toBeHidden();
    await openSandboxSection(page, "Credentials & secrets");
    await expect(card.getByRole("link", { name: "Manage credentials", exact: true })).toBeVisible();
    const secrets = card.locator(".cw-source-settings-link", { has: page.getByText("Manage secrets", { exact: true }) });
    const secretsSummary = secrets.locator(":scope > summary");
    await expect(secretsSummary).toHaveCSS("list-style-type", "none");
    expect(await secretsSummary.evaluate((node) => ({
      before: getComputedStyle(node, "::before").content,
      after: getComputedStyle(node, "::after").content,
    }))).toEqual({ before: "none", after: "none" });
    await secretsSummary.click();
    await expect(secrets.getByRole("link", { name: "Manage personal secrets", exact: true })).toBeVisible();
    await secretsSummary.click();
    await expect(secrets).toHaveJSProperty("open", false);
    await returnToSandboxOverview(page, "Credentials & secrets");
  });
  // The main screen's order, and the Name field kept from password managers.
  // returnToSandboxOverview triggers a 160ms height animation on the centered
  // modal, shifting viewport-relative tops upward while Playwright reads each
  // element; wait for animations and measure inside the drawer body so order
  // checks never straddle an upward modal shift.
  await stage(`create-layout-${width}`, async () => {
    await card.evaluate((node) => Promise.all(node.getAnimations().map((animation) => animation.finished.catch(() => {}))));
    const top = (locator: Locator) => locator.evaluate((node) => {
      const body = node.closest(".cw-drawer-body");
      const origin = body ? body.getBoundingClientRect().top - body.scrollTop : 0;
      return node.getBoundingClientRect().top - origin;
    });
    await expect(card.locator("#environment-preset")).toBeHidden();
    await expect(sandboxSection(page, "Preset")).toBeVisible();
    await expect(card.locator('input[name="start_from"][value="empty"]')).toBeChecked();
    await expect(card.locator("#environment-snapshot")).toBeHidden();
    await expect(card.locator("#create-repositories-title")).toBeHidden();
    const order = [
      await top(page.getByLabel("Name", { exact: true })),
      await top(card.locator('[data-launch-options="start_from"]')),
      await top(card.locator("[data-launch-bar]")),
      await top(sandboxSection(page, "Credentials & secrets")),
      await top(sandboxSection(page, "More settings")),
    ];
    expect(order.every((y, i) => (i === 0 ? y > 0 : y > order[i - 1]))).toBe(true);
    for (const pill of ["Resources", "Isolation", "Runtime image", "Privacy"] as const) {
      await expect(sandboxSection(page, pill)).toBeVisible();
    }
    await expect(card.locator('[data-sandbox-detail="resources"]')).toBeHidden();
    await expect(card.locator('[data-sandbox-detail="sources"]')).toBeHidden();
    await expect(card.locator("[data-drawer-close]")).toBeVisible();
    await expect(sandboxBack(page)).toBeHidden();
    await expect(sandboxSection(page, "Resources").locator("[data-sandbox-summary]")).toHaveText(/\d+ vCPU · \d+ GiB · \d+ GiB disk/);
    await expect(sandboxSection(page, "Isolation").locator("[data-sandbox-summary]")).toHaveText(/^(Standard|gVisor|Confidential)$/);
    await expect(sandboxSection(page, "Privacy").locator("[data-sandbox-summary]")).toHaveText(/^(Private|Organization)$/);
    await expect(sandboxSection(page, "Runtime image").locator("[data-sandbox-summary]")).toHaveText(/^(Image|Custom image|From snapshot)$/);
    const name = page.getByLabel("Name", { exact: true });
    for (const [attribute, value] of [["autocomplete", "off"], ["data-1p-ignore", ""], ["data-lpignore", "true"], ["data-bwignore", ""], ["data-form-type", "other"]]) {
      await expect(name).toHaveAttribute(attribute, value);
    }
    await expect(page.locator("[data-create-draft-status]")).not.toContainText("Draft saved");
  });
  // Each quick-launch control opens its own screen with only Back (no Close,
  // Done, or Create), and Back returns one level and restores focus.
  await stage(`create-sections-${width}`, async () => {
    for (const name of ["Preset", "Resources", "Isolation", "Runtime image", "Privacy", "Credentials & secrets"] as const) {
      await openSandboxSection(page, name);
      await expect(sandboxBack(page)).toBeVisible();
      await expect(card.locator("[data-drawer-close]")).toBeHidden();
      await expect(button(page, "Create Machine")).toBeHidden();
      await expect(card.getByRole("button", { name: "Done", exact: true })).toHaveCount(0);
      await expect(page.locator("#create-repositories-title")).toBeHidden();
      if (name === "Preset") {
        await expect(card.locator("#environment-preset")).toBeHidden();
        await expect(card.locator('input[name="preset_choice"]').first()).toBeVisible();
      }
      if (name === "Resources" || name === "Isolation") {
        await expect(card.locator('[data-sandbox-detail="resources"] [data-sandbox-detail-heading]')).toBeHidden();
        await expect(card.locator('[data-sandbox-detail="resources"]')).toBeVisible();
        await expect(card.locator('[data-sandbox-detail="isolation"]')).toBeVisible();
        for (const field of ["CPU", "Memory", "Disk", "Delete after"]) {
          await expect(card.getByLabel(field, { exact: true })).toBeVisible();
        }
        await expect(card.locator("#environment-isolation-tier")).toBeHidden();
        await expect(card.locator('input[name="isolation_choice"]').first()).toBeVisible();
      }
      if (name === "Credentials & secrets") {
        await expect(card.getByRole("heading", { name: "Profile", exact: true })).toBeVisible();
        await expect(card.getByRole("combobox", { name: "Select a secrets project:", exact: true })).toBeVisible();
        await expect(card.locator('[name="credential_profile"]')).toBeHidden();
        await expect(card.locator('input[name="profile_choice"]').first()).toBeVisible();
      } else {
        await expect(card.getByRole("heading", { name: "Profile", exact: true })).toBeHidden();
      }
      await fits(page, card);
      await returnToSandboxOverview(page, name);
    }
    await openSandboxSection(page, "More settings");
    await expect(sandboxBack(page)).toBeVisible();
    await expect(card.locator("[data-drawer-close]")).toBeHidden();
    await expect(button(page, "Create Machine")).toBeHidden();
    await fits(page, card);
    const moreSections = await moreSectionsInOrder(page);
    for (const name of moreSections) {
      await sandboxSection(page, name).click();
      await expect(card.getByRole("heading", { name: SANDBOX_SECTION_SPECS[name].heading, exact: true, level: 2 })).toBeVisible();
      await expect(sandboxBack(page)).toBeVisible();
      await expect(card.locator("[data-drawer-close]")).toBeHidden();
      await expect(button(page, "Create Machine")).toBeHidden();
      await fits(page, card);
      await sandboxBack(page).click();
      await expect(sandboxSection(page, name)).toBeFocused();
    }
    await returnToSandboxOverview(page, "More settings");
    await expect(card.getByRole("heading", { name: "Create Machine", exact: true, level: 2 })).toBeVisible();
    await expect(card.locator("[data-drawer-close]")).toBeVisible();
    await expect(button(page, "Create Machine")).toBeVisible();
  });
  await stage(`create-github-${width}`, async () => {
    const picker = await openRepositoryPicker(page);
    await expect(github.locator("[data-github-connection-status]")).toBeAttached();
    await expect(github.getByRole("searchbox", { name: "Search GitHub or paste a Git URL", exact: true })).toBeVisible();
    await expect(picker.locator("input")).toHaveCount(1);
    await expect(button(picker, "Add URL")).toBeHidden();
    await expect(github.locator("[data-github-setup-link]")).toHaveText(/^(Connect GitHub|Reconnect GitHub|Manage GitHub connection|Connected as @.+)$/);
    expect(await picker.evaluate((node) => getComputedStyle(node).overflowY)).toBe("hidden");
    await fits(page, github);
    await page.keyboard.press("Escape");
    await expect(page.locator("[data-sandbox-repository-picker]")).toBeHidden();
    await selectStartFrom(page, "empty");
  });
  await stage(`create-preview-${width}`, async () => {
    await openSandboxSection(page, "Ports");
    await expect(page.locator(".cw-preview-pattern")).toContainText("https://{label}-{sandbox-id-prefix}-");
    await expect(dialog(page, "Choose a GitHub repository")).toHaveCount(0);
    await returnToSandboxOverview(page, "Ports");
  });
  // Typing as the drawer opens stays in the field it started in (#4378). The
  // drawer's focus waits for the first frame, which can come late on a busy
  // page; a tab of its own holds the frames until typing is under way, so its
  // frames and its tab-scoped draft never reach the rest of the walk.
  await stage(`create-typing-${width}`, async () => {
    const typing = await page.context().newPage();
    try {
      await typing.setViewportSize({ width, height: 900 });
      await typing.addInitScript(() => {
        const frame = window.requestAnimationFrame.bind(window);
        const held: FrameRequestCallback[] = [];
        window.requestAnimationFrame = (callback) => { held.push(callback); return 0; };
        Object.assign(window, {
          releaseFrames: () => new Promise<void>((resolve) => {
            window.requestAnimationFrame = frame;
            held.splice(0).forEach((callback) => frame(callback));
            frame(() => frame(() => resolve()));
          }),
        });
      });
      await visit(typing, `/${slug}/new/`);
      const name = typing.getByLabel("Name", { exact: true });
      const named = await name.inputValue();
      await openSandboxSection(typing, "Resources");
      const lifetime = typing.getByLabel("Delete after", { exact: true });
      await lifetime.click();
      await lifetime.press("ControlOrMeta+a");
      await lifetime.pressSequentially("1");
      await typing.evaluate(() => (window as unknown as { releaseFrames: () => Promise<void> }).releaseFrames());
      await lifetime.pressSequentially("2h");
      await expect(lifetime).toHaveValue("12h");
      await expect(lifetime).toBeFocused();
      await returnToSandboxOverview(typing, "Resources");
      await expect(name).toHaveValue(named);
    } finally {
      await typing.close();
    }
  });
  await stage(`create-fit-${width}`, async () => {
    await fits(page, card);
    // Section headings read exactly like the field labels around them.
    const textStyle = (owner: Locator) => owner.evaluate((node) => {
      const style = getComputedStyle(node);
      return `${style.color} ${style.fontSize} ${style.fontWeight}`;
    });
    const label = await textStyle(page.locator('label[for="environment-name"]'));
    for (const heading of ["#create-resources-title", "#create-repositories-title"]) expect(await textStyle(page.locator(heading))).toBe(label);
    // CPU, Memory and Disk sit on one 3-column row inside the Resources
    // drill-in, with Delete after spanning the full row below and Idle stop,
    // Idle suspend, and Idle hibernate on the third 3-column row, each with
    // its own help beside its label.
    await openSandboxSection(page, "Resources");
    await fits(page, card);
    const resources = page.locator(".cw-create-resources");
    const tops = await resources.locator(":scope > .cw-field").evaluateAll((fields) =>
      fields.map((field) => Math.round(field.getBoundingClientRect().top)));
    expect(tops).toHaveLength(7);
    expect([
      tops[0] === tops[1],
      tops[1] === tops[2],
      tops[3] > tops[0],
      tops[4] > tops[3],
      tops[4] === tops[5],
      tops[5] === tops[6],
    ]).toEqual([true, true, true, true, true, true]);
    for (const [name, help, text] of [
      ["About CPU", "cpu", "1000 millicores equals 1 vCPU."], ["About memory", "memory", "1024 MiB equals 1 GiB."],
      ["About disk", "disk", "Workspace disk size is measured in GiB."],
      ["About automatic deletion", "ttl", "Stop and activity do not cancel the deadline; setup and Start reschedule it."],
    ]) {
      await expect(button(resources, name)).toBeVisible();
      await expect(page.locator(`#environment-${help}-help`)).toContainText(text);
    }
    await expect(page.locator("#environment-ttl-help")).toContainText("Schedules automatic deletion of the Sandbox and workspace files; this is not an idle timeout.");
    // The keyboard reaches the CPU help just before CPU; Escape closes only the help.
    const cpuHelp = page.locator("#environment-cpu-help");
    await card.getByLabel("CPU", { exact: true }).focus();
    await page.keyboard.press("Shift+Tab");
    await expect(button(resources, "About CPU")).toBeFocused();
    await expect(cpuHelp).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(cpuHelp).toBeHidden();
    await expect(form).toBeVisible();
    // The text in CPU, Memory, Disk and Delete after sits at the centre of
    // each control: their capitals are trimmed and centred.
    for (const field of ["CPU", "Memory", "Disk", "Delete after"]) {
      await expect(card.getByLabel(field, { exact: true })).toHaveCSS("text-box-trim", "trim-both");
    }
    await returnToSandboxOverview(page, "Resources");
  });
  // Read-only setup detours: do not create credentials or application secrets.
  for (const destination of ["secrets", "credentials"]) {
    await stage(`create-detour-${destination}-${width}`, async () => {
      await openSandboxSection(page, "Resources");
      await card.getByLabel("CPU", { exact: true }).selectOption("2000");
      await page.getByLabel("Delete after", { exact: true }).fill("8h");
      await returnToSandboxOverview(page, "Resources");
      await expect(sandboxSection(page, "Resources").locator("[data-sandbox-summary]")).toContainText("2 vCPU");
      await expect(sandboxSection(page, "Resources").locator("[data-sandbox-summary]")).toContainText("disk");
      await page.getByLabel("Name", { exact: true }).fill(`dev-ux-draft-${destination}`);
      await createDraftSaved(page);
      const draft = await form.getAttribute("data-create-draft-id");
      expect(draft).toMatch(/^[0-9a-f-]{36}$/);
      await openSandboxSection(page, "Credentials & secrets");
      let setup = card.getByRole("link", { name: "Manage credentials", exact: true });
      if (destination === "secrets") {
        const secrets = card.locator(".cw-source-settings-link", { has: page.getByText("Manage secrets", { exact: true }) });
        await secrets.locator(":scope > summary").click();
        setup = secrets.getByRole("link", { name: "Manage personal secrets", exact: true });
      }
      await setup.click();
      // A dirty form asks before leaving; the saved draft is kept.
      // Personal Settings carry no organization; the draft handle alone returns.
      const destinationUrl = `${ORIGIN}/settings/${destination}/?creation_draft=${draft}`;
      const leave = page.getByRole("dialog", { name: "Leave Create Machine?", exact: true });
      await Promise.race([page.waitForURL(destinationUrl), leave.waitFor()]);
      if (await leave.isVisible()) await button(leave, "Save draft and leave").click();
      await expect(page).toHaveURL(destinationUrl);
      const back = page.getByRole("link", { name: "Return to Create Sandbox", exact: true });
      await expect(back).toHaveAttribute("href", `/${slug}/new/?creation_draft=${draft}`);
      await back.click();
      await expect(form).toHaveAttribute("data-create-draft-id", draft!);
      await expect(form).toHaveAttribute("data-create-draft-actor", userId);
      await expect(form).toHaveAttribute("data-create-draft-organization", orgId);
      // The exact draft comes back by itself after the detour.
      await expect(form).toHaveAttribute("data-create-draft-restored", "true");
      await expect(form).toHaveAttribute("data-create-options-loading", "false", { timeout: 30_000 });
      await expect(page.locator('[name="cpu"]')).toHaveValue("2000");
      await expect(page.locator('[name="ttl"]')).toHaveValue("8h");
      await expect(page.getByLabel("Name", { exact: true })).toHaveValue(`dev-ux-draft-${destination}`);
      await expect(form.locator("[data-repository-row]")).toHaveCount(0);
      await fits(page, card);
    });
  }
  if (width === 1440) await credentialLink(page, slug);
}

// What each theme paints for the default Pure Neutral Black palette. The
// terminal keeps its own dark surface and text in both modes, so the surface
// holding its text is what shows the output stays readable.
const THEMES = {
  light: {
    background: "rgb(255, 255, 255)",
    text: "rgb(24, 24, 27)",
    terminalBackground: "rgb(9, 9, 10)",
    terminalText: "rgb(228, 228, 231)",
  },
  dark: {
    background: "rgb(9, 9, 10)",
    text: "rgb(212, 212, 216)",
    terminalBackground: "rgb(9, 9, 10)",
    terminalText: "rgb(228, 228, 231)",
  },
} as const;

// The account menu's switch on the live workspace: each choice repaints the
// page at once, stays on the next page at both widths, and leaves the shell
// attached. A Sandbox page has no console header, so its switch is in the
// account menu at the foot of the sidebar.
// Colours only; this helper takes no screenshots.
async function themes(page: Page, terminal: Locator, rows: Locator, options: {
  slug: string; detailPath: string; sessionId: string; pid: string; send: (command: string) => Promise<void>;
}): Promise<void> {
  const { slug, detailPath, sessionId, pid, send } = options;
  const menu = page.locator(".cw-sidebar-slot .cw-account-menu");
  const toggle = menu.locator("[data-theme-switch]");
  // Opens the account menu, checks the choice shown, switches once and closes it.
  const switchTheme = async (from: string, to: string) => {
    await menu.locator(":scope > summary").click();
    await expect(toggle).toHaveAttribute("data-theme-current", from);
    await toggle.click();
    await expect(toggle).toHaveAttribute("data-theme-current", to);
    await menu.locator(":scope > summary").click();
    await expect(menu).toHaveJSProperty("open", false);
  };
  const painted = async (theme: keyof typeof THEMES) => {
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    await expect(page.locator("body")).toHaveCSS("background-color", THEMES[theme].background);
    await expect(page.locator("body")).toHaveCSS("color", THEMES[theme].text);
  };
  const terminalPainted = async (theme: keyof typeof THEMES) => {
    await painted(theme);
    await expect(terminal.locator(".xterm-scrollable-element")).toHaveCSS("background-color", THEMES[theme].terminalBackground);
    await expect(rows).toHaveCSS("color", THEMES[theme].terminalText);
    await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", sessionId);
    await attachedTerminal(page, TERMINAL_ATTACH_MS);
  };
  let shown = "system";
  for (const theme of ["light", "dark"] as const) {
    await stage(`theme-${theme}`, async () => {
      await switchTheme(shown, theme);
      shown = theme;
      await terminalPainted(theme);
    });
    await stage(`theme-${theme}-pages`, async () => {
      for (const width of [390, 1440]) {
        await page.setViewportSize({ width, height: 900 });
        await visit(page, `/settings/?org=${slug}`);
        await painted(theme);
        await fits(page);
        await visit(page, detailPath);
        await terminalPainted(theme);
        await fits(page);
      }
    });
  }
  await stage("theme-system", async () => {
    await switchTheme(shown, "system");
    await expect(page.locator("html")).not.toHaveAttribute("data-theme", /./);
    await send("printf '__UX_THEME__%s__%s__\\n' \"$CW_UX_SESSION\" \"$$\"");
    await expect(rows).toContainText(`__UX_THEME__preserved__${pid}__`);
  });
}

// A failed setup and its Retry (#5065; `sandbox-setup-retry` in
// docs/journeys/cloud-sandbox.md). Two more Sandboxes fail setup: one at its
// install command until a file exists, one at its clone. Dev's own origin has
// no repository at the clone's address, so the banner names that host
// without any credential (#5053). The two start in a tab of their own once
// the walk's Sandbox has a terminal, so their setup runs while the walk goes
// on, and are checked after it.
const SETUP_FIXED = "/tmp/dev-ux-setup-fixed";
const MISSING_REPOSITORY = `${ORIGIN}/_dev-ux/no-repository.git`;
const notice = (page: Page) => page.locator("[data-sandbox-notice]");
const noticeText = (page: Page) => notice(page).locator("[data-sandbox-notice-text]");
const setupRows = (page: Page) => page.locator("[data-setup-progress] [data-setup-stages] > .cw-setup-stage");

async function typeLine(page: Page, command: string): Promise<void> {
  const input = page.locator("[data-terminal-tab-panel]:not([hidden]) [data-terminal-root] textarea");
  await input.focus();
  // Keystrokes reach the shell only from the focused terminal. After a menu
  // or dialog, type only once focus has actually arrived there.
  await expect(input).toBeFocused();
  await page.keyboard.type(command);
  await page.keyboard.press("Enter");
}

async function createFailingSetup(page: Page, slug: string, owned: OwnedUxSandbox, deadline: number,
  setup: { install: string } | { repository: string }): Promise<string> {
  await owned.admit(deadline);
  await visit(page, `/${slug}/new/`);
  const form = page.locator("[data-environment-form]");
  const card = page.locator("#environment-create-card");
  await page.getByLabel("Name", { exact: true }).fill(owned.name);
  await openSandboxSection(page, "Resources");
  await card.getByLabel("CPU", { exact: true }).selectOption("1000");
  await card.getByLabel("Memory", { exact: true }).selectOption("2048");
  await card.getByLabel("Disk", { exact: true }).selectOption("10");
  await page.getByLabel("Delete after", { exact: true }).fill("1h");
  await returnToSandboxOverview(page, "Resources");
  await openSandboxSection(page, "Runtime image");
  await page.locator("[data-reset-workspace-image]").click();
  await returnToSandboxOverview(page, "Runtime image");
  await expect(form).toHaveAttribute("data-create-options-loading", "false", { timeout: 30_000 });
  await openSandboxSection(page, "Credentials & secrets");
  await card.locator('input[name="profile_choice"][value=""]').check();
  await expect(card.locator('[name="credential_profile"]')).toHaveValue("");
  await expect(page.getByRole("combobox", { name: "Select a secrets project:", exact: true })).toHaveValue("");
  await expect(page.getByLabel("Personal secrets", { exact: false })).not.toBeChecked();
  await expect(page.getByLabel("Organization secrets", { exact: false })).not.toBeChecked();
  await returnToSandboxOverview(page, "Credentials & secrets");
  if ("install" in setup) {
    await openSandboxSection(page, "Runtime commands");
    await page.getByLabel("Install command", { exact: true }).fill(setup.install);
    await returnToSandboxOverview(page, "Runtime commands");
  } else {
    const picker = await openRepositoryPicker(page);
    const search = picker.getByRole("searchbox", { name: "Search GitHub or paste a Git URL", exact: true });
    const addUrl = button(picker, "Add URL");
    await expect(addUrl).toBeHidden();
    await search.fill(setup.repository);
    await expect(addUrl).toBeVisible();
    await addUrl.click();
    await expect(picker).toBeHidden();
    const row = page.locator("[data-repository-row]");
    await expect(row.getByLabel("Repository URL", { exact: true })).toHaveValue(setup.repository);
    await row.getByLabel("Mount path", { exact: true }).fill("missing");
  }
  owned.beforeCreate();
  await button(page, "Create Machine").click();
  // Create redirects to ?message=environment-created, which terminal-readiness
  // strips with history.replaceState on mount (#7010).
  await expect(page).toHaveURL(/\/[0-9a-f-]{36}\/(?:\?message=environment-created)?$/);
  return `/${slug}/${await owned.createdId(deadline)}/`;
}

// The banner says where setup stopped, over a workspace that still opens a terminal.
const failedOpen = (page: Page, path: string, step: string): Expectation[] => [
  ["failed-banner", async () => {
    await visit(page, path);
    await expect(noticeText(page)).toHaveText(new RegExp(`^Setup failed at ${step}: `), { timeout: 120_000 });
  }],
  ["danger-tone", () => expect(notice(page)).toHaveAttribute("data-tone", "danger")],
  ["terminal-open", async () => {
    const openTerminal = page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]');
    await expect(openTerminal.or(terminalConnection(page))).toBeVisible({ timeout: 60_000 });
    if (await openTerminal.isVisible()) await openTerminal.click();
    await attachedTerminal(page, 60_000);
  }],
];

// The Desktop panel (docs/journeys/desktop.md, `desktop-dashboard`): Start,
// typing, Paste and Copy through the viewer, a fifth viewer refused, and Stop.
// The page's own terminal opens a terminal on the desktop and reads back what
// reached it. These checks could not run against Dev before they merged, so
// one that fails is reported by `holds` and does not fail the walk (#3223).
// They share one budget, so a slow Dev adds at most about that much.
const DESKTOP_BUDGET_MS = 150_000;
const DESKTOP_START_MS = 90_000;
const DESKTOP_CONNECT_MS = 30_000;
async function desktop(page: Page, detailPath: string, rows: Locator, send: (command: string) => Promise<void>): Promise<void> {
  const panelOf = (owner: Page) => owner.locator("[data-desktop-panel]");
  const show = async (owner: Page, view: "Terminal" | "Desktop") => {
    if (view === "Desktop") {
      const tab = owner.getByRole("tab", { name: "Desktop", exact: true });
      if (await tab.count()) { await tab.click(); return; }
      const choice = owner.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="desktop"]');
      if (!(await choice.isVisible())) await button(owner, "New tab").click();
      await choice.click();
    } else {
      await owner.locator('[data-terminal-tabs] [role="tab"]').first().click();
    }
  };
  const reaches = (owner: Page, state: string, timeout = DESKTOP_CONNECT_MS) =>
    expect(panelOf(owner)).toHaveAttribute("data-desktop-state", state, { timeout });
  const panel = panelOf(page);
  const canvas = panel.locator("canvas");
  // Keys reach the desktop only while the viewer's canvas has focus.
  const keys = async (text: string) => {
    await canvas.focus();
    await page.keyboard.type(text, { delay: 30 });
  };
  const ends = Date.now() + DESKTOP_BUDGET_MS;
  const inTime: Expectation = ["in-time", async () => {
    if (Date.now() > ends) throw new DevUxError("desktop", "timeout");
  }];
  const viewers: Page[] = [];
  // The walk routes terminal sockets, so Playwright gives this page its own
  // WebSocket class for every socket, the desktop stream's too. noVNC accepts
  // a socket only when its members are its own or its class's
  // (core/websock.js), and this class keeps them on a base class, so they are
  // copied down to WebSocket's own prototype before the viewer opens one, as
  // the panel's fixture spec does. It only moves those members, so it undoes
  // what the route's class swap did to noVNC's check and nothing more; a real
  // browser's WebSocket already has them. The other viewer pages route nothing.
  const ownSocketMembers = () => page.evaluate(() => {
    const own = WebSocket.prototype;
    for (const name of ["send", "close", "binaryType", "onerror", "onmessage", "onopen"]) {
      if (Object.hasOwn(own, name)) continue;
      for (let base = Object.getPrototypeOf(own); base; base = Object.getPrototypeOf(base)) {
        const member = Object.getOwnPropertyDescriptor(base, name);
        if (member) { Object.defineProperty(own, name, member); break; }
      }
    }
  });
  const viewer = async () => {
    const other = await page.context().newPage();
    viewers.push(other);
    await other.setViewportSize({ width: 1440, height: 900 });
    await visit(other, detailPath);
    await show(other, "Desktop");
    return other;
  };
  try {
    let started = Date.now();
    if (!(await holds("desktop-start", [
      inTime,
      ["started", async () => {
        await ownSocketMembers();
        await show(page, "Desktop");
        await reaches(page, "stopped");
        await button(panel, "Start desktop").click();
      }],
      ["connected", () => reaches(page, "connected", DESKTOP_START_MS)],
      ["fills", async () => expect((await canvas.boundingBox())?.width ?? 0).toBeGreaterThan(200)],
    ]))) return;
    passed("desktop-start", started);
    started = Date.now();
    if (await holds("desktop-input", [
      inTime,
      // Printed in two parts, so the command's own echo is not the marker.
      ["terminal-opened", async () => {
        await show(page, "Terminal");
        await send("DISPLAY=:1 setsid xfce4-terminal --disable-server >/dev/null 2>&1 </dev/null & " +
          "DISPLAY=:1 timeout 20 xdotool search --sync --class xfce4-terminal windowactivate --sync && " +
          "printf '__UX_DESKTOP_%s__\\n' RAISED");
        await expect(rows).toContainText("__UX_DESKTOP_RAISED__", { timeout: DESKTOP_CONNECT_MS });
      }],
      ["reconnected", async () => {
        await show(page, "Desktop");
        await reaches(page, "connected");
      }],
      ["typed", async () => {
        await keys("echo __UX_DESKTOP_TYPED__ > /tmp/ux-desktop-typed");
        await page.keyboard.press("Enter");
      }],
      ["copy-enabled", async () => {
        await keys("clear; printf '__UX_DESKTOP_%s__\\n' COPIED");
        await page.keyboard.press("Enter");
        await page.keyboard.press("Control+Shift+A");
        await page.keyboard.press("Control+Shift+C");
        await expect(button(panel, "Copy from desktop")).toBeEnabled({ timeout: 10_000 });
      }],
      // The keys arrive before the shell prints the marker, and the desktop's
      // clipboard reaches the page a moment after it changes, so each try
      // selects and copies the terminal's text again.
      ["copied", () => expect.poll(async () => {
        await canvas.focus();
        await page.keyboard.press("Control+Shift+A");
        await page.keyboard.press("Control+Shift+C");
        await button(panel, "Copy from desktop").click();
        return page.evaluate(() => navigator.clipboard.readText());
      }, { timeout: 10_000 }).toContain("__UX_DESKTOP_COPIED__")],
      ["paste-note", async () => {
        await page.evaluate(() => navigator.clipboard.writeText("__UX_DESKTOP_PASTED__"));
        await button(panel, "Paste to desktop").click();
        await expect(panel.locator("[data-desktop-note]")).toHaveText("Pasted to the desktop.");
      }],
      // Typed straight after the paste, as a person types: the panel sends the
      // text with its announcement, so the terminal's paste lands before the
      // keys that follow (#6065).
      ["pasted", async () => {
        await keys("echo ");
        await page.keyboard.press("Control+Shift+V");
        await keys(" > /tmp/ux-desktop-pasted");
        await page.keyboard.press("Enter");
      }],
    ])) passed("desktop-input", started);
    started = Date.now();
    if (await holds("desktop-viewers", [
      inTime,
      ["second", async () => reaches(await viewer(), "connected")],
      ["third", async () => reaches(await viewer(), "connected")],
      ["fourth", async () => reaches(await viewer(), "connected")],
      ["fifth-refused", async () => reaches(await viewer(), "lost")],
      ["limit-named", () => expect(viewers[3].locator("[data-desktop-status]"))
        .toHaveText(/^4 viewers already watch this desktop/)],
    ])) passed("desktop-viewers", started);
    for (const other of viewers.splice(0)) await other.close();
    started = Date.now();
    if (await holds("desktop-stop", [
      inTime,
      ["stopped", async () => {
        await button(panel, "Stop desktop").click();
        await reaches(page, "stopped", 60_000);
      }],
    ])) passed("desktop-stop", started);
    started = Date.now();
    if (await holds("desktop-reached", [
      inTime,
      ["typed", async () => {
        await show(page, "Terminal");
        await send("cat /tmp/ux-desktop-typed /tmp/ux-desktop-pasted");
        await expect(rows).toContainText("__UX_DESKTOP_TYPED__");
      }],
      ["pasted", () => expect(rows).toContainText("__UX_DESKTOP_PASTED__")],
    ])) passed("desktop-reached", started);
  } finally {
    for (const other of viewers) await other.close().catch(() => {});
    // The stages after these use the terminal.
    await show(page, "Terminal").catch(() => {});
  }
}

export type DevUxWalkthroughSlice = "all" | "core" | "pages" | "terminal" | "lifecycle";

export async function runDevUxWalkthrough(page: Page, options: {
  slug: string; userId: string; orgId: string; owned: OwnedUxSandbox; deadline: number;
  own: () => OwnedUxSandbox; slice?: DevUxWalkthroughSlice;
}): Promise<void> {
  const { slug, userId, orgId, owned, deadline, own } = options;
  const slice: DevUxWalkthroughSlice = options.slice ?? "all";
  page.setDefaultTimeout(15_000);
  page.setDefaultNavigationTimeout(30_000);
  // Terminal sockets pass through unchanged. The reconnect journey drops the
  // selected one, as a lost connection does: the page offers no Disconnect.
  // Closing a routed socket's server side never reaches the page, so the drop
  // closes the page's side (as an abnormal close) and then the server's.
  const terminalSockets: Array<{ sessionId: string | null; page: WebSocketRoute; server: WebSocketRoute }> = [];
  await page.routeWebSocket("**/terminal?**", (socket) => {
    terminalSockets.push({
      sessionId: new URL(socket.url()).searchParams.get("session_id"),
      page: socket,
      server: socket.connectToServer(),
    });
  });
  const socketsOf = (id: string | null) => terminalSockets.filter((socket) => socket.sessionId === id);
  if (slice === "lifecycle" || slice === "terminal") {
    await page.setViewportSize({ width: 1440, height: 900 });
    await visit(page, `/${slug}/new/`);
  } else {
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 });
      await stage(`account-home-${width}`, () => accountHome(page, slug));
      await credentials(page, slug, width);
      await settings(page, slug, width);
      if (width === 1440) {
        await updatesLink(page);
        await networkPolicies(page, slug);
        await stage("settings-to-create-1440", async () => {
          // Personal pages visited directly carry no organization context, so
          // start from organization-scoped Settings, close the modal to return
          // to the organization Console, and open Create Machine from there.
          await visit(page, `/settings/?org=${slug}`);
          const modal = page.locator("dialog[data-settings-modal]");
          await expect(modal).toBeVisible();
          await modal.locator("[data-settings-modal-close]").click();
          await expect(page).toHaveURL(new RegExp(`/${slug}/$`));
          await page.getByRole("link", { name: "Create Machine", exact: true }).first().click();
          const form = page.locator("[data-environment-form]");
          await expect(form).toHaveAttribute("data-create-draft-actor", userId);
          await expect(form).toHaveAttribute("data-create-draft-organization", orgId);
        });
      }
      await createForm(page, slug, userId, orgId, width);
    }
    await page.setViewportSize({ width: 1440, height: 900 });
    if (slice === "pages") {
      return;
    }
  }
  let previewPattern = "";
  await stage("create-sandbox", async () => {
    await owned.admit(deadline);
    const form = page.locator("[data-environment-form]");
    const card = page.locator("#environment-create-card");
    await expect(form).toHaveAttribute("data-create-options-loading", "false", { timeout: 30_000 });
    previewPattern = ((await page.locator(".cw-preview-pattern").textContent()) ?? "").trim();
    await page.getByLabel("Name", { exact: true }).fill(owned.name);
    await openSandboxSection(page, "Resources");
    await card.getByLabel("CPU", { exact: true }).selectOption("1000");
    await card.getByLabel("Memory", { exact: true }).selectOption("2048");
    await card.getByLabel("Disk", { exact: true }).selectOption("10");
    // Create names the exact units the detail page and Resize show.
    for (const [field, unit] of [["CPU", "1 vCPU"], ["Memory", "2 GiB"], ["Disk", "10 GiB"]]) {
      await expect(card.getByLabel(field, { exact: true }).locator("option:checked")).toHaveText(unit);
    }
    await page.getByLabel("Delete after", { exact: true }).fill("1h");
    await returnToSandboxOverview(page, "Resources");
    await expect(sandboxSection(page, "Resources").locator("[data-sandbox-summary]")).toHaveText("1 vCPU · 2 GiB · 10 GiB disk");
    // Use the product's configured default image. Never inherit a saved source
    // selection or attach the dedicated account's existing secrets/providers.
    await openSandboxSection(page, "Runtime image");
    await page.locator("[data-reset-workspace-image]").click();
    expect(await card.locator("#environment-image").inputValue()).not.toBe("");
    await returnToSandboxOverview(page, "Runtime image");
    await openSandboxSection(page, "Credentials & secrets");
    await card.locator('input[name="profile_choice"][value=""]').check();
    await expect(card.locator('[name="credential_profile"]')).toHaveValue("");
    await expect(page.getByRole("combobox", { name: "Select a secrets project:", exact: true })).toHaveValue("");
    await expect(page.getByLabel("Personal secrets", { exact: false })).not.toBeChecked();
    await expect(page.getByLabel("Organization secrets", { exact: false })).not.toBeChecked();
    await returnToSandboxOverview(page, "Credentials & secrets");
    await expect(sandboxSection(page, "Credentials & secrets").locator("[data-sandbox-summary]")).toHaveText("");
    await expect(page.locator("[data-repository-row]")).toHaveCount(0);
    await expect(sandboxSection(page, "Ports")).toContainText("No preview ports");
  });
  // Time the backend start apart from the UI checks. The page opens its own
  // terminal once setup completes and the runtime is ready; New terminal is
  // enabled after that launch.
  let submitted = 0;
  let accepted = 0;
  await stage("create-submit", async () => {
    owned.beforeCreate();
    submitted = Date.now();
    await button(page, "Create Machine").click();
    // Create lands on the new Sandbox's page; terminal-readiness strips the
    // one-shot ?message=environment-created query parameter on mount (#7010).
    await expect(page).toHaveURL(/\/[0-9a-f-]{36}\/(?:\?message=environment-created)?$/);
    accepted = Date.now();
  });
  // This shape has no warm pool on Dev, so its start outlasts the landing
  // page's first paint and the list is there to check.
  const landed = Date.now();
  if (await holds("create-start-list", startListShown(page, "Sandbox creation started."))) passed("create-start-list", landed);
  const id = await owned.createdId(deadline);
  const detailPath = `/${slug}/${id}/`;
  const terminal = page.locator("[data-terminal-tab-panel]:not([hidden]) [data-terminal-root]");
  const rows = terminal.locator(".xterm-rows");
  const send = (command: string) => typeLine(page, command);
  let firstId: string | null = null;
  let pid = "";
  let job = "";
  // Backend start runs while the ownership lookup above resolves the ID, so
  // time it from acceptance rather than from this step's own start.
  await stage("create-to-terminal-enabled", async () => {
    await visit(page, detailPath);
    await expect(page.getByRole("tab", { name: "New tab", exact: true })).toBeVisible({ timeout: 240_000 });
    await expect(button(page, "New tab")).toBeEnabled({ timeout: 60_000 });
    await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]').click();
  }, accepted);
  const runLifecycleLiveState = async () => {
    await stage("lifecycle-live-state", async () => {
      await button(await workspaceMenu(page, "More actions"), "Stop").click();
      const stop = dialog(page, `Stop ${owned.name}?`);
      await expect(button(stop, "Cancel")).toBeFocused();
      // Each confirmation says what happens to processes, files and the deadline.
      for (const effect of ["Running processes and terminal sessions will end.", "Workspace files are kept",
        "Stopping does not cancel automatic deletion."]) await expect(stop).toContainText(effect);
      await button(stop, "Cancel").click();
      await expect(page.locator("[data-sandbox-state]")).toHaveText("running");
      // Stop and Start run in-place without a page reload, duplicate banners, or
      // ?message= redirects (#7010).
      await page.evaluate(() => { document.documentElement.dataset.uxLifecycleInPlace = "1"; });
      await button(await workspaceMenu(page, "More actions"), "Stop").click();
      await button(stop, "Stop Sandbox").click();
      await expect(stop).toBeHidden();
      await expect(page).toHaveURL(`${ORIGIN}${detailPath}`);
      await expect(page.locator("[data-sandbox-action-message]:visible")).toHaveCount(0);
      await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
      await expect(page.locator("[data-sandbox-state]")).toHaveText("stopped", { timeout: 120_000 });
      expect(await page.evaluate(() => document.documentElement.dataset.uxLifecycleInPlace)).toBe("1");
      await expect(page).toHaveURL(`${ORIGIN}${detailPath}`);
      await expect(page.locator("[data-sandbox-action-message]:visible")).toHaveCount(0);
      await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
      await expect(notice(page)).toBeVisible();
      await expect(notice(page)).toHaveAttribute("data-graphic", "stopped");
      await expect(noticeText(page)).toContainText("Files saved");
      await expect(page.locator('[data-sandbox-actions] > form [data-sandbox-action="start"]')).toBeHidden();
      await button(page, "Start Sandbox").click();
      await expect(page).toHaveURL(`${ORIGIN}${detailPath}`);
      await expect(page.locator("[data-sandbox-action-message]:visible")).toHaveCount(0);
      await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
      // This Sandbox's setup finished on its first run, so a restart shows the
      // start row alone, from the first paint until it runs.
      const restarted = Date.now();
      const shownAlone = await holds("lifecycle-live-state-start-list", [
        ...startListShown(page, "Sandbox start requested."),
        ["one-row", () => expect(startListRows(page)).toHaveText([START_ROW])],
      ]);
      await expect(page.locator("[data-sandbox-state]")).toHaveText("running", { timeout: 240_000 });
      expect(await page.evaluate(() => document.documentElement.dataset.uxLifecycleInPlace)).toBe("1");
      await expect(page).toHaveURL(`${ORIGIN}${detailPath}`);
      await expect(page.locator("[data-sandbox-action-message]:visible")).toHaveCount(0);
      await expect(page.locator("[data-sandbox-observation-status]")).toBeHidden();
      await expect(notice(page)).toBeHidden();
      await expect(button(page, "New tab")).toBeEnabled({ timeout: 60_000 });
      if (shownAlone && await holds("lifecycle-live-state-start-list", [
        ["one-row-kept", async () => expect(await startListRows(page).allTextContents()).toEqual([START_ROW])],
      ])) passed("lifecycle-live-state-start-list", restarted);
      await button(await workspaceMenu(page, "More actions"), "Delete").click();
      const deletion = dialog(page, `Delete ${owned.name}?`);
      await expect(button(deletion, "Cancel")).toBeFocused();
      await expect(deletion).toContainText("This permanently deletes the Sandbox and its workspace files.");
      await button(deletion, "Cancel").click();
      await button(await workspaceMenu(page, "More actions"), "Delete").click();
      await button(deletion, "Delete Sandbox").click();
      await expect(page).toHaveURL(`${ORIGIN}/${slug}/?message=environment-destroying&environment=${id}`);
      // Independent CLI finally cleanup proves terminal destruction, even when
      // the browser loses an acknowledgment. Do not equate this redirect to it.
    });
  };
  if (slice === "lifecycle") {
    await stage("terminal-attach", async () => {
      await attachedTerminal(page, 60_000);
    });
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: ORIGIN });
    await desktop(page, detailPath, rows, send);
    await runLifecycleLiveState();
    return;
  }
  // The page above joined the start part-way: it may hold the start row, the
  // setup steps still to come, or no list at all if the Sandbox already ran.
  const ran = Date.now();
  let listed: string[] = [];
  if (await holds("create-start-list-rows", [
    ["rows-read", async () => { listed = await startListRows(page).allTextContents(); }],
    ["no-repeat", async () => expect(new Set(listed).size).toBe(listed.length)],
    ["known-rows", async () => expect(listed.filter((row, index) => !(index === 0 && row === START_ROW) && !SETUP_ROWS.has(row))).toEqual([])],
  ])) passed("create-start-list-rows", ran);
  await stage("terminal-attach", async () => {
    await attachedTerminal(page, 60_000);
    firstId = await page.getByRole("tabpanel").getAttribute("data-terminal-session-id");
    expect(firstId).toBeTruthy();
  });
  await rowMenu(page, slug, owned.name);
  passed("create-to-terminal", submitted);
  const failing = await page.context().newPage();
  const installing = own();
  const cloning = own();
  let installPath = "";
  let clonePath = "";
  // These checks held on Dev deliveries once a quick Retry's list was fixed
  // (#4767), so a miss now fails the walk. Each is still reported by `holds`
  // and the rest still run, so both Sandboxes are deleted and every miss is
  // named; the walk fails at the end with the first.
  const missed: string[] = [];
  const retryHolds = async (name: string, expectations: Expectation[]) => {
    const held = await holds(name, expectations);
    if (!held) missed.push(name);
    return held;
  };
  await failing.setViewportSize({ width: 1440, height: 900 });
  const retryCreated = Date.now();
  if (await retryHolds("setup-retry-create", [
    ["install-created", async () => {
      installPath = await createFailingSetup(failing, slug, installing, deadline, { install: `test -f ${SETUP_FIXED}` });
    }],
    ["clone-created", async () => {
      clonePath = await createFailingSetup(failing, slug, cloning, deadline, { repository: MISSING_REPOSITORY });
    }],
  ])) passed("setup-retry-create", retryCreated);
  await stage("terminal-colors-copy", async () => {
    await send("export CW_UX_SESSION=preserved; printf '\\033[31m__UX_RED__\\033[0m\\n__UX_COPY__\\n__UX_PID__%s__\\n' \"$$\"");
    await expect(rows).toContainText(/__UX_PID__\d+__/);
    pid = /__UX_PID__(\d+)__/.exec(await rows.innerText())![1];
    await expect(rows.getByText("__UX_RED__", { exact: true })).toHaveCSS("color", "rgb(204, 0, 0)");
    await expect(rows).toHaveCSS("font-family", /Geist Mono/);
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: ORIGIN });
    const bounds = (await rows.getByText("__UX_COPY__", { exact: true }).boundingBox())!;
    await page.mouse.move(bounds.x, bounds.y + bounds.height / 2);
    await page.mouse.down();
    await page.mouse.move(bounds.x + bounds.width, bounds.y + bounds.height / 2, { steps: 12 });
    await page.mouse.up();
    await button(await workspaceMenu(page, "Terminal actions"), "Copy selection").click();
    await expect(page.locator("[data-terminal-session-status]:not([hidden]) [data-terminal-copy-status]")).toHaveText("Selection copied.");
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("__UX_COPY__");
  });
  const rename = dialog(page, "Rename terminal");
  const close = dialog(page, "Close terminal?");
  let secondId: string | null = null;
  await stage("terminal-tabs-job", async () => {
    // The job must outlive every terminal stage below, including slow
    // attaches; the disposable Sandbox is destroyed at the end of the run.
    await send("cd /tmp; sleep 3600 & CW_UX_JOB=$!; printf '__UX_JOB__%s__\\n' \"$CW_UX_JOB\"");
    await expect(rows).toContainText(/__UX_JOB__\d+__/);
    job = /__UX_JOB__(\d+)__/.exec(await rows.innerText())![1];
  });
  await stage("terminal-tabs-rename", async () => {
    await button(await workspaceMenu(page, "Terminal actions"), "Rename terminal").click();
    await rename.getByLabel("Terminal name", { exact: true }).fill("UX shell");
    await button(rename, "Save name").click();
  });
  await stage("terminal-tabs-navigation", async () => {
    await visit(page, `/settings/?org=${slug}`);
    await visit(page, detailPath);
    await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", firstId!);
    await expect(rows).toContainText(`__UX_PID__${pid}__`);
    await attachedTerminal(page, TERMINAL_ATTACH_MS);
  });
  await stage("terminal-tabs-second", async () => {
    await button(page, "New tab").click();
    await page.locator('[data-home-tab-panel]:not([hidden]) [data-home-open="terminal"]').click();
    await expect(page.getByRole("tab", { name: "New tab", exact: true })).toHaveCount(0, { timeout: TERMINAL_ATTACH_MS });
    await expect(page.getByRole("tab")).toHaveCount(2);
    await attachedTerminal(page, TERMINAL_ATTACH_MS);
    secondId = await page.getByRole("tabpanel").getAttribute("data-terminal-session-id");
    expect(secondId).toBeTruthy();
    expect(secondId).not.toBe(firstId);
    await send("printf '__UX_SECOND__%s__%s__\\n' \"${CW_UX_SESSION-unset}\" \"$$\"");
    await expect(rows).toContainText(/__UX_SECOND__unset__\d+__/);
    expect(/__UX_SECOND__unset__(\d+)__/.exec(await rows.innerText())![1]).not.toBe(pid);
  });
  await stage("terminal-tabs-reload", async () => {
    await button(await workspaceMenu(page, "Terminal actions"), "Rename terminal").click();
    await rename.getByLabel("Terminal name", { exact: true }).fill("UX logs");
    await button(rename, "Save name").click();
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.getByRole("tab")).toHaveText(["UX shell", "UX logs"]);
    await expect(page.getByRole("tab", { name: "UX logs", exact: true })).toHaveAttribute("aria-selected", "true");
    await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", secondId!);
  });
  // Each step of the reconnect journey reports itself, so a Dev failure
  // names the step rather than the whole journey.
  await stage("terminal-tabs-reconnect-select", async () => {
    await page.getByRole("tab", { name: "UX shell", exact: true }).click();
  });
  // A restored tab may still be attaching after the reload. The replay
  // follows the socket's opening; a drop before it leaves nothing on screen
  // for the next step to find retained.
  await stage("terminal-tabs-reconnect-attached", async () => {
    await attachedTerminal(page, TERMINAL_ATTACH_MS);
    await expect(rows).toContainText(`__UX_PID__${pid}__`);
  });
  // The connection drops and the tab re-attaches by itself to the same shell.
  await stage("terminal-tabs-reconnect-drop", async () => {
    const selected = await page.getByRole("tabpanel").getAttribute("data-terminal-session-id");
    const before = socketsOf(selected);
    expect(before.length, "the selected terminal's socket").toBeGreaterThan(0);
    const dropped = before.at(-1)!;
    await dropped.page.close({ code: 1011, reason: "walkthrough connection drop" });
    await dropped.server.close({ code: 1000, reason: "walkthrough connection drop" });
    await expect.poll(() => socketsOf(selected).length, { timeout: TERMINAL_ATTACH_MS }).toBeGreaterThan(before.length);
  });
  await stage("terminal-tabs-reconnect-retained", async () => {
    await expect(rows).toContainText(`__UX_PID__${pid}__`);
  });
  await stage("terminal-tabs-reconnect-attach", async () => {
    await attachedTerminal(page, TERMINAL_ATTACH_MS);
  });
  // Extract the first running job PID portably across bash (`jobs -p` prints
  // only the PID) and zsh (`jobs -p` prints `[N] + PID running ...`, and
  // rejects bash's `-r` flag).
  const firstJobPid = "$(jobs -p | awk '{for(i=1;i<=NF;i++)if($i~/^[0-9]+$/){print $i;exit}}')";
  await stage("terminal-tabs-reconnect-shell", async () => {
    // Always print, so a changed shell reports a mismatch instead of silence.
    await send(`printf '__UX_RESUMED__%s__%s__%s__%s__%s__\\n' "$CW_UX_SESSION" "$$" "$PWD" "$CW_UX_JOB" "$(test "${firstJobPid}" = "$CW_UX_JOB" && kill -0 "$CW_UX_JOB" 2>/dev/null && echo alive || echo gone)"`);
    try {
      await expect(rows).toContainText(`__UX_RESUMED__preserved__${pid}__/tmp__${job}__alive__`);
    } catch {
      throw new DevUxError(`terminal-tabs-reconnect-shell-${await shellFailure(page, rows, "__UX_RESUMED__%s", /__UX_RESUMED__(?!%s)/)}`);
    }
  });
  await stage("terminal-tabs-switch", async () => {
    await page.getByRole("tab", { name: "UX shell", exact: true }).press("ArrowRight");
    await expect(page.getByRole("tab", { name: "UX logs", exact: true })).toBeFocused();
    await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", secondId!);
  });
  await stage("terminal-tabs-close", async () => {
    // Each tab carries its own close button, named for the tab.
    await button(page, "Close UX logs").click();
    await button(close, "Cancel").click();
    await expect(page.getByRole("tab")).toHaveCount(2);
    await button(page, "Close UX logs").click();
    await button(close, "Close terminal").click();
  });
  await stage("terminal-tabs-survivor-tab", async () => {
    await expect(page.getByRole("tab")).toHaveCount(1);
    await expect(page.getByRole("tabpanel")).toHaveAttribute("data-terminal-session-id", firstId!);
  });
  await stage("terminal-tabs-survivor-connected", async () => {
    await attachedTerminal(page, TERMINAL_ATTACH_MS);
  });
  // Closing the confirmation dialog must leave keyboard input with the
  // surviving terminal before anything is typed into it.
  await stage("terminal-tabs-survivor-focus", async () => {
    await terminal.locator("textarea").focus();
    await expect(terminal.locator("textarea")).toBeFocused();
  });
  await stage("terminal-tabs-survivor-shell", async () => {
    // Always print, so a changed shell reports a mismatch instead of silence.
    await send(`printf '__UX_SURVIVOR__%s__%s__%s__%s__%s__%s__\\n' "$CW_UX_SESSION" "$$" "$PWD" "$CW_UX_JOB" "${firstJobPid}" "$(kill -0 "$CW_UX_JOB" 2>/dev/null && echo alive || echo gone)"`);
    try {
      await expect(rows).toContainText(`__UX_SURVIVOR__preserved__${pid}__/tmp__${job}__${job}__alive__`);
    } catch {
      throw new DevUxError(`terminal-tabs-survivor-shell-${await shellFailure(page, rows, "__UX_SURVIVOR__%s", /__UX_SURVIVOR__(?!%s)/)}`);
    }
  });
  await stage("terminal-tabs-mobile-fit", async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await fits(page);
    await expect.poll(async () => (await terminal.boundingBox())?.height ?? 0, { timeout: 5_000 }).toBeGreaterThanOrEqual(180);
    await page.setViewportSize({ width: 1440, height: 900 });
  });
  await themes(page, terminal, rows, { slug, detailPath, sessionId: firstId!, pid, send });
  // Same bounded synthetic server as commodity smoke; never serve files or
  // attach provider credentials. Destroying this owned Sandbox cleans it up.
  const canary = "codewire-dev-ux-preview";
  const before = page.url();
  // #sandbox-ports updates its aria-labelledby heading when drilling into a
  // sub-screen, so address the dialog by its stable ID rather than its title.
  const editDialog = page.locator("#sandbox-ports");
  const editTitle = editDialog.locator("[data-workspace-settings-title]");
  const editBack = editDialog.locator("[data-workspace-back]");
  const editRow = (key: string) => editDialog.locator(`[data-workspace-detail-open="${key}"]`);
  const port = editDialog.locator(".cw-port-row", { has: page.getByText("ux-preview", { exact: true }) });
  let preview = "";
  await stage("ports-preview-server", async () => {
    await send(`node -e 'require("http").createServer((q,s)=>{s.writeHead(200,{"content-type":"text/plain","cache-control":"no-store"});s.end("${canary}")}).listen(8080,"0.0.0.0")' >/dev/null 2>&1 &`);
    await send(`for i in 1 2 3 4 5; do test "$(curl -fsS --max-time 2 http://127.0.0.1:8080)" = "${canary}" && { printf '__UX_PREVIEW_%s__\\n' ready; break; }; sleep 1; done`);
    await expect(rows).toContainText("__UX_PREVIEW_ready__");
  });
  await stage("ports-preview-add", async () => {
    await button(page, "Edit").click();
    await expect(editDialog).toBeVisible();
    // Edit Machine shares Create Machine's fixed header, close button, top pill
    // bar (Resources & Privacy), and row order, with no bottom Done bar (#7385).
    await expect(editTitle).toHaveText("Edit Machine");
    await expect(editBack).toBeHidden();
    await expect(button(editDialog, "Close Edit Machine")).toBeVisible();
    await expect(editDialog.locator("footer.cw-dialog-actions")).toHaveCount(0);
    await expect(editRow("ports")).toContainText("No preview ports");
    await expect(editRow("resources")).toContainText("1 vCPU · 2 GiB · 10 GiB");
    await editDialog.evaluate((node) => Promise.all(node.getAnimations().map((animation) => animation.finished.catch(() => {}))));
    const editTop = (locator: Locator) => locator.evaluate((node) => {
      const body = node.closest(".cw-drawer-body");
      const origin = body ? body.getBoundingClientRect().top - body.scrollTop : 0;
      return node.getBoundingClientRect().top - origin;
    });
    const editLaunchBar = editDialog.locator("[data-launch-bar]");
    for (const key of ["resources", "privacy"]) {
      await expect(editLaunchBar.locator(`[data-workspace-detail-open="${key}"]`)).toBeVisible();
    }
    const editOrder: number[] = [await editTop(editLaunchBar)];
    for (const key of ["sources", "network", "ports"]) {
      await expect(editRow(key)).toBeVisible();
      editOrder.push(await editTop(editRow(key)));
    }
    if (await editRow("tailscale").count()) {
      await expect(editRow("tailscale")).toBeVisible();
      editOrder.push(await editTop(editRow("tailscale")));
    }
    expect(editOrder.every((y, i) => (i === 0 ? y > 0 : y > editOrder[i - 1]))).toBe(true);
    // Drill into Credentials & secrets: fixed header updates, inline subheader
    // stays hidden, and restart confirmation sits alongside Save sources.
    await editRow("sources").click();
    await expect(editTitle).toHaveText("Credentials & secrets");
    await expect(editBack).toBeVisible();
    await expect(editDialog.locator('[data-workspace-detail="sources"] .cw-sandbox-subpage-header')).toBeHidden();
    await expect(editDialog.locator('[data-workspace-detail="sources"] footer.cw-sandbox-inline-actions [name="allow_restart"]')).toBeVisible();
    await expect(button(editDialog, "Save sources")).toBeVisible();
    await editBack.click();
    await expect(editTitle).toHaveText("Edit Machine");
    // Drill into Resources: embedded Resize mounts inside Edit Machine with
    // current resources selected and no duplicate Cancel bar, then detaches on Back.
    await editRow("resources").click();
    await expect(editTitle).toHaveText("Resources");
    await expect(editBack).toBeVisible();
    await expect(editDialog.locator('[data-workspace-detail="resources"] .cw-sandbox-subpage-header')).toBeHidden();
    const editResources = editDialog.locator('[data-workspace-detail="resources"]');
    await expect(editResources).toContainText("Some changes require a restart.");
    await expect(editResources.getByLabel("CPU", { exact: true }).locator("option:checked")).toHaveText("1 vCPU");
    await expect(editResources.getByLabel("Memory", { exact: true }).locator("option:checked")).toHaveText("2 GiB");
    await expect(editResources.getByLabel("Disk (GiB)", { exact: true })).toHaveValue("10");
    await expect(editResources.locator("[data-resize-cancel]")).toBeHidden();
    await expect(editResources.locator("[data-resize-review]")).toBeVisible();
    await editBack.click();
    await expect(editTitle).toHaveText("Edit Machine");
    // Ports follow Network policy and open their own screen with Back and Close
    // in the fixed header.
    await editRow("ports").click();
    await expect(editTitle).toHaveText("Ports");
    await expect(editBack).toBeVisible();
    await expect(editDialog.locator('[data-workspace-detail="ports"] .cw-sandbox-subpage-header')).toBeHidden();
    await expect(button(editDialog, "Close Edit Machine")).toBeVisible();
    await expect(editDialog.getByLabel("Internal port", { exact: true })).toBeVisible();
    await editDialog.getByLabel("Internal port", { exact: true }).fill("8080");
    await editDialog.getByLabel("Preview label", { exact: true }).fill("ux-preview");
    await expect(editDialog.getByLabel("Who can open the preview?", { exact: true })).toHaveValue("creator");
    await button(editDialog, "Add port").click();
    await expect(port).toContainText("8080 · Sandbox creator");
  });
  await stage("ports-preview-url", async () => {
    const open = port.getByRole("link", { name: "Open preview", exact: true });
    preview = (await open.getAttribute("href")) ?? "";
    const expected = new URL(previewPattern.replace("{label}", "ux-preview").replace("{sandbox-id-prefix}", id.slice(0, 5)));
    expect(expected.protocol).toBe("https:");
    expect(expected.hostname.startsWith(`ux-preview-${id.slice(0, 5)}-${slug}.`)).toBe(true);
    expect(new URL(preview).href).toBe(expected.href);
    await button(port, "Copy URL").click();
    await expect(port.locator("[data-preview-copy-status]")).toHaveText("Preview URL copied.");
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(preview);
  });
  // Isolated request context has no browser cookies. Do not follow login
  // redirects, inject auth across domains, or change the preview to public.
  const anonymous = await request.newContext();
  let previewPage: Page | undefined;
  try {
    await stage("ports-preview-denied", async () => {
      const denied = await anonymous.get(preview, { maxRedirects: 0, timeout: 15_000 });
      expect([302, 303, 401, 403]).toContain(denied.status());
      expect(await denied.text()).not.toContain(canary);
    });
    // #2142: a signed-in creator opens the private preview directly, with no
    // confirmation; its scoped cookie works only while this session is live.
    // Each step is its own stage so a Dev failure names where it stopped.
    await stage("ports-preview-open", async () => {
      const opened = page.waitForEvent("popup");
      await port.getByRole("link", { name: "Open preview", exact: true }).click();
      previewPage = await opened;
    });
    await stage("ports-preview-handoff", async () => {
      await expect(previewPage!).toHaveURL(new URL(preview).href, { timeout: 30_000 });
    });
    await stage("ports-preview-content", async () => {
      await expect(previewPage!.locator("body")).toHaveText(canary);
    });
    await stage("ports-preview-reload", async () => {
      await previewPage!.reload({ waitUntil: "domcontentloaded" });
      await expect(previewPage!).toHaveURL(new URL(preview).href);
      await expect(previewPage!.locator("body")).toHaveText(canary);
    });
    await stage("ports-preview-removed", async () => {
      await button(port, "Remove ux-preview preview").click();
      await expect(port).toHaveCount(0);
      const removed = await anonymous.get(preview, { maxRedirects: 0, timeout: 15_000 });
      expect(removed.status()).toBe(404);
      expect(await removed.text()).not.toContain(canary);
    });
    // Removing the port revokes the open browser preview as well.
    await stage("ports-preview-revoked", async () => {
      const revoked = await previewPage!.reload({ waitUntil: "domcontentloaded" });
      expect(revoked?.status()).toBe(404);
      await expect(previewPage!.locator("body")).not.toContainText(canary);
    });
  } finally {
    await previewPage?.close();
    await anonymous.dispose();
  }
  await stage("ports-close", async () => {
    await editBack.click();
    await expect(editTitle).toHaveText("Edit Machine");
    await expect(editRow("ports")).toContainText("No preview ports");
    await button(editDialog, "Close Edit Machine").click();
    await expect(editDialog).toBeHidden();
    expect(page.url()).toBe(before);
    // The dialog must leave the live terminal intact. Check its latest
    // output: earlier lines may have scrolled out of the visible rows.
    await expect(rows).toContainText("__UX_PREVIEW_ready__");
    await attachedTerminal(page, TERMINAL_ATTACH_MS);
  });
  // More actions lists Edit (ports, network, size, etc.) first, then Open in VS
  // Code (with its icon saying it opens outside the page), with Stop and Delete
  // (Resize lives inside Edit -> Resources; inline metadata lives in the unified
  // Info panel #sandbox-details-card; #7895).
  await stage("sandbox-menu", async () => {
    const sandboxMenu = await workspaceMenu(page, "More actions");
    await expect(sandboxMenu.locator(".cw-workspace-details")).toHaveCount(0);
    const items = sandboxMenu.locator(":scope > .cw-menu-panel > .cw-menu-item:visible");
    const open = sandboxMenu.getByRole("link", { name: "Open in VS Code", exact: true });
    await expect(items.nth(0)).toContainText("Edit");
    await expect(button(sandboxMenu, "Edit")).toBeVisible();
    await expect(items.nth(1)).toHaveText("Open in VS Code");
    await expect(open).toHaveAttribute("href", /^vscode:\/\//);
    await expect(open.locator('svg[aria-hidden="true"] use')).toHaveAttribute("href", /#icon-external$/);
    await expect(button(sandboxMenu, "Stop")).toBeVisible();
    await expect(button(sandboxMenu, "Delete")).toBeVisible();
    await expect(button(sandboxMenu, "Resize")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Refresh sandbox status/ })).toHaveCount(0);
    await page.keyboard.press("Escape");
    const titleTrigger = page.locator(".cw-workspace-title h1 > .cw-workspace-title-trigger");
    await titleTrigger.hover();
    const detailsCard = page.locator("#sandbox-details-card");
    await expect(detailsCard).toBeVisible();
    const cardDetails = detailsCard.locator(".cw-workspace-details");
    await expect(cardDetails.locator(".cw-menu-heading")).toHaveCount(0);
    for (const label of ["Preset", "Resources", "Credential profile", "Secrets", "Network policy", "Mesh Network", "Created", "Running time", "ID"]) {
      await expect(cardDetails.locator("dt").filter({ hasText: label })).toHaveCount(1);
    }
    await page.keyboard.press("Escape");
    await expect(detailsCard).toBeHidden();
  });
  await stage("resize-dismissal", async () => {
    // The detail page shows the exact resources and the scheduled deletion
    // that Delete after = 1h requested.
    await expect(page.locator("[data-sandbox-resources]")).toHaveText(["1 vCPU · 2 GiB · 10 GiB", "1 vCPU · 2 GiB · 10 GiB"]);
    const deadline = Date.parse((await page.locator("[data-sandbox-lifetime] time").getAttribute("datetime")) ?? "");
    expect(deadline).toBeGreaterThan(Date.now());
    expect(deadline).toBeLessThanOrEqual(Date.now() + 65 * 60_000);
    const sandboxMenu = await workspaceMenu(page, "More actions");
    await button(sandboxMenu, "Edit").click();
    await expect(editDialog).toBeVisible();
    await editRow("resources").click();
    const editResources = editDialog.locator('[data-workspace-detail="resources"]');
    // Resize offers Create's choices with the current resources selected.
    await expect(editResources).toContainText("Some changes require a restart.");
    await expect(editResources.getByLabel("CPU", { exact: true }).locator("option:checked")).toHaveText("1 vCPU");
    await expect(editResources.getByLabel("Memory", { exact: true }).locator("option:checked")).toHaveText("2 GiB");
    await expect(editResources.getByLabel("Disk (GiB)", { exact: true })).toHaveValue("10");
    await page.mouse.click(2, 2);
    await expect(editDialog).not.toBeVisible();
    await expect(button(sandboxMenu, "Edit")).toBeFocused();
  });
  const runSetupRetry = async () => {
    // Each check runs only on what the one before it showed: a Retry needs
    // the failed Sandbox, and the list needs the Retry.
    let started = Date.now();
    const install = !!installPath
      && await retryHolds("setup-retry-banner", failedOpen(failing, installPath, "Running install command"));
    if (install) passed("setup-retry-banner", started);
    started = Date.now();
    const resumed = install && await retryHolds("setup-retry-resume", [
      ["fixed", async () => {
        await typeLine(failing, `touch ${SETUP_FIXED} && printf '__UX_%s__\\n' FIXED`);
        await expect(failing.locator("[data-terminal-tab-panel]:not([hidden]) .xterm-rows")).toContainText("__UX_FIXED__");
      }],
      ["retried", async () => {
        // A Retry returns to this same page, so wait for the page it returns to.
        await Promise.all([
          failing.waitForEvent("framenavigated", (frame) => frame === failing.mainFrame()),
          button(notice(failing), "Retry setup").click(),
        ]);
        await failing.waitForLoadState("domcontentloaded");
      }],
      // The banner says "Setting up" while the Retry runs, and goes once setup
      // completes; a Sandbox ready with nothing to say shows no notice.
      ["ready", async () => {
        await expect(notice(failing)).toBeHidden({ timeout: 120_000 });
        await expect(failing.locator("[data-sandbox-state]")).toHaveText("running");
        await expect(button(failing, "New tab")).toBeEnabled({ timeout: 60_000 });
      }],
    ]);
    if (resumed) passed("setup-retry-resume", started);
    // The list keeps its rows once the Sandbox is ready, a Retry that ends
    // before the page follows it included (#6034).
    started = Date.now();
    let labels: string[] = [];
    if (resumed && await retryHolds("setup-retry-resume-list", [
      ["retry-heading", () => expect(failing.locator("[data-setup-progress] h2")).toHaveText("Retrying setup")],
      ["install-ran", async () => {
        labels = await setupRows(failing).locator(":scope > .cw-setup-row > .cw-setup-stage-label").allTextContents();
        expect(labels.indexOf("Running install command")).toBeGreaterThan(0);
        await expect(setupRows(failing).nth(labels.indexOf("Running install command")))
          .toHaveAttribute("data-state", "completed");
      }],
      // The steps before install were done on the failed run and are not run again.
      ["earlier-done", async () => {
        for (const row of (await setupRows(failing).all()).slice(0, labels.indexOf("Running install command"))) {
          await expect(row).toHaveAttribute("data-instant", "");
        }
      }],
    ])) passed("setup-retry-resume-list", started);
    else if (resumed) {
      // What the list held, by fixed step names and states only.
      const rows = await setupRows(failing).evaluateAll((items) => items.map((item) => ({
        label: item.querySelector(":scope > .cw-setup-row > .cw-setup-stage-label")?.textContent ?? "",
        state: item.getAttribute("data-state") ?? "",
        instant: item.hasAttribute("data-instant"),
      })));
      console.error(`[dev-ux] setup-retry-resume-list:rows ${setupRowsSeen(rows)}`);
    }
    started = Date.now();
    const reclone = dialog(failing, "Retry cloning?");
    if (clonePath && await retryHolds("setup-retry-reclone", [
      ...failedOpen(failing, clonePath, "Cloning repositories"),
      // The reason is ours and names the project's host (#5053).
      ["host-named", () => expect(noticeText(failing)).toContainText(`: ${new URL(ORIGIN).host} `)],
      ["asked", async () => {
        await button(notice(failing), "Retry setup").click();
        // The server refuses to clone again unasked and returns with its question.
        await expect(failing).toHaveURL(`${ORIGIN}${clonePath}?confirm=reclone`);
        await expect(reclone).toBeVisible();
      }],
      ["cancelled", async () => {
        await button(reclone, "Cancel").click();
        await expect(reclone).toBeHidden();
        await expect(noticeText(failing)).toHaveText(/^Setup failed at Cloning repositories: /);
      }],
    ])) passed("setup-retry-reclone", started);
    // Deleting both here starts their destruction together; the harness's own
    // cleanup then confirms each by its ID, whatever happened above.
    const remove = (path: string, name: string) => async () => {
      await visit(failing, path);
      await button(await workspaceMenu(failing, "More actions"), "Delete").click();
      await button(dialog(failing, `Delete ${name}?`), "Delete Sandbox").click();
      await expect(failing).toHaveURL(`${ORIGIN}/${slug}/?message=environment-destroying&environment=${path.split("/")[2]}`);
    };
    started = Date.now();
    const deletions: Expectation[] = [];
    if (clonePath) deletions.push(["clone-deleted", remove(clonePath, cloning.name)]);
    if (installPath) deletions.push(["install-deleted", remove(installPath, installing.name)]);
    if (deletions.length && await retryHolds("setup-retry-delete", deletions)) passed("setup-retry-delete", started);
    await failing.close();
  };
  if (slice !== "core" && slice !== "terminal") {
    await desktop(page, detailPath, rows, send);
    await runLifecycleLiveState();
  }
  // Keep the setup-retry tab visible before visiting failing Sandboxes so
  // terminal-readiness.js does not stay paused on document.hidden after
  // desktop() opens and closes viewer tabs.
  await failing.bringToFront();
  await runSetupRetry();
  if (missed.length) throw new DevUxError(missed[0]);
}
