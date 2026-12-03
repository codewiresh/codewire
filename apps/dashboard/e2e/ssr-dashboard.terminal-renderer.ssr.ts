import { artifactScreenshot, expect, test } from "./helpers/fixture-test";

// Focused rendered-fixture proof using the existing Playwright runner and
// checked-in `make design-system` topology. The real sandbox lifecycle test
// separately covers transport; this preview never pretends to be a backend.
test.use({ storageState: { cookies: [], origins: [] } });

test("ports load in place and late dismissed responses cannot redirect or replace current content", { tag: "@mobile" }, async ({ page }) => {
  const designOrigin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!designOrigin, "Run make design-system for the focused fixture check");
  await page.goto(`${designOrigin}/reference/fixtures/terminal.html`);
  const originalUrl = page.url();
  const terminal = await page.locator("[data-terminal-root]").elementHandle();
  const ports = page.getByRole("button", { name: "Ports", exact: true });
  const dialog = page.getByRole("dialog", { name: "Ports · Example Sandbox", exact: true });
  await ports.click();
  await expect(dialog.getByText("Internal port 3000 · Sandbox creator", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("link", { name: "Open preview" })).toHaveAttribute("href", "https://web-5d1db-example.preview.example.test");
  expect(await dialog.evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
  await artifactScreenshot(page, "ports-dialog.png");
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  let releaseStale: (() => void) | undefined;
  let requests = 0;
  await page.route("**/reference/fixtures/terminal-ports.html", async (route) => {
    requests += 1;
    if (requests === 1) {
      await new Promise<void>((resolve) => { releaseStale = resolve; });
      await route.fulfill({ status: 200, headers: { "HX-Redirect": "/stale-dialog-must-not-navigate", "X-Stale-Fixture": "true" }, body: "<p>Stale response</p>" });
    } else await route.continue();
  });
  await ports.click();
  await expect.poll(() => Boolean(releaseStale)).toBe(true);
  await expect(page.locator("#sandbox-ports-content")).toHaveJSProperty("inert", true);
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await ports.click();
  const staleResponse = page.waitForResponse((response) => response.headers()["x-stale-fixture"] === "true");
  releaseStale!();
  await staleResponse;
  // HTMX serializes requests from the same dialog element. The queued fresh
  // request runs after the obsolete response has been suppressed.
  await expect.poll(() => requests).toBe(2);
  await expect(page.locator("#sandbox-ports-content")).toHaveJSProperty("inert", false);
  await expect(dialog.getByText("Internal port 3000 · Sandbox creator", { exact: true })).toBeVisible();
  await expect(page.getByText("Stale response", { exact: true })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await page.unroute("**/reference/fixtures/terminal-ports.html");
  await page.route("**/reference/fixtures/terminal-ports.html", (route) => route.fulfill({ status: 503, body: "Synthetic unavailable" }));
  await ports.click();
  await expect(dialog.getByRole("alert")).toContainText("The ports could not be refreshed");
  await expect(page.locator("#sandbox-ports-content")).toHaveJSProperty("inert", true);
  await dialog.getByRole("button", { name: "Done", exact: true }).click();
  await expect(ports).toBeFocused();
  expect(page.url()).toBe(originalUrl);
  expect(await terminal!.evaluate((element) => element === document.querySelector("[data-terminal-root]"))).toBe(true);
});

test("sandbox dialogs and resize dismiss without navigation or terminal replacement", { tag: "@mobile" }, async ({ page }) => {
  const designOrigin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!designOrigin, "Run make design-system for the focused fixture check");
  await page.goto(`${designOrigin}/reference/fixtures/terminal.html`);
  await expect(page.locator(".xterm")).toBeVisible();
  const terminal = await page.locator("[data-terminal-root]").elementHandle();
  const originalUrl = page.url();
  for (const name of ["Stop", "Delete"]) {
    const trigger = page.getByRole("button", { name, exact: true });
    const dialog = page.getByRole("dialog", { name: `${name} Example Sandbox?`, exact: true });
    await trigger.click();
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(dialog).not.toBeVisible();
    await expect(trigger).toBeFocused();
    await trigger.click();
    await page.keyboard.press("Escape");
    await expect(dialog).not.toBeVisible();
    await expect(trigger).toBeFocused();
    await trigger.click();
    const bounds = (await dialog.locator("p").boundingBox())!;
    await page.mouse.move(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
    await page.mouse.down();
    await page.mouse.move(5, 5);
    await page.mouse.up();
    await expect(dialog).toBeVisible();
    await page.mouse.click(5, 5);
    await expect(dialog).not.toBeVisible();
    await expect(trigger).toBeFocused();
  }
  const resize = page.locator(".cw-action-menu");
  const summary = resize.locator("summary");
  await summary.click();
  await resize.getByLabel("CPU", { exact: true }).selectOption("4000");
  await expect(resize).toHaveJSProperty("open", true);
  await page.getByRole("heading", { name: "Sandbox terminal", exact: true }).click();
  await expect(resize).toHaveJSProperty("open", false);
  await summary.click();
  await expect(resize.getByLabel("CPU", { exact: true })).toHaveValue("4000");
  await page.keyboard.press("Escape");
  await expect(resize).toHaveJSProperty("open", false);
  await expect(summary).toBeFocused();
  expect(page.url()).toBe(originalUrl);
  expect(await terminal!.evaluate((element) => element === document.querySelector("[data-terminal-root]"))).toBe(true);
});

test("legacy Escape does not consume a key without a drawer or interfere with native overlay dismissal", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for the focused fixture check");
  await page.goto(`${origin}/reference/fixtures/terminal.html`);
  await expect(page.locator(".xterm")).toBeVisible();
  const renderer = (await page.locator(".xterm").elementHandle())!;
  await page.addScriptTag({ url: `${origin}/terminal.js` });
  expect(await page.evaluate(() => {
    const event = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    document.dispatchEvent(event);
    return event.defaultPrevented;
  })).toBe(false);
  expect(await page.evaluate(async () => {
    const drawer = document.createElement("aside");
    drawer.dataset.terminalDrawer = "";
    document.body.append(drawer);
    const event = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
    event.preventDefault();
    document.dispatchEvent(event);
    await Promise.resolve();
    await Promise.resolve();
    return drawer.hidden;
  })).toBe(false);
  const stop = page.getByRole("button", { name: "Stop", exact: true });
  await stop.click();
  const dialog = page.getByRole("dialog", { name: "Stop Example Sandbox?", exact: true });
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).not.toBeVisible();
  await expect(stop).toBeFocused();
  await expect(page.locator("[data-terminal-drawer]")).toHaveJSProperty("hidden", false);
  expect(await renderer.evaluate((element) => element === document.querySelector(".xterm"))).toBe(true);
});

test("terminal presentation preserves colors, metrics, selection and strict CSP", { tag: "@mobile" }, async ({ page, context }) => {
  const designOrigin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!designOrigin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for the focused fixture check");
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: designOrigin! });
  await page.addInitScript(() => {
    const violations: string[] = [];
    (window as Window & { terminalStyleViolations?: string[] }).terminalStyleViolations = violations;
    document.addEventListener("securitypolicyviolation", (event) => violations.push(event.violatedDirective));
  });
  await page.goto(`${designOrigin}/reference/fixtures/terminal.html`);
  const rows = page.locator(".xterm-rows");
  // The renderer's first frame is start-up, not what this test checks; on a
  // loaded host it took longer than an assertion's 5 s (the full fixture gate
  // under a 20 % CPU quota), so it gets the start-up deadline.
  await expect(rows.getByText("codewire-terminal-copy-234", { exact: true })).toBeVisible({ timeout: 15_000 });
  // The pinned xterm 6.0.0 default ANSI palette uses Tango red (#cc0000).
  await expect(rows.getByText("ANSI red", { exact: true })).toHaveCSS("color", "rgb(204, 0, 0)");
  await expect(rows.getByText("256 red", { exact: true })).toHaveCSS("color", "rgb(255, 0, 0)");
  await expect(rows.getByText("RGB blue", { exact: true })).toHaveCSS("color", "rgb(12, 160, 240)");
  await expect(rows.getByText("256 background", { exact: true })).toHaveCSS("background-color", "rgb(255, 0, 0)");
  await expect(rows.getByText("RGB background", { exact: true })).toHaveCSS("background-color", "rgb(12, 160, 240)");
  await expect(rows).toHaveCSS("font-family", /Geist Mono/);
  expect(await page.evaluate(() => document.fonts.check('13px "Geist Mono"'))).toBe(true);
  expect(await page.locator("[data-terminal-root] style").evaluateAll((styles) => styles.every((style) => (style as HTMLElement).nonce === "codewire-terminal-design-preview"))).toBe(true);
  expect(await page.evaluate(() => (window as Window & { terminalStyleViolations?: string[] }).terminalStyleViolations)).toEqual([]);

  const canary = rows.getByText("codewire-terminal-copy-234", { exact: true });
  // The presentation fits the terminal to its box only once both font
  // weights have loaded, on a later animation frame. On a phone that fit
  // narrows the terminal, rewraps the long lines below the canary and scrolls
  // the rows, so a drag measured before it lands two rows lower, on the hint
  // line (#4512). Wait for the fonts, then measure only a row that stays put
  // across animation frames. boundingBox does not wait: it reads null while
  // the renderer is still laying out or replacing the row.
  await page.evaluate(async () => {
    const family = getComputedStyle(document.querySelector("[data-terminal-root]")!).getPropertyValue("--font-mono").trim();
    await Promise.all([document.fonts.load(`400 13px ${family}`), document.fonts.load(`600 13px ${family}`)]);
  });
  const settledFrames = () => page.evaluate(() => new Promise<void>((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
  }));
  let measured: Awaited<ReturnType<typeof canary.boundingBox>> = null;
  await expect.poll(async () => {
    const before = await canary.boundingBox();
    await settledFrames();
    const after = await canary.boundingBox();
    measured = before && after && before.x === after.x && before.y === after.y ? after : null;
    return measured;
  }).not.toBeNull();
  const bounds = measured!;
  await page.mouse.move(bounds.x, bounds.y + bounds.height / 2);
  await page.mouse.down();
  await page.mouse.move(bounds.x + bounds.width, bounds.y + bounds.height / 2, { steps: 12 });
  await page.mouse.up();
  await expect(page.locator(".xterm-selection div").first()).toBeVisible();
  const copy = page.getByRole("button", { name: "Copy selection", exact: true });
  await expect(copy).toBeEnabled();
  await copy.click();
  await expect(page.getByRole("status")).toHaveText("Selection copied.");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("codewire-terminal-copy-234");
  await page.evaluate(() => navigator.clipboard.writeText("synthetic clipboard before shortcut"));
  await page.locator(".xterm textarea").focus();
  await page.keyboard.press("Control+Shift+C");
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("codewire-terminal-copy-234");
  // Browser denial is an explicit failure, not a false "copied" indication.
  await page.evaluate(() => {
    Object.defineProperty(navigator.clipboard, "writeText", {
      configurable: true,
      value: () => Promise.reject(new DOMException("Synthetic denial", "NotAllowedError")),
    });
  });
  await copy.click();
  await expect(page.getByRole("status")).toContainText("Clipboard access was denied");

  // Resize real character geometry, including the bundled font, not a masked
  // screenshot of the text. All output remains visible and selectable.
  await page.setViewportSize({ width: 1000, height: 700 });
  await expect(rows.getByText("RGB blue", { exact: true })).toHaveCSS("color", "rgb(12, 160, 240)");

  const blockedColor = await page.evaluate(() => {
    const node = document.createElement("p");
    node.textContent = "Untrusted style canary";
    node.id = "untrusted-style-canary";
    node.setAttribute("style", "color: rgb(1, 2, 3)");
    const style = document.createElement("style");
    style.textContent = "#untrusted-style-canary { color: rgb(4, 5, 6) }";
    document.body.append(node, style);
    return getComputedStyle(node).color;
  });
  expect(blockedColor).not.toBe("rgb(1, 2, 3)");
  expect(blockedColor).not.toBe("rgb(4, 5, 6)");
  await expect.poll(() => page.evaluate(() => (window as Window & { terminalStyleViolations?: string[] }).terminalStyleViolations)).toEqual(expect.arrayContaining(["style-src-attr", "style-src-elem"]));
});

type CapturedTerminal = {
  options: { disableStdin: boolean };
  modes: { mouseTrackingMode: string; bracketedPasteMode: boolean };
  write: (data: string, callback?: () => void) => void;
  onData: (listener: (data: string) => void) => { dispose: () => void };
  hasSelection: () => boolean;
  getSelection: () => string;
  clearSelection: () => void;
};

type PresentationWindow = Window & {
  CodewireTerminalPresentation?: {
    open: (...args: unknown[]) => { terminal: CapturedTerminal };
  };
  capturedTerminal?: CapturedTerminal;
  capturedTerminalData?: string[];
  terminalStyleViolations?: string[];
};

test("terminal copy, paste, right-click menu and Ctrl+C SIGINT work while TUI mouse tracking is active", { tag: "@mobile" }, async ({ page, context }) => {
  const designOrigin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!designOrigin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for the focused fixture check");
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: designOrigin! });
  await page.addInitScript(() => {
    const w = window as PresentationWindow;
    const violations: string[] = [];
    w.terminalStyleViolations = violations;
    document.addEventListener("securitypolicyviolation", (event) => violations.push(event.violatedDirective));
    Object.defineProperty(window, "CodewireTerminalPresentation", {
      configurable: true,
      set(factory: PresentationWindow["CodewireTerminalPresentation"]) {
        Object.defineProperty(window, "CodewireTerminalPresentation", {
          configurable: true,
          value: Object.freeze({
            open(...args: unknown[]) {
              const presentation = factory!.open(...args);
              w.capturedTerminal = presentation.terminal;
              w.capturedTerminalData = [];
              presentation.terminal.onData((data) => w.capturedTerminalData!.push(data));
              return presentation;
            },
          }),
        });
      },
    });
  });

  await page.goto(`${designOrigin}/reference/fixtures/terminal.html`);
  const rows = page.locator(".xterm-rows");
  const canary = rows.getByText("codewire-terminal-copy-234", { exact: true });
  await expect(canary).toBeVisible({ timeout: 15_000 });
  await page.evaluate(async () => {
    const family = getComputedStyle(document.querySelector("[data-terminal-root]")!).getPropertyValue("--font-mono").trim();
    await Promise.all([document.fonts.load(`400 13px ${family}`), document.fonts.load(`600 13px ${family}`)]);
  });
  const settledFrames = () => page.evaluate(() => new Promise<void>((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
  }));
  let measured: Awaited<ReturnType<typeof canary.boundingBox>> = null;
  await expect.poll(async () => {
    const before = await canary.boundingBox();
    await settledFrames();
    const after = await canary.boundingBox();
    measured = before && after && before.x === after.x && before.y === after.y ? after : null;
    return measured;
  }).not.toBeNull();
  const bounds = measured!;

  // Enable stdin and simulate a TUI (like Claude Code) activating SGR drag
  // mouse tracking (?1000h/?1002h/?1006h) and bracketed paste (?2004h).
  const modes = await page.evaluate(() => new Promise<{ mouseTrackingMode: string; bracketedPasteMode: boolean }>((resolve) => {
    const w = window as PresentationWindow;
    const term = w.capturedTerminal!;
    term.options.disableStdin = false;
    term.write("\x1b[?1000h\x1b[?1002h\x1b[?1006h\x1b[?2004h", () => {
      w.capturedTerminalData!.length = 0;
      resolve({
        mouseTrackingMode: term.modes.mouseTrackingMode,
        bracketedPasteMode: term.modes.bracketedPasteMode,
      });
    });
  }));
  expect(modes).toEqual({ mouseTrackingMode: "drag", bracketedPasteMode: true });

  // Plain drag goes to TUI mouse tracking instead of selecting text.
  await page.mouse.move(bounds.x, bounds.y + bounds.height / 2);
  await page.mouse.down();
  await page.mouse.move(bounds.x + bounds.width, bounds.y + bounds.height / 2, { steps: 10 });
  await page.mouse.up();
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminal!.hasSelection())).toBe(false);
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData!.some((chunk) => chunk.startsWith("\x1b[<")))).toBe(true);

  // Shift+drag forces terminal selection without leaking mouse reports to the TUI.
  await page.evaluate(() => { (window as PresentationWindow).capturedTerminalData!.length = 0; });
  await page.keyboard.down("Shift");
  await page.mouse.move(bounds.x, bounds.y + bounds.height / 2);
  await page.mouse.down();
  await page.mouse.move(bounds.x + bounds.width, bounds.y + bounds.height / 2, { steps: 12 });
  await page.mouse.up();
  await page.keyboard.up("Shift");
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminal!.getSelection())).toBe("codewire-terminal-copy-234");
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual([]);

  // Ctrl+Shift+C and Cmd+C copy the selection without sending stdin.
  await page.locator(".xterm textarea").focus();
  await page.evaluate(() => navigator.clipboard.writeText("before-ctrl-shift-c"));
  await page.keyboard.press("Control+Shift+C");
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("codewire-terminal-copy-234");
  await page.evaluate(() => navigator.clipboard.writeText("before-meta-c"));
  await page.keyboard.press("Meta+C");
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("codewire-terminal-copy-234");
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual([]);

  // Right-click opens the clipboard menu without leaking button-2 mouse reports
  // and copies the active selection.
  await page.evaluate(() => { (window as PresentationWindow).capturedTerminalData!.length = 0; });
  await page.evaluate(() => navigator.clipboard.writeText("before-context-copy"));
  await page.mouse.click(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2, { button: "right" });
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual([]);
  const menu = page.getByRole("menu", { name: "Terminal clipboard actions", exact: true });
  await expect(menu).toBeVisible();
  const copyItem = menu.getByRole("menuitem", { name: "Copy", exact: true });
  const pasteItem = menu.getByRole("menuitem", { name: "Paste", exact: true });
  await expect(copyItem).toBeEnabled();
  await expect(pasteItem).toBeEnabled();
  await copyItem.click();
  await expect(menu).not.toBeVisible();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("codewire-terminal-copy-234");
  await expect(page.getByRole("status")).toHaveText("Selection copied.");

  // Ctrl+Shift+V, Cmd+V and native paste each send one bracketed paste payload (no double-paste).
  await page.evaluate(() => navigator.clipboard.writeText("line one\nline two"));
  await page.evaluate(() => { (window as PresentationWindow).capturedTerminalData!.length = 0; });
  await page.keyboard.press("Control+Shift+V");
  await expect.poll(() => page.evaluate(() => (window as PresentationWindow).capturedTerminalData!.length)).toBe(1);
  await settledFrames();
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual(["\x1b[200~line one\rline two\x1b[201~"]);

  await page.evaluate(() => { (window as PresentationWindow).capturedTerminalData!.length = 0; });
  await page.keyboard.press("Meta+V");
  await expect.poll(() => page.evaluate(() => (window as PresentationWindow).capturedTerminalData!.length)).toBe(1);
  await settledFrames();
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual(["\x1b[200~line one\rline two\x1b[201~"]);

  await page.evaluate(() => {
    const w = window as PresentationWindow;
    w.capturedTerminalData!.length = 0;
    const dt = new DataTransfer();
    dt.setData("text/plain", "native\npaste");
    const textarea = document.querySelector(".xterm textarea")!;
    textarea.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
  });
  await settledFrames();
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual(["\x1b[200~native\rpaste\x1b[201~"]);

  // Right-click Paste delivers one bracketed paste payload.
  await page.evaluate(() => navigator.clipboard.writeText("from context menu"));
  await page.evaluate(() => { (window as PresentationWindow).capturedTerminalData!.length = 0; });
  await page.mouse.click(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2, { button: "right" });
  await expect(menu).toBeVisible();
  await pasteItem.click();
  await expect(menu).not.toBeVisible();
  await expect.poll(() => page.evaluate(() => (window as PresentationWindow).capturedTerminalData!.length)).toBe(1);
  await settledFrames();
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual(["\x1b[200~from context menu\x1b[201~"]);

  // With no selection, Copy is disabled in the menu, Escape restores terminal focus,
  // and plain Ctrl+C sends SIGINT (\x03).
  await page.evaluate(() => {
    const w = window as PresentationWindow;
    w.capturedTerminal!.clearSelection();
    w.capturedTerminalData!.length = 0;
  });
  await page.mouse.click(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2, { button: "right" });
  await expect(menu).toBeVisible();
  await expect(copyItem).toBeDisabled();
  await expect(pasteItem).toBeEnabled();
  await page.keyboard.press("Escape");
  await expect(menu).not.toBeVisible();
  await expect(page.locator(".xterm textarea")).toBeFocused();

  await page.keyboard.press("Control+c");
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual(["\x03"]);
  expect(await page.evaluate(() => (window as PresentationWindow).terminalStyleViolations)).toEqual([]);
});

test("terminal OSC 52 writes clipboard safely and strictly refuses clipboard read queries", async ({ page, context }) => {
  const designOrigin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!designOrigin, "Run make design-system and set CODEWIRE_DESIGN_ORIGIN for the focused fixture check");
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: designOrigin! });
  await page.addInitScript(() => {
    const w = window as PresentationWindow;
    Object.defineProperty(window, "CodewireTerminalPresentation", {
      configurable: true,
      set(factory: PresentationWindow["CodewireTerminalPresentation"]) {
        Object.defineProperty(window, "CodewireTerminalPresentation", {
          configurable: true,
          value: Object.freeze({
            open(...args: unknown[]) {
              const presentation = factory!.open(...args);
              w.capturedTerminal = presentation.terminal;
              w.capturedTerminalData = [];
              presentation.terminal.onData((data) => w.capturedTerminalData!.push(data));
              return presentation;
            },
          }),
        });
      },
    });
  });

  await page.goto(`${designOrigin}/reference/fixtures/terminal.html`);
  await expect(page.locator(".xterm-rows").getByText("codewire-terminal-copy-234", { exact: true })).toBeVisible({ timeout: 15_000 });

  await page.evaluate(() => {
    const w = window as PresentationWindow;
    w.capturedTerminal!.options.disableStdin = false;
    w.capturedTerminalData!.length = 0;
  });

  // Valid OSC 52 writes (BEL and ST terminators, including UTF-8) update the clipboard.
  const asciiPayload = Buffer.from("copied via osc52", "utf8").toString("base64");
  await page.evaluate((payload) => new Promise<void>((resolve) => {
    (window as PresentationWindow).capturedTerminal!.write(`\x1b]52;c;${payload}\x07`, resolve);
  }), asciiPayload);
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("copied via osc52");

  const utf8Payload = Buffer.from("café — claude", "utf8").toString("base64");
  await page.evaluate((payload) => new Promise<void>((resolve) => {
    (window as PresentationWindow).capturedTerminal!.write(`\x1b]52;c;${payload}\x1b\\`, resolve);
  }), utf8Payload);
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("café — claude");

  // OSC 52 "?" clipboard reads must NEVER read the clipboard or send data back to the PTY.
  await page.evaluate(() => navigator.clipboard.writeText("host-clipboard-sentinel"));
  const readCount = await page.evaluate(async () => {
    const w = window as PresentationWindow;
    w.capturedTerminalData!.length = 0;
    let reads = 0;
    const originalReadText = navigator.clipboard.readText.bind(navigator.clipboard);
    Object.defineProperty(navigator.clipboard, "readText", {
      configurable: true,
      value: () => {
        reads += 1;
        return originalReadText();
      },
    });
    await new Promise<void>((resolve) => {
      w.capturedTerminal!.write("\x1b]52;c;?\x07\x1b]52;;?\x1b\\\x1b]52;p;?\x07", resolve);
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    Object.defineProperty(navigator.clipboard, "readText", {
      configurable: true,
      value: originalReadText,
    });
    return reads;
  });
  expect(readCount).toBe(0);
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual([]);
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("host-clipboard-sentinel");

  // Malformed, invalid-UTF-8, empty, unknown-target and oversized OSC 52 payloads are ignored.
  const oversizedPayload = Buffer.alloc(101 * 1024, 0x41).toString("base64");
  await page.evaluate((oversized) => new Promise<void>((resolve) => {
    const term = (window as PresentationWindow).capturedTerminal!;
    term.write([
      "\x1b]52;c;not!valid*base64\x07",
      "\x1b]52;c;\x07",
      `\x1b]52;xyz;${btoa("bad-target")}\x07`,
      "\x1b]52;c;/+8=\x07",
      `\x1b]52;c;${oversized}\x07`,
    ].join(""), resolve);
  }), oversizedPayload);
  await page.waitForTimeout(50);
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe("host-clipboard-sentinel");
  expect(await page.evaluate(() => (window as PresentationWindow).capturedTerminalData)).toEqual([]);
});
