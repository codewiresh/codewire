import { readdirSync, readFileSync, readlinkSync } from "node:fs";

import { artifactScreenshot, expect, test, type Locator, type Page } from "./helpers/fixture-test";

test.use({ storageState: { cookies: [], origins: [] }, contextOptions: { reducedMotion: "reduce" } });

// The rendered side of the design contract: what Chromium draws for every
// editable fixture page at the project's desktop or mobile width. The token
// guard (scripts/checks/repo_checks.py design-tokens) owns the source side.
//
// `pending` caps the findings each fixture may still have per width, owned by a
// W2A burn-down slice (#2203). More findings than the cap fails, and so does a
// cap whose page is now clean: delete the entry so the list only shrinks.
// Incidental improvements below the cap pass without bookkeeping.
type Check = "scale" | "contrast" | "focus";
type Viewport = "desktop" | "mobile";
type Pending = Partial<Record<`${Viewport} ${Check}`, number>>;

const pending: Record<string, Pending> = {};

// The public site (home.html, pricing.html, pricing-unavailable.html, privacy.html, terms.html, updates.html, updates-unavailable.html) uses public.css's own scale: it keeps an 11px text floor, not the console type and radius scale.
const ownScale = new Set(["home.html", "pricing.html", "pricing-unavailable.html", "clusters.html", "privacy.html", "terms.html", "updates.html", "updates-unavailable.html"]);

const fixtureDirectory = new URL("../../../packages/codewire-design/reference/fixtures/", import.meta.url);
// Whole pages only. A fragment such as terminal-ports.html has no stylesheets of
// its own: terminal.html loads it into the ports dialog, which
// ssr-dashboard.terminal-renderer.ssr.ts exercises. It is not measured here.
const fixtures = readdirSync(fixtureDirectory)
  .filter((name) => name.endsWith(".html"))
  .filter((name) => /^<!doctype html>/i.test(readFileSync(new URL(name, fixtureDirectory), "utf8").trimStart()))
  .sort();

test("every pending exception names an existing fixture", () => {
  expect(Object.keys(pending).filter((name) => !fixtures.includes(name))).toEqual([]);
});

// Font sizes, radii, contrast and native select rendering, measured in the page.
async function inspect(page: Page, marketing: boolean) {
  return page.evaluate((marketing) => {
    const px = (value: string) => Number.parseFloat(value);
    const fontScale = new Set([11, 12, 13, 14, 17]);
    const onFontScale = (size: number) =>
      marketing ? size >= 11 : fontScale.has(size) || (size >= 24 && size <= 30);
    const onRadiusScale = (value: string) =>
      marketing || value.endsWith("%") || [0, 4, 8, 12].includes(px(value)) || px(value) >= 999;
    const shown = (element: Element) => {
      const style = getComputedStyle(element);
      const box = element.getBoundingClientRect();
      return style.visibility !== "hidden" && style.display !== "none" && box.width > 1 && box.height > 1;
    };
    const ownText = (element: Element) =>
      [...element.childNodes].some((node) => node.nodeType === Node.TEXT_NODE && node.textContent?.trim());
    const describe = (element: Element) =>
      `${element.tagName.toLowerCase()}${element.classList.length ? `.${[...element.classList].join(".")}` : ""}`;

    type Rgba = { r: number; g: number; b: number; a: number };
    const parse = (color: string): Rgba | null => {
      const match = color.match(/rgba?\(([^)]+)\)/);
      if (!match) return null;
      const [r, g, b, a = 1] = match[1].split(/[\s,/]+/).filter(Boolean).map(Number);
      return { r, g, b, a };
    };
    const over = (top: Rgba, bottom: Rgba): Rgba => ({
      r: top.r * top.a + bottom.r * (1 - top.a),
      g: top.g * top.a + bottom.g * (1 - top.a),
      b: top.b * top.a + bottom.b * (1 - top.a),
      a: 1,
    });
    const luminance = ({ r, g, b }: Rgba) => {
      const channel = (value: number) => {
        const c = value / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
    };
    const canvas = { r: 255, g: 255, b: 255, a: 1 };
    const background = (element: Element) => {
      const layers: Rgba[] = [];
      for (let node: Element | null = element; node; node = node.parentElement) {
        const layer = parse(getComputedStyle(node).backgroundColor);
        if (layer && layer.a > 0) {
          layers.push(layer);
          if (layer.a >= 1) break;
        }
      }
      return layers.reverse().reduce((base, layer) => over(layer, base), { ...canvas, a: 1 });
    };

    const scale: string[] = [];
    const contrast: string[] = [];
    for (const element of document.body.querySelectorAll("*")) {
      if (!shown(element)) continue;
      const style = getComputedStyle(element);
      if (!onRadiusScale(style.borderTopLeftRadius)) scale.push(`${describe(element)} radius ${style.borderTopLeftRadius}`);
      if (!ownText(element)) continue;
      const size = px(style.fontSize);
      if (!onFontScale(size)) scale.push(`${describe(element)} font-size ${style.fontSize}`);
      if (element.closest("[disabled], [aria-disabled='true'], .xterm")) continue;
      const foreground = parse(style.color);
      if (!foreground) {
        contrast.push(`${describe(element)} unreadable colour ${style.color}`);
        continue;
      }
      const behind = background(element);
      const [light, dark] = [luminance(over(foreground, behind)), luminance(behind)].sort((a, b) => b - a);
      const ratio = (light + 0.05) / (dark + 0.05);
      const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
      if (ratio < (large ? 3 : 4.5)) contrast.push(`${describe(element)} ${ratio.toFixed(2)}:1 "${element.textContent?.trim().slice(0, 40)}"`);
    }
    const select = [...document.querySelectorAll("select")]
      .filter((element) => getComputedStyle(element).appearance !== "base-select")
      .map((element) => `${describe(element)} appearance ${getComputedStyle(element).appearance}`);
    // A button that holds an icon or other element keeps its label in a span:
    // the capital-height trim cannot reach a bare text node. Hidden dialogs and
    // <template> content count too.
    const labels = [document, ...[...document.querySelectorAll("template")].map((template) => template.content)]
      .flatMap((scope) => [...scope.querySelectorAll(".cw-button")])
      .filter((element) => element.firstElementChild && ownText(element))
      .map((element) => `${describe(element)} "${element.textContent?.trim().replace(/\s+/g, " ").slice(0, 40)}"`);
    const root = document.scrollingElement ?? document.documentElement;
    return { overflow: root.scrollWidth - root.clientWidth, scale, contrast, select, labels };
  }, marketing);
}

// Keyboard focus must always be visible: tabbing to a control must add a
// non-transparent outline or a shadow compared with the resting state, on the
// control itself or where its primitive draws the ring (an input group, a
// wrapping label, a toggle chip's label span). A terminal keeps Tab as input.
//
// Tab is pressed in batches while the page records each control as it takes
// focus, and the controls are then checked in one call, each focused again
// as the keyboard shows it (focusVisible). The order is walked once, in the
// first colour scheme, and recorded as each control's structural path; the
// other scheme's reload is checked from those paths. Every press waits for a
// frame, and at a phone's pixel density home.html took over 50 s with a
// round trip per press in both schemes, against a 60 s limit.
const tabLimit = 400;
const tabBatch = 20;
// The walk's time follows its work, not the clock: each press that returns
// gives the time it took back to the test's limit, so a loaded runner's slow
// round trips do not run the test out, while a press that hangs never returns
// and still fails at the test's own limit (#4763). The walk itself stays
// bounded by tabLimit and its end conditions; the time given back stops at
// five minutes in all, and each batch records what it gave as an annotation.
// The walk first reserves one hang guard for the press in flight, so that a
// slow page load before it cannot leave a press too little time to return.
const walkExtensionCap = 300_000;
const pressHangGuard = 30_000;

async function focusGaps(page: Page, walked?: string[]): Promise<{ gaps: string[]; order: string[] }> {
  // Let the page's own first-frame work run before walking: an open drawer
  // moves focus to its first field on the next animation frame, and a frame
  // asked for now runs after it. Walking earlier, on a loaded host, starts on
  // a page link outside the drawer; the drawer then takes focus and keeps Tab
  // inside, so the walk never comes back to where it began (#4389).
  await page.evaluate(() => new Promise<void>((done) => requestAnimationFrame(() => done())));
  await page.evaluate(() => {
    // Measure every control unfocused: an autofocused field would otherwise
    // record its focus ring as its resting look.
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    const look = (element: Element) => {
      const style = getComputedStyle(element);
      return {
        outline: [style.outlineStyle, style.outlineWidth, style.outlineColor].join(" "),
        shadow: style.boxShadow,
      };
    };
    const resting = new Map<Element, ReturnType<typeof look>>();
    for (const element of document.querySelectorAll("*")) resting.set(element, look(element));
    const order: Element[] = [];
    document.addEventListener("focusin", (event) => { if (event.target instanceof Element) order.push(event.target); }, true);
    // A control's place in the document, stable across reloads of a fixture.
    const path = (element: Element) => {
      const steps: string[] = [];
      for (let node: Element | null = element; node && node !== document.documentElement; node = node.parentElement) {
        steps.unshift(`${node.tagName.toLowerCase()}:nth-child(${[...node.parentElement!.children].indexOf(node) + 1})`);
      }
      return `html > ${steps.join(" > ")}`;
    };
    Object.assign(window, { __designFocus: { resting, look, order, path } });
  });
  type Focus = { order: Element[] };
  // The walk ends when focus leaves the page after its last control, comes
  // back to the first one, stays trapped on the single focusable control of a
  // modal, or enters a terminal, or when a whole batch finds nothing to focus.
  // Presses after that only revisit what is recorded.
  const state = () => page.evaluate(() => {
    const { order } = (window as unknown as { __designFocus: Focus }).__designFocus;
    const left = !document.activeElement || document.activeElement === document.body;
    const ended = order.length === 0 || left || order.slice(1).includes(order[0])
      || order.some((element) => element.closest(".xterm") !== null);
    return {
      ended,
      reached: new Set(order).size,
      events: order.length,
      onFirst: order.length === 1 && document.activeElement === order[0],
    };
  });
  let cycled = walked !== undefined;
  let extended = 0;
  let previousEvents = -1;
  if (!cycled) test.info().setTimeout(test.info().timeout + pressHangGuard);
  for (let pressed = 0; pressed < tabLimit && !cycled; ) {
    let given = 0;
    for (let batch = 0; batch < tabBatch && pressed < tabLimit; batch += 1, pressed += 1) {
      const started = Date.now();
      await page.keyboard.press("Tab");
      const elapsed = Math.min(Date.now() - started, walkExtensionCap - extended);
      if (elapsed > 0) {
        extended += elapsed;
        given += elapsed;
        test.info().setTimeout(test.info().timeout + elapsed);
      }
    }
    const now = await state();
    cycled = now.ended || (now.onFirst && now.events === previousEvents);
    previousEvents = now.events;
    test.info().annotations.push({
      type: "focus-walk-extension",
      description: `${now.reached} controls after ${pressed} presses: +${given} ms (${extended} ms in all)`,
    });
  }
  const result = await page.evaluate((walked) => {
    type Look = { outline: string; shadow: string };
    const { resting, look, order, path } = (window as unknown as {
      __designFocus: { resting: Map<Element, Look>; look: (element: Element) => Look; order: Element[]; path: (element: Element) => string };
    }).__designFocus;
    const shows = (candidate: Element) => {
      const before = resting.get(candidate);
      const now = look(candidate);
      const style = getComputedStyle(candidate);
      const alpha = style.outlineColor.match(/rgba?\(([^)]+)\)/)?.[1].split(/[\s,/]+/).filter(Boolean).map(Number)[3] ?? 1;
      const outline = style.outlineStyle !== "none" && Number.parseFloat(style.outlineWidth) > 0 && alpha > 0
        && now.outline !== before?.outline;
      return outline || (now.shadow !== "none" && now.shadow !== before?.shadow);
    };
    const stops: Element[] = [];
    const hidden: string[] = [];
    if (walked) {
      for (const place of walked) {
        const element = document.querySelector(place);
        if (element) stops.push(element);
        else hidden.push(`the walked control ${place} is missing after reload`);
      }
    } else {
      for (const element of order) {
        if (element.closest(".xterm") || stops.includes(element)) break;
        stops.push(element);
      }
    }
    for (const element of stops) {
      if (element instanceof HTMLElement || element instanceof SVGElement) element.focus({ focusVisible: true });
      const parent = element.parentElement;
      const related = [element, element.nextElementSibling, parent, parent?.parentElement, parent?.parentElement?.parentElement];
      if (!related.some((candidate) => candidate && shows(candidate))) {
        hidden.push(`${element.tagName.toLowerCase()}${element.classList.length ? `.${[...element.classList].join(".")}` : ""}`);
      }
    }
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
    return { hidden, order: stops.map(path) };
  }, walked);
  const gaps = [...result.hidden];
  if (!cycled) gaps.push(`focus order did not cycle within ${tabLimit} Tab presses`);
  return { gaps: [...new Set(gaps)], order: result.order };
}

test("the account menu's theme switch cycles system, light and dark and is kept on the next page", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-check");
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  const html = page.locator("html");
  // The theme is chosen in one place: the account menu at the foot of the sidebar.
  const menu = page.locator(".cw-sidebar-slot .cw-account-menu");
  const theme = menu.locator("[data-theme-switch]");
  await expect(page.locator(".cw-console-header [data-theme-switch]")).toHaveCount(0);
  await menu.locator(":scope > summary").click();
  await expect(theme.locator("[data-theme-value]")).toHaveText("System");
  await expect(html).not.toHaveAttribute("data-theme", /./);
  const background = () => page.locator("body").evaluate((body) => getComputedStyle(body).backgroundColor);
  const dark = await background();
  await theme.click();
  await expect(html).toHaveAttribute("data-theme", "light");
  await expect(theme.locator("[data-theme-value]")).toHaveText("Light");
  await expect(theme.locator(".cw-theme-icon--light")).toBeVisible();
  await expect(theme.locator(".cw-theme-icon--system")).toBeHidden();
  expect(await background()).not.toBe(dark);
  await page.goto(`${origin}/reference/fixtures/login.html`);
  await expect(html).toHaveAttribute("data-theme", "light");
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  await menu.locator(":scope > summary").click();
  await expect(theme.locator("[data-theme-value]")).toHaveText("Light");
  await theme.click();
  await expect(html).toHaveAttribute("data-theme", "dark");
  await theme.click();
  await expect(html).not.toHaveAttribute("data-theme", /./);
  await expect(theme.locator("[data-theme-value]")).toHaveText("System");
});

test("Settings Appearance selects palettes and colour mode and persists across navigation", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-check");
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto(`${origin}/reference/fixtures/settings-account.html`);
  const html = page.locator("html");
  const status = page.locator("[data-appearance-status]");

  await expect(html).not.toHaveAttribute("data-palette", /./);
  await expect(html).not.toHaveAttribute("data-theme", /./);
  await expect(page.locator('[data-palette-choice="slate-cream"]')).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator('[data-theme-mode="system"]')).toHaveAttribute("aria-pressed", "true");
  await expect(status).toContainText("Slate Cream");

  const defaultAccent = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--accent").trim());
  const defaultSidebar = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--bg-sidebar").trim());
  const defaultBase = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--bg-base").trim());
  expect(defaultSidebar, "sidebar surface separates from canvas").not.toBe(defaultBase);
  const defaultLogoFilter = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--logo-filter").trim());
  expect(defaultLogoFilter, "Slate Cream dark logo applies brighter cream filter").toBe("brightness(1.08) saturate(0.54)");

  // Enterprise Cream retains its base #DBD1AD wordmark without filter.
  await page.locator('[data-palette-choice="enterprise-cream"]').click();
  await expect(html).toHaveAttribute("data-palette", "enterprise-cream");
  const enterpriseCreamLogoFilter = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--logo-filter").trim());
  expect(enterpriseCreamLogoFilter, "Enterprise Cream dark logo keeps base wordmark").toBe("none");

  // Switch to Enterprise Teal and verify CSS token update + persistence.
  await page.locator('[data-palette-choice="enterprise-teal"]').click();
  await expect(html).toHaveAttribute("data-palette", "enterprise-teal");
  await expect(page.locator('[data-palette-choice="enterprise-teal"]')).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator('[data-palette-choice="slate-cream"]')).toHaveAttribute("aria-pressed", "false");
  await expect(status).toContainText("Enterprise Teal");
  const tealAccent = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--accent").trim());
  expect(tealAccent).not.toBe(defaultAccent);

  // Switch to Redline and explicit Light mode.
  await page.locator('[data-palette-choice="redline"]').click();
  await page.locator('[data-theme-mode="light"]').click();
  await expect(html).toHaveAttribute("data-palette", "redline");
  await expect(html).toHaveAttribute("data-theme", "light");

  // Navigate to another page: palette, colour mode and sidebar toggle stay in sync.
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  await expect(html).toHaveAttribute("data-palette", "redline");
  await expect(html).toHaveAttribute("data-theme", "light");
  await expect(page.locator(".cw-sidebar-slot [data-theme-switch]")).toHaveAttribute("data-theme-current", "light");
  const lightLogoFilter = await page.evaluate(() => getComputedStyle(document.querySelector(".cw-mobile-bar .cw-brand img")!).filter);
  expect(lightLogoFilter, "light mode renders black wordmark").toBe("brightness(0)");

  // Return to Settings and restore defaults (Slate Cream + System).
  await page.goto(`${origin}/reference/fixtures/settings-account.html`);
  await expect(page.locator('[data-palette-choice="redline"]')).toHaveAttribute("aria-pressed", "true");
  await page.locator('[data-palette-choice="slate-cream"]').click();
  await page.locator('[data-theme-mode="system"]').click();
  await expect(html).not.toHaveAttribute("data-palette", /./);
  await expect(html).not.toHaveAttribute("data-theme", /./);
  await page.goto(`${origin}/reference/fixtures/sandboxes.html`);
  const restoredLogoFilter = await page.evaluate(() => getComputedStyle(document.querySelector(".cw-mobile-bar .cw-brand img")!).filter);
  expect(restoredLogoFilter, "restored Slate Cream dark logo applies brighter cream filter").toBe("brightness(1.08) saturate(0.54)");
});

test("terminal surface paints --terminal-bg edge to edge in both dark and light modes", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-check");
  for (const colorScheme of ["dark", "light"] as const) {
    await page.emulateMedia({ colorScheme });
    await page.goto(`${origin}/reference/fixtures/terminal.html`);
    await expect(page.locator(".cw-terminal-panel .xterm-viewport")).toBeVisible({ timeout: 15_000 });
    const result = await page.evaluate(() => {
      const panel = document.querySelector(".cw-terminal-panel")!;
      const inner = document.querySelector(".cw-terminal-panel .terminal")!;
      const viewport = document.querySelector(".cw-terminal-panel .xterm-viewport")!;
      const probe = document.createElement("span");
      probe.style.backgroundColor = "var(--terminal-bg)";
      document.body.append(probe);
      const expectedBg = getComputedStyle(probe).backgroundColor;
      probe.remove();
      const panelStyle = getComputedStyle(panel);
      return {
        expectedBg,
        panelBg: panelStyle.backgroundColor,
        innerBg: getComputedStyle(inner).backgroundColor,
        viewportBg: getComputedStyle(viewport).backgroundColor,
        panelScheme: panelStyle.colorScheme,
      };
    });
    expect(result.panelBg, `${colorScheme}: panel paints --terminal-bg`).toBe(result.expectedBg);
    expect(result.innerBg, `${colorScheme}: terminal padding holder paints --terminal-bg`).toBe(result.expectedBg);
    expect(result.viewportBg, `${colorScheme}: xterm viewport paints --terminal-bg`).toBe(result.expectedBg);
    expect(result.panelScheme, `${colorScheme}: terminal panel forces dark scrollbars`).toContain("dark");
  }
});


for (const fixture of fixtures) {
  test(`${fixture} renders within the design contract`, { tag: "@mobile" }, async ({ page }, testInfo) => {
    const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
    test.skip(!origin, "Run make design-check");
    const viewport: Viewport = testInfo.project.name.endsWith("mobile") ? "mobile" : "desktop";
    // Every page follows the system theme (theme.js), so each is measured in both.
    let walked: string[] | undefined;
    for (const colorScheme of ["dark", "light"] as const) {
      await page.emulateMedia({ colorScheme });
      await page.goto(`${origin}/reference/fixtures/${fixture}`);
      if (fixture === "edit-sandbox-sources-preview.html") {
        // The preview module fetches fixture fragments and imports environments.js
        // before enabling Edit; wait so dark and light inspect the same controls.
        await expect(page.locator("#open-source-editor")).toBeEnabled();
      }
      await page.evaluate(() => document.fonts.ready);

      const inspected = await inspect(page, ownScale.has(fixture));
      const focus = await focusGaps(page, walked);
      walked ??= focus.order;
      const findings = { ...inspected, focus: focus.gaps };
      expect.soft(findings.overflow, `${colorScheme}: the page scrolls sideways`).toBe(0);
      expect.soft(findings.select, `${colorScheme}: selects must render the styled base-select picker`).toEqual([]);
      expect.soft(findings.labels, `${colorScheme}: buttons with an icon must wrap their label in a span`).toEqual([]);
      for (const check of ["scale", "contrast", "focus"] as const) {
        const cap = pending[fixture]?.[`${viewport} ${check}`] ?? 0;
        expect.soft(findings[check].length, `${viewport} ${colorScheme} ${check} findings (cap ${cap}): ${findings[check].join(" | ")}`)
          .toBeLessThanOrEqual(cap);
        if (cap > 0) {
          expect.soft(findings[check].length, `${viewport} ${colorScheme} ${check} is clean; delete its pending entry`).toBeGreaterThan(0);
        }
      }
    }
  });
}

// Distance from the centre of a control's padding box (a row's separator
// border is not part of what its label centres in) to the centre of its
// label's capitals. The label is the first visible text in `label`, wherever
// it sits. The baseline sits the font's ascent below the top of the text's own
// box (a Range over the text, never the line box, so leading cannot hide in
// it), and the capitals rise their cap height above it. Both come from the
// page's own layout of the label's font, at the page's own scale: a probe set
// beside the page, never a canvas, whose metrics are rounded differently
// (#4358: under DejaVu Sans at 2.75 a canvas put centred capitals 1.23 px off).
async function capitalsOffset(control: Locator, label: Locator = control) {
  const middle = await control.evaluate((node) => node.getBoundingClientRect().top + node.clientTop + node.clientHeight / 2);
  const centre = await label.evaluate((node) => {
    const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT, {
      acceptNode: (child) => child.textContent!.trim() && !child.parentElement!.closest(".cw-sr-only")
        ? NodeFilter.FILTER_ACCEPT
        : NodeFilter.FILTER_REJECT,
    });
    const text = walker.nextNode()!;
    const range = document.createRange();
    range.selectNodeContents(text);
    const style = getComputedStyle(text.parentElement!);
    // Its text box gives the ascent: an empty inline-block's bottom is the
    // baseline. A second "H", trimmed to its capitals, gives the cap height.
    const probe = document.createElement("div");
    probe.style.cssText = "position:absolute;top:0;left:0;visibility:hidden;white-space:nowrap;line-height:normal";
    for (const property of ["fontFamily", "fontSize", "fontWeight", "fontStyle", "fontStretch"] as const) {
      probe.style[property] = style[property];
    }
    probe.innerHTML = '<span>H<span style="display:inline-block;width:0;height:0"></span></span>'
      + '<span style="display:inline-block;text-box:trim-both cap alphabetic">H</span>';
    document.body.append(probe);
    const [line, capitals] = probe.children as unknown as [HTMLElement, HTMLElement];
    const lineText = document.createRange();
    lineText.selectNodeContents(line.firstChild!);
    const ascent = line.lastElementChild!.getBoundingClientRect().top - lineText.getClientRects()[0].top;
    const capHeight = capitals.getBoundingClientRect().height;
    probe.remove();
    return range.getClientRects()[0].top + ascent - capHeight / 2;
  });
  return centre - middle;
}

test("single-line controls centre their capitals, not a line box", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/create-sandbox.html`);
  const submit = page.locator(".cw-drawer-footer .cw-button");
  const docs = page.locator('[data-repository-name="codewiresh/docs"]');
  const pill = docs.locator(".cw-badge");
  for (const [name, control, label] of [
    ["Create Sandbox button", submit, submit.locator(".cw-submit-idle")],
    ["Public pill", pill, pill],
    ["+ Add row action", docs, docs.locator("[data-github-repository-action]")],
  ] as const) {
    expect.soft(Math.abs(await capitalsOffset(control, label)), name).toBeLessThanOrEqual(0.75);
  }
  await page.goto(`${origin}/reference/fixtures/components.html`);
  const chip = page.locator(".cw-toggle-chip > span").first();
  expect.soft(Math.abs(await capitalsOffset(chip, chip)), "toggle chip").toBeLessThanOrEqual(0.75);
});

test("pill buttons keep symmetric icon edges and pi/2 optical text edges", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(`${origin}/reference/fixtures/components.html`);

  const metrics = await page.evaluate(() => {
    const measure = (el: Element) => {
      const rect = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      const borderL = parseFloat(style.borderLeftWidth);
      const borderR = parseFloat(style.borderRightWidth);
      const icon = el.querySelector<SVGElement>(":scope > .cw-icon");
      const iconRect = icon?.getBoundingClientRect();
      return {
        height: rect.height,
        padStartOuter: parseFloat(style.paddingLeft) + borderL,
        padEndOuter: parseFloat(style.paddingRight) + borderR,
        iconInsetLeft: iconRect ? iconRect.left - rect.left : null,
        iconInsetTop: iconRect ? iconRect.top - rect.top : null,
        iconInsetRight: iconRect ? rect.right - iconRect.right : null,
      };
    };
    const buttons = [...document.querySelectorAll("button.cw-button, summary.cw-button")];
    const byText = (text: string) => buttons.find((b) => b.textContent?.trim() === text)!;
    return {
      primary: measure(byText("Primary")),
      small: measure(byText("Small")),
      smallIconLeft: measure(buttons.find((b) => b.classList.contains("cw-button--small") && b.querySelector(":scope > .cw-icon:first-child"))!),
      defaultIconLeft: measure(buttons.find((b) => !b.classList.contains("cw-button--small") && b.querySelector(":scope > .cw-icon:first-child"))!),
      smallIconRight: measure(buttons.find((b) => b.classList.contains("cw-button--small") && b.querySelector(":scope > .cw-icon:last-child"))!),
      large: measure(byText("Sign in")),
    };
  });

  const piHalf = Math.PI / 2;
  // Default 36px text-only: (36 - 16)/2 * pi/2 = 15.71px
  expect(Math.abs(metrics.primary.padStartOuter - 10 * piHalf)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(metrics.primary.padEndOuter - 10 * piHalf)).toBeLessThanOrEqual(0.5);
  // Small 30px text-only: (30 - 16)/2 * pi/2 = 11.00px
  expect(Math.abs(metrics.small.padStartOuter - 7 * piHalf)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(metrics.small.padEndOuter - 7 * piHalf)).toBeLessThanOrEqual(0.5);
  // Small 30px leading icon + text: 7px icon edge (== top), 11.00px text edge
  expect(Math.abs(metrics.smallIconLeft.iconInsetLeft! - metrics.smallIconLeft.iconInsetTop!)).toBeLessThanOrEqual(0.75);
  expect(Math.abs(metrics.smallIconLeft.padEndOuter - 7 * piHalf)).toBeLessThanOrEqual(0.5);
  // Default 36px leading icon + text: 10px icon edge (== top), 15.71px text edge
  expect(Math.abs(metrics.defaultIconLeft.iconInsetLeft! - metrics.defaultIconLeft.iconInsetTop!)).toBeLessThanOrEqual(0.75);
  expect(Math.abs(metrics.defaultIconLeft.padEndOuter - 10 * piHalf)).toBeLessThanOrEqual(0.5);
  // Small 30px text + trailing icon: 11.00px text edge, 7px icon edge
  expect(Math.abs(metrics.smallIconRight.padStartOuter - 7 * piHalf)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(metrics.smallIconRight.padEndOuter - 7)).toBeLessThanOrEqual(0.5);
  // Large 48px text-only: (48 - 16)/2 * pi/2 = 25.13px
  expect(Math.abs(metrics.large.padStartOuter - 16 * piHalf)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(metrics.large.padEndOuter - 16 * piHalf)).toBeLessThanOrEqual(0.5);
});

// What drew a control's label, named when its capitals are off centre: the
// platform fonts Chromium used for the text, the label's computed font and
// the self-hosted faces' load states. CI measured the login buttons 1.23 px
// off in every run while the same Chromium measured them centred on a
// workstation (run 44624, PR #4351), so a failure names its fonts.
async function labelFonts(page: Page, control: Locator) {
  const marker = "data-label-font-probe";
  const computed = await control.evaluate((node, attribute) => {
    const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT, {
      acceptNode: (child) => child.textContent!.trim() ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT,
    });
    const label = walker.nextNode()!.parentElement!;
    label.setAttribute(attribute, "");
    const faces = [...document.fonts].map((face) => `${face.family} ${face.weight} ${face.status}`).join(", ");
    return `computed ${getComputedStyle(label).font}; faces ${faces || "none"}`;
  }, marker);
  const cdp = await page.context().newCDPSession(page);
  try {
    await cdp.send("DOM.enable");
    await cdp.send("CSS.enable");
    const { root } = await cdp.send("DOM.getDocument", { depth: 0 });
    const { nodeId } = await cdp.send("DOM.querySelector", { nodeId: root.nodeId, selector: `[${marker}]` });
    const { fonts } = await cdp.send("CSS.getPlatformFontsForNode", { nodeId });
    const used = fonts.map((font) => `${font.familyName}${font.isCustomFont ? " (web)" : " (system)"} ×${font.glyphCount}`);
    return `drawn with ${used.join(", ") || "nothing"}; ${computed}`;
  } finally {
    await control.evaluate((node, attribute) => node.querySelector(`[${attribute}]`)?.removeAttribute(attribute)
      ?? node.removeAttribute(attribute), marker);
    await cdp.detach();
  }
}

// Where the ink of a control's own text sits against the centre of its border
// box, from a CSS-pixel screenshot: a select's label and a field's value are
// drawn inside the control, out of reach of a Range. The text is set to
// capitals only, so the ink spans exactly the cap height.
async function textInkOffset(page: Page, control: Locator, name: string) {
  const box = (await control.boundingBox())!;
  const data = readFileSync(await artifactScreenshot(control, `${name}.png`)).toString("base64");
  return page.evaluate(async ({ data, height }) => {
    const image = new Image();
    image.src = `data:image/png;base64,${data}`;
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = image.width;
    canvas.height = image.height;
    const context = canvas.getContext("2d")!;
    context.drawImage(image, 0, 0);
    const { data: pixels } = context.getImageData(0, 0, image.width, image.height);
    const at = (x: number, y: number) => pixels.slice((y * image.width + x) * 4, (y * image.width + x) * 4 + 3);
    // Inside the border, and left of a select's chevron.
    const inset = 3;
    const background = at(inset, Math.floor(image.height / 2));
    let weight = 0;
    let moment = 0;
    for (let y = inset; y < image.height - inset; y += 1) {
      let row = 0;
      for (let x = inset * 2; x < Math.floor(image.width * 0.6); x += 1) {
        const pixel = at(x, y);
        row += Math.abs(pixel[0] - background[0]) + Math.abs(pixel[1] - background[1]) + Math.abs(pixel[2] - background[2]);
      }
      weight += row;
      moment += row * (y + 0.5);
    }
    return (moment / weight) * (height / image.height) - height / 2;
  }, { data, height: box.height });
}

// Small controls (Create Sandbox's CPU, Memory, Disk and Delete after) drew
// their 13 px text 2 px above centre with the UI leading (#6799).
test("small selects and fields centre their text", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/components.html`);
  await page.evaluate(() => document.fonts.ready);
  const select = page.locator("#g-small");
  const field = page.locator("#g-small-input");
  await select.evaluate((node: HTMLSelectElement) => { node.options[node.selectedIndex].text = "HHHH"; });
  await field.fill("HHHH");
  for (const [name, control] of [["small select", select], ["small field", field]] as const) {
    await control.scrollIntoViewIfNeeded();
    expect.soft(Math.abs(await textInkOffset(page, control, name.replace(" ", "-"))), name).toBeLessThanOrEqual(0.75);
  }
});

// An icon beside a bare text node keeps the label off centre by up to 1.5 px
// at 390; a span label is trimmed like a text-only button's.
test("buttons with an icon centre their label's capitals", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  for (const [fixture, name, control] of [
    ["sandboxes.html", "+ Create Sandbox", page.locator("main").getByRole("link", { name: "Create Sandbox" })],
    ["create-sandbox.html", "+ Add custom Git URL", page.getByRole("button", { name: "Add custom Git URL" })],
    ["settings-credentials.html", "Reconnect", page.getByRole("button", { name: "Reconnect Work Codex" })],
    ["components.html", "< Back", page.getByRole("button", { name: "Back" })],
    ["login.html", "Continue with GitHub", page.getByRole("link", { name: "Continue with GitHub" })],
    ["login.html", "Continue with Google", page.getByRole("link", { name: "Continue with Google" })],
  ] as const) {
    await page.goto(`${origin}/reference/fixtures/${fixture}`);
    await page.evaluate(() => document.fonts.ready);
    const offset = Math.abs(await capitalsOffset(control));
    const fonts = offset > 0.75 ? `: ${await labelFonts(page, control)}` : "";
    expect.soft(offset, `${name}${fonts}`).toBeLessThanOrEqual(0.75);
  }
});

test("an empty state's hint sits one token below its action, and a stacked header keeps its action beside the title", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/components.html`);
  await page.evaluate(() => document.fonts.ready);

  const empty = page.locator("section.cw-empty", { has: page.getByRole("heading", { name: "No policies yet" }) });
  const action = empty.getByRole("button", { name: "Create policy" });
  const hint = empty.locator(".cw-empty-hint");
  const gap = await page.evaluate(() => {
    const probe = document.createElement("div");
    probe.style.height = "var(--empty-state-gap)";
    document.body.append(probe);
    const height = probe.getBoundingClientRect().height;
    probe.remove();
    return height;
  });
  expect(gap).toBeGreaterThan(0);
  const actionBox = await action.boundingBox();
  const hintBox = await hint.boundingBox();
  expect(actionBox && hintBox).toBeTruthy();
  expect.soft(Math.abs(hintBox!.y - (actionBox!.y + actionBox!.height) - gap), "hint below action").toBeLessThanOrEqual(1);

  const header = page.locator("header.cw-page-header--stacked", { has: page.getByRole("heading", { name: "Network policies" }) });
  const title = header.getByRole("heading", { name: "Network policies" });
  const create = header.getByRole("button", { name: "Create policy" });
  const description = header.locator(".cw-page-description");
  const [headerBox, titleBox, createBox, descriptionBox] = await Promise.all([header, title, create, description].map((part) => part.boundingBox()));
  const centre = (box: { y: number; height: number }) => box.y + box.height / 2;
  expect.soft(Math.abs(centre(titleBox!) - centre(createBox!)), "title and action share a line").toBeLessThanOrEqual(1);
  expect.soft(Math.abs(createBox!.x + createBox!.width - (headerBox!.x + headerBox!.width)), "action meets the right edge").toBeLessThanOrEqual(1);
  expect.soft(titleBox!.x + titleBox!.width, "title and action don't overlap").toBeLessThanOrEqual(createBox!.x);
  expect.soft(descriptionBox!.y, "description below the line").toBeGreaterThanOrEqual(Math.max(titleBox!.y + titleBox!.height, createBox!.y + createBox!.height));
  expect.soft(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), "no horizontal scroll").toBe(true);
});

test("a policy's Used by list sits outside any paragraph and leaves no empty one", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/network-policies.html`);
  const shape = await page.evaluate(() => {
    const popovers = [...document.querySelectorAll(".cw-network-policies [data-field-help-popover]")];
    return {
      popovers: popovers.length,
      insideParagraph: popovers.filter((popover) => popover.parentElement?.closest("p")).length,
      emptyParagraphs: [...document.querySelectorAll(".cw-network-policies p")].filter((p) => p.childNodes.length === 0).length,
    };
  });
  expect(shape.popovers).toBeGreaterThan(0);
  expect(shape.insideParagraph, "a popover inside a paragraph").toBe(0);
  expect(shape.emptyParagraphs, "an empty paragraph the parser left").toBe(0);
});

test("a policy's Used by list opens beside its number and shows every name without scrolling", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/network-policies.html`);
  const count = page.getByRole("button", { name: "14 Sandboxes use open" });
  await count.click();
  const list = page.locator("#used-open");
  await expect(list).toBeVisible();
  const shape = await list.evaluate((popover, trigger) => {
    const box = popover.getBoundingClientRect();
    const button = (trigger as Element).getBoundingClientRect();
    return {
      innerScroll: popover.scrollHeight - popover.clientHeight,
      overflow: getComputedStyle(popover).overflowY,
      names: popover.querySelectorAll("li").length,
      inView: box.left >= 0 && box.right <= innerWidth && box.top >= 0 && box.bottom <= innerHeight,
      besideNumber: Math.abs(box.left - button.left) <= 8 || box.left <= button.right,
      gapToNumber: Math.min(Math.abs(box.top - button.bottom), Math.abs(button.top - box.bottom)),
      height: box.height,
      viewport: innerHeight,
    };
  }, await count.elementHandle());
  expect.soft(shape.innerScroll, "no inner scroll").toBeLessThanOrEqual(0);
  expect.soft(shape.overflow, "nothing to scroll").toBe("visible");
  expect.soft(shape.names, "every name shown").toBe(10);
  expect.soft(shape.inView, "inside the window").toBe(true);
  expect.soft(shape.besideNumber, "starts at the number").toBe(true);
  expect.soft(shape.gapToNumber, "next to the number, above or below it").toBeLessThanOrEqual(12);
  expect.soft(shape.height, "not a full-height panel").toBeLessThan(shape.viewport * 0.8);
});

test("Network policies list refreshes live on network_policy events without disturbing an open Used by popover", async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  let requests = 0;
  await page.route("**/example-org/_fragments/network-policies", async (route) => {
    requests += 1;
    await route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: `<div class="cw-network-policies" id="network-policies-list" data-network-policies-list data-organization-id="example-org" data-refresh-url="/example-org/_fragments/network-policies">
        <div class="cw-table-shell cw-table-shell--plain"><table class="cw-table"><tbody>
          <tr><th scope="row"><a class="cw-mono" href="network-policy.html">docs-and-crates</a></th><td><span class="cw-network-policy-count">2</span></td><td>rev ${3 + requests}</td><td class="cw-network-policy-allows">docs.rs (443) · crates.io (443)</td></tr>
        </tbody></table></div>
      </div>`,
    });
  });

  await page.goto(`${origin}/reference/fixtures/network-policies.html`);
  // Events for another organization trigger no request.
  await page.evaluate(() => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:network_policy", { detail: { organization: "other-org" } }));
  });
  await page.waitForTimeout(100);
  expect(requests).toBe(0);

  // Matching organization refreshes the list in place without reloading.
  await page.evaluate(() => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:network_policy", { detail: { organization: "example-org" } }));
  });
  await expect(page.locator("#network-policies-list")).toContainText("rev 4");
  expect(requests).toBe(1);
  // The create dialog remains outside the swapped region.
  await expect(page.locator("#create-network-policy")).toBeAttached();

  // While a Used by popover is open, live updates wait until it closes.
  await page.goto(`${origin}/reference/fixtures/network-policies.html`);
  const count = page.getByRole("button", { name: "14 Sandboxes use open" });
  await count.click();
  await expect(page.locator("#used-open")).toBeVisible();
  await page.evaluate(() => {
    document.body.dispatchEvent(new CustomEvent("codewire:live:network_policy", { detail: { organization: "example-org" } }));
  });
  await page.waitForTimeout(100);
  expect(requests).toBe(1);
  await expect(page.locator("#used-open")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("#network-policies-list")).toContainText("rev 5");
  expect(requests).toBe(2);
});

// When the homepage floating nav collapses (<= 900 px) and is unscrolled, the
// Get started pill is the leftmost visible item inside the pill bar: its left
// inset must match its top and bottom inset without extra left padding or a
// phantom flex gap after the collapsed brand mark.
test("the collapsed homepage nav insets Get started equally on top, bottom, and left", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/home.html`);
  await page.evaluate(() => document.fonts.ready);

  const nav = page.locator("#floatNav");
  const cta = nav.locator(".nav-cta");
  await expect(cta).toBeVisible();

  const width = page.viewportSize()!.width;
  const insets = await page.evaluate(() => {
    const header = document.querySelector("#floatNav")!.getBoundingClientRect();
    const button = document.querySelector("#floatNav .nav-cta")!.getBoundingClientRect();
    return {
      top: button.top - header.top,
      bottom: header.bottom - button.bottom,
      left: button.left - header.left,
    };
  });

  expect(insets.top, "top inset").toBeGreaterThan(0);
  expect(Math.abs(insets.top - insets.bottom), "top matches bottom inset").toBeLessThanOrEqual(1);

  if (width <= 900) {
    expect(Math.abs(insets.left - insets.top), `collapsed left (${insets.left}) matches top (${insets.top})`).toBeLessThanOrEqual(1);
    expect(Math.abs(insets.left - insets.bottom), `collapsed left (${insets.left}) matches bottom (${insets.bottom})`).toBeLessThanOrEqual(1);
  } else {
    await expect(nav.locator(".nav-links")).toBeVisible();
    expect(insets.left, "desktop nav links sit to the left of Get started").toBeGreaterThan(insets.top);
  }
});

// The homepage top nav "Get started" CTA (and the mobile menu "Get started"
// button) must stay a full rounded pill rather than collapsing to a rounded
// rectangle on desktop or mobile viewports.
test("homepage top nav CTA stays a full pill", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/home.html`);
  await page.evaluate(() => document.fonts.ready);

  const expectFullPill = async (selector: string) => {
    const metrics = await page.locator(selector).evaluate((el) => {
      const style = getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      return {
        height: rect.height,
        radii: [
          parseFloat(style.borderTopLeftRadius),
          parseFloat(style.borderTopRightRadius),
          parseFloat(style.borderBottomRightRadius),
          parseFloat(style.borderBottomLeftRadius),
        ],
      };
    });
    expect(metrics.height, `${selector} height`).toBeGreaterThan(0);
    for (const radius of metrics.radii) {
      expect(radius, `${selector} corner radius is a full pill`).toBeGreaterThanOrEqual(Math.max(metrics.height / 2, 999));
    }
  };

  await expect(page.locator("#floatNav .nav-cta")).toBeVisible();
  await expectFullPill("#floatNav .nav-cta");

  if (page.viewportSize()!.width <= 900) {
    await page.locator("#menuBtn").click();
    await expect(page.locator("#menu .signup")).toBeVisible();
    await expectFullPill("#menu .signup");
  }
});

// Homepage animations must initialize, animate when scrolled into view on both
// desktop and mobile viewports, and recover cleanly from WebGL context loss
// (rebuilding #wire resources on restore and falling back #betaC to its 2D
// renderer instead of showing a black backdrop or lost-canvas placeholder).
test("homepage animations load on scroll and recover from WebGL context loss", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  test.slow();

  const pageErrors: string[] = [];
  const webglErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("console", (msg) => {
    if (msg.text().includes("INVALID_OPERATION") || msg.text().includes("no valid shader program")) {
      webglErrors.push(msg.text());
    }
  });

  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.goto(`${origin}/reference/fixtures/home.html`);
  await page.evaluate(() => document.fonts.ready);

  const viewportWidth = page.viewportSize()!.width;
  expect(viewportWidth).toBeGreaterThan(0);

  const betaBox = await page.locator("#betaC").boundingBox();
  expect(betaBox?.width ?? 0).toBeGreaterThan(100);
  expect(betaBox?.height ?? 0).toBeGreaterThan(40);

  // Run scroll + frame-advance checks and WebGL context-loss recovery inside the
  // page so software WebGL frames do not stall repeated CDP round trips.
  const results = await page.evaluate(async () => {
    const nextFrame = () => new Promise<void>((r) => requestAnimationFrame(() => r()));
    const waitUntil = async <T>(read: () => T, check: (v: T) => boolean, maxMs = 4000, minFrames = 4): Promise<T> => {
      const deadline = performance.now() + maxMs;
      const hardDeadline = performance.now() + Math.max(maxMs, 12000);
      let frames = 0;
      let val = read();
      while (!check(val) && performance.now() < hardDeadline && (frames < minFrames || performance.now() < deadline)) {
        await nextFrame();
        frames += 1;
        val = read();
      }
      return val;
    };
    const scrollTo = (sel: string) => {
      document.querySelector(sel)?.scrollIntoView({ block: "center", behavior: "instant" });
    };
    const sampleCanvas = (sel: string) => {
      const canvas = document.querySelector(sel) as HTMLCanvasElement | null;
      if (!canvas || !canvas.width || !canvas.height) return { nonZero: 0, hash: 0 };
      const tmp = document.createElement("canvas");
      tmp.width = 64;
      tmp.height = 64;
      const ctx = tmp.getContext("2d");
      if (!ctx) return { nonZero: 0, hash: 0 };
      ctx.drawImage(canvas, 0, 0, 64, 64);
      const data = ctx.getImageData(0, 0, 64, 64).data;
      let nonZero = 0;
      let hash = 0;
      for (let i = 0; i < data.length; i += 4) {
        if (data[i] || data[i + 1] || data[i + 2] || data[i + 3]) nonZero += 1;
        hash = (hash * 31 + data[i] + data[i + 1] * 3 + data[i + 2] * 7 + data[i + 3] * 13) >>> 0;
      }
      return { nonZero, hash };
    };

    // 1. Hero terminal live typing + 1080p desktop recording in #desktop
    const heroBefore = document.querySelector("#heroTermOut")?.textContent ?? "";
    const heroAfter = await waitUntil(
      () => document.querySelector("#heroTermOut")?.textContent ?? "",
      (v) => v !== heroBefore,
    );
    scrollTo("#desktop");
    const heroVideo = document.querySelector("#heroDesktopVideo") as HTMLVideoElement | null;
    const heroWidth = await waitUntil(
      () => heroVideo?.videoWidth ?? 0,
      (w) => w > 0,
      5000,
    );

    // 2. Speed trio figures animate independently on scroll
    scrollTo(".cw-start-figure");
    const startBefore = document.querySelector("[data-start-clock]")?.textContent ?? "";
    const startAfter = await waitUntil(
      () => document.querySelector("[data-start-clock]")?.textContent ?? "",
      (v) => v !== startBefore,
    );

    scrollTo(".cw-sleep-figure");
    const sleepBefore = document.querySelector(".cw-sleep-figure [data-reveal-clip]")?.getAttribute("width") ?? "";
    const sleepAfter = await waitUntil(
      () => document.querySelector(".cw-sleep-figure [data-reveal-clip]")?.getAttribute("width") ?? "",
      (v) => v !== sleepBefore,
    );

    scrollTo(".cw-fork-figure");
    const forkBefore = document.querySelector(".cw-fork-figure [data-reveal-clip]")?.getAttribute("width") ?? "";
    const forkAfter = await waitUntil(
      () => document.querySelector(".cw-fork-figure [data-reveal-clip]")?.getAttribute("width") ?? "",
      (v) => v !== forkBefore,
    );

    // 3. Safety proxy stream
    scrollTo("#safety");
    const safetyLive = document.querySelector("#safety")?.hasAttribute("data-proxy-live") ?? false;
    const reqEl = document.querySelector("#safety .cw-cross-in .cw-cross-req") as HTMLElement | null;
    const reqBefore = reqEl?.style.transform ?? "";
    const reqAfter = await waitUntil(
      () => (document.querySelector("#safety .cw-cross-in .cw-cross-req") as HTMLElement | null)?.style.transform ?? "",
      (v) => v !== reqBefore,
    );

    // 4. 2D canvas diagrams (#szc, #netc, #isoc)
    const canvases: Record<string, { nonZero: number; changed: boolean }> = {};
    for (const sel of ["#szc", "#netc", "#isoc"]) {
      scrollTo(sel);
      const first = await waitUntil(() => sampleCanvas(sel), (s) => s.nonZero > 0);
      const second = await waitUntil(() => sampleCanvas(sel), (s) => s.hash !== first.hash);
      canvases[sel] = { nonZero: first.nonZero, changed: second.hash !== first.hash };
    }

    // 5. WebGL context loss/restore on #wire and CPU 2D fallback on #betaC
    scrollTo("#betaC");
    const recovery = {
      wireTested: false,
      wireHiddenWhileLost: false,
      wireVisibleAfterRestore: false,
      wireGlError: 0,
      betaFellBackTo2d: false,
      betaNonZeroPixels: 0,
    };

    const wire = document.getElementById("wire") as HTMLCanvasElement | null;
    const wireGl = wire?.getContext("webgl");
    const wireLose = wireGl?.getExtension("WEBGL_lose_context");
    if (wire && wireGl && wireLose && !wireGl.isContextLost()) {
      recovery.wireTested = true;
      wireLose.loseContext();
      await waitUntil(() => wire.hidden === true, (v) => v, 1500);
      recovery.wireHiddenWhileLost = wire.hidden === true;
      wireLose.restoreContext();
      await waitUntil(() => wire.hidden === false, (v) => v, 3000);
      await nextFrame();
      recovery.wireVisibleAfterRestore = wire.hidden === false;
      recovery.wireGlError = wireGl.getError();
    }

    const beta = document.getElementById("betaC") as HTMLCanvasElement | null;
    const betaGl = beta?.getContext("webgl");
    const betaLose = betaGl?.getExtension("WEBGL_lose_context");
    if (beta && betaGl && betaLose && !betaGl.isContextLost()) {
      betaLose.loseContext();
      await waitUntil(() => Boolean((document.getElementById("betaC") as HTMLCanvasElement | null)?.getContext("2d")), (v) => v, 2000);
    }
    const betaAfter = document.getElementById("betaC") as HTMLCanvasElement | null;
    recovery.betaFellBackTo2d = Boolean(betaAfter?.getContext("2d"));
    recovery.betaNonZeroPixels = sampleCanvas("#betaC").nonZero;

    return {
      heroChanged: heroAfter !== heroBefore,
      heroLoaded: heroWidth >= 1280,
      startChanged: startAfter !== startBefore,
      sleepChanged: sleepAfter !== sleepBefore,
      forkChanged: forkAfter !== forkBefore,
      safetyLive,
      safetyChanged: reqAfter !== reqBefore,
      canvases,
      recovery,
    };
  });

  expect(results.heroChanged, "#heroTermOut types live").toBe(true);
  expect(results.heroLoaded, "#heroDesktopVideo loads 1080p recording").toBe(true);
  expect(results.startChanged, ".cw-start-figure clock advances").toBe(true);
  expect(results.sleepChanged, ".cw-sleep-figure SVG clip advances").toBe(true);
  expect(results.forkChanged, ".cw-fork-figure SVG clip advances").toBe(true);
  expect(results.safetyLive, "#safety initializes data-proxy-live").toBe(true);
  expect(results.safetyChanged, "#safety request stream animates").toBe(true);
  for (const sel of ["#szc", "#netc", "#isoc"]) {
    expect(results.canvases[sel]?.nonZero ?? 0, `${sel} paints visible pixels`).toBeGreaterThan(0);
    expect(results.canvases[sel]?.changed, `${sel} animates across frames`).toBe(true);
  }
  if (results.recovery.wireTested) {
    expect(results.recovery.wireHiddenWhileLost, "#wire hides while WebGL context is lost").toBe(true);
    expect(results.recovery.wireVisibleAfterRestore, "#wire restores after WebGL context is restored").toBe(true);
    expect(results.recovery.wireGlError, "#wire draws with zero WebGL errors after restore").toBe(0);
  }
  expect(results.recovery.betaFellBackTo2d, "#betaC falls back to 2D canvas after WebGL loss").toBe(true);
  expect(results.recovery.betaNonZeroPixels, "#betaC 2D fallback paints visible pixels").toBeGreaterThan(0);
  expect(pageErrors, "no page errors").toEqual([]);
  expect(webglErrors, "no WebGL INVALID_OPERATION warnings after restore").toEqual([]);
});

test("homepage animations honor prefers-reduced-motion", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");

  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto(`${origin}/reference/fixtures/home.html`);
  await page.evaluate(() => document.fonts.ready);

  expect(page.viewportSize()!.width).toBeGreaterThan(0);

  // Hero terminal renders complete text and desktop recording stays paused under reduced motion.
  const heroText = await page.locator("#heroTermOut").textContent();
  expect(heroText).toContain("cw ports api --publish 3000 --label web");
  const heroPaused = await page.locator("#heroDesktopVideo").evaluate((el) => (el as HTMLVideoElement).paused);
  expect(heroPaused).toBe(true);

  // Speed trio stays at its completed static state.
  await page.locator(".cw-start-figure").scrollIntoViewIfNeeded();
  await expect(page.locator("[data-start-clock]")).toHaveText("13.5");
  await expect(page.locator(".cw-start-figure")).toHaveAttribute("data-start-state", "done");
  await expect(page.locator("[data-create-clock]")).toHaveText("550 ms");

  await page.locator(".cw-sleep-figure").scrollIntoViewIfNeeded();
  await expect(page.locator(".cw-sleep-figure [data-reveal-clip]")).toHaveAttribute("width", "100.00");

  // 2D canvases render static non-empty frames and do not animate.
  await page.locator("#isoc").scrollIntoViewIfNeeded();
  const isoSample = () => page.locator("#isoc").evaluate((el) => {
    const canvas = el as HTMLCanvasElement;
    if (!canvas.width || !canvas.height) return { nonZero: 0, hash: 0 };
    const tmp = document.createElement("canvas");
    tmp.width = 64;
    tmp.height = 64;
    const ctx = tmp.getContext("2d");
    if (!ctx) return { nonZero: 0, hash: 0 };
    ctx.drawImage(canvas, 0, 0, 64, 64);
    const d = ctx.getImageData(0, 0, 64, 64).data;
    let nonZero = 0;
    let hash = 0;
    for (let i = 0; i < d.length; i += 4) {
      if (d[i] || d[i + 1] || d[i + 2] || d[i + 3]) nonZero += 1;
      hash = (hash * 31 + d[i] + d[i + 1] * 3 + d[i + 2] * 7 + d[i + 3] * 13) >>> 0;
    }
    return { nonZero, hash };
  });

  const before = await isoSample();
  expect(before.nonZero, "#isoc renders a static frame under reduced motion").toBeGreaterThan(0);
  await page.waitForTimeout(400);
  const after = await isoSample();
  expect(after.hash, "#isoc stays still under reduced motion").toBe(before.hash);
});

// What draws every fixture: the browser's GPU process. A host GPU driver in it
// can block, and then no frame arrives and every click waits out its timeout
// for a stable element (#3019). playwright.config.ts keeps the browser off the
// host GPU; this checks the running browser. On a runner without a GPU it
// holds nothing either way; the workstation is where it matters.
const hostGpuDevice = /^\/dev\/(?:nvidia|dri\/)/;

function processIds() {
  return readdirSync("/proc").filter((name) => /^\d+$/.test(name)).map(Number);
}

// The parent from /proc/<pid>/stat; the command name before it may hold spaces.
function parentOf(pid: number) {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    return Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1]);
  } catch {
    return undefined;
  }
}

function descendantsOf(root: number) {
  const children = new Map<number, number[]>();
  for (const pid of processIds()) {
    const parent = parentOf(pid);
    if (parent !== undefined) children.set(parent, [...(children.get(parent) ?? []), pid]);
  }
  const found: number[] = [];
  const queue = [root];
  while (queue.length) {
    for (const child of children.get(queue.shift()!) ?? []) {
      found.push(child);
      queue.push(child);
    }
  }
  return found;
}

function commandLine(pid: number) {
  try {
    return readFileSync(`/proc/${pid}/cmdline`, "utf8");
  } catch {
    return "";
  }
}

function openDevices(pid: number) {
  try {
    return readdirSync(`/proc/${pid}/fd`).flatMap((fd) => {
      try {
        return [readlinkSync(`/proc/${pid}/fd/${fd}`)];
      } catch {
        return [];
      }
    });
  } catch {
    return [];
  }
}

test("the browser draws without a host GPU driver", async ({ browser }) => {
  test.skip(process.platform !== "linux", "Reads the browser's GPU process from /proc");
  const page = await browser.newPage();
  await page.setContent("<p>frame</p>");
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  // This worker launched the browser, so its GPU process descends from it.
  const gpuProcesses = descendantsOf(process.pid).filter((pid) => commandLine(pid).includes("--type=gpu-process"));
  expect(gpuProcesses.length, "the browser's GPU process").toBeGreaterThan(0);
  const held = gpuProcesses.flatMap((pid) => openDevices(pid).filter((target) => hostGpuDevice.test(target)));
  expect([...new Set(held)].sort(), "host GPU devices the GPU process holds").toEqual([]);
  await page.close();
});

// Nor can it reach the desktop session: playwright.config.ts launches it
// without the display variables (#3019). Its environment is the launch
// options' env as this run resolves them for the project; an unset env would
// hand it the runner's whole environment. (Chromium rewrites its own
// /proc/<pid>/environ for process titles, so that cannot be read instead.)
const desktopVariables = new Set(["DISPLAY", "WAYLAND_DISPLAY"]);

test("the browser launches without the desktop display variables", async ({ browser }, testInfo) => {
  expect(browser.isConnected()).toBe(true);
  const { launchOptions } = testInfo.project.use as { launchOptions?: { env?: Record<string, unknown> } };
  expect(launchOptions?.env, "the browser's launch environment is set, not inherited").toBeDefined();
  expect(Object.keys(launchOptions!.env!).filter((name) => desktopVariables.has(name)), "desktop variables").toEqual([]);
});

test("Admin Account Access contains its table at phone width and formats Created as a date", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/admin-accounts.html`);
  await expect(page.getByRole("heading", { level: 1, name: "Manage account access" })).toBeVisible();

  const layout = await page.evaluate(() => {
    const wrap = document.querySelector(".cw-table-wrap")!;
    const header = document.querySelector(".cw-section-header")!;
    const heading = header.querySelector("div")!.getBoundingClientRect();
    const filters = document.querySelector(".cw-table-toolbar nav, .cw-section-header nav")!.getBoundingClientRect();
    const createdDates = [...document.querySelectorAll(".cw-access-table tbody tr td:nth-child(4) time")]
      .map((node) => ({ text: (node.textContent || "").trim(), datetime: node.getAttribute("datetime") || "" }));
    const allTimeTexts = [...document.querySelectorAll(".cw-access-table time")]
      .map((node) => (node.textContent || "").trim());
    return {
      innerWidth: window.innerWidth,
      docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      wrapOverflowX: getComputedStyle(wrap).overflowX,
      wrapRight: wrap.getBoundingClientRect().right,
      wrapScrollWidth: wrap.scrollWidth,
      wrapClientWidth: wrap.clientWidth,
      headingBottom: heading.bottom,
      filtersTop: filters.top,
      createdDates,
      allTimeTexts,
    };
  });

  expect(layout.docOverflow, "page does not scroll sideways").toBeLessThanOrEqual(0);
  expect(layout.wrapRight, "table wrap stays within viewport").toBeLessThanOrEqual(layout.innerWidth + 1);
  if (layout.innerWidth <= 480) {
    expect(layout.wrapOverflowX, "table scrolls inside its container").toBe("auto");
    expect(layout.wrapScrollWidth, "wide table overflows its wrap rather than the page").toBeGreaterThan(layout.wrapClientWidth);
    expect(layout.filtersTop, "filter pills stack under the section heading on phones").toBeGreaterThanOrEqual(layout.headingBottom - 1);
  }
  expect(layout.createdDates.length).toBeGreaterThan(0);
  for (const entry of layout.createdDates) {
    expect(entry.text, `Created reads as a date (${entry.datetime})`).toMatch(/^[A-Z][a-z]{2} \d{1,2}, \d{4}$/);
    expect(entry.datetime).toBeTruthy();
  }
  for (const text of layout.allTimeTexts) {
    expect(text, "no raw ISO timestamps in table cells").not.toMatch(/T\d{2}:\d{2}/);
  }
});

// Journey: docs/journeys/public-controls.md ("Inspect /clusters capabilities and estimator layout").
test("Clusters page capabilities and estimator align cleanly on desktop and stack on phones", { tag: "@mobile" }, async ({ page, isMobile }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  await page.goto(`${origin}/reference/fixtures/clusters.html`);
  await page.evaluate(() => document.fonts.ready);

  const section = page.locator("#story");
  await section.scrollIntoViewIfNeeded();
  await expect(section.getByRole("heading", { level: 2, name: "Full control without building a virtualization team." })).toBeVisible();

  const pricing = page.locator("#managed-cluster");
  await pricing.scrollIntoViewIfNeeded();
  const demo = pricing.getByRole("link", { name: "Book a demo" });
  const talk = pricing.getByRole("link", { name: "Talk to engineering" });
  await expect(demo).toHaveAttribute("href", "https://cal.com/noel-jackson-m0boi4/codewire-demo");
  await expect(demo).toHaveAttribute("data-demo-trigger", "");
  await expect(talk).toHaveAttribute("href", "mailto:hello@codewire.sh");

  if (!isMobile) {
    const talkRestBg = await talk.evaluate((el) => getComputedStyle(el).backgroundColor);
    await talk.hover();
    await expect.poll(() => talk.evaluate((el) => getComputedStyle(el).backgroundColor)).not.toBe(talkRestBg);
  }

  const geometry = await page.evaluate(() => {
    const capSection = document.querySelector("#story")!;
    const cards = [...capSection.querySelectorAll(".ca-cl-cap-item")].map((el) => el.getBoundingClientRect());
    const pills = [...document.querySelectorAll("#managed-cluster .pill")].map((el) => ({
      height: el.getBoundingClientRect().height,
      radius: parseFloat(getComputedStyle(el).borderTopLeftRadius),
    }));
    const footerCta = document.querySelector(".ca-footer-room .cta-strip")!.getBoundingClientRect();
    const footerBar = document.querySelector(".ca-footer-room .site-footer")!.getBoundingClientRect();
    return {
      innerWidth: window.innerWidth,
      docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      cards: cards.map((r) => ({ top: r.top, height: r.height, left: r.left, right: r.right })),
      pills,
      footerDeltaLeft: Math.abs(footerBar.left - footerCta.left),
      footerDeltaRight: Math.abs(footerBar.right - footerCta.right),
    };
  });

  expect(geometry.docOverflow, "page does not scroll sideways").toBeLessThanOrEqual(0);
  expect(geometry.cards).toHaveLength(4);
  for (const pill of geometry.pills) {
    expect(pill.radius, "pill end-caps stay fully rounded").toBeGreaterThanOrEqual(pill.height / 2 - 1);
  }
  expect(geometry.footerDeltaLeft, "footer aligns to container left edge").toBeLessThanOrEqual(2);
  expect(geometry.footerDeltaRight, "footer aligns to container right edge").toBeLessThanOrEqual(2);
  if (geometry.innerWidth >= 1025) {
    expect(Math.abs(geometry.cards[0].top - geometry.cards[1].top), "top-row cards share top edge").toBeLessThanOrEqual(1);
    expect(Math.abs(geometry.cards[2].top - geometry.cards[3].top), "bottom-row cards share top edge").toBeLessThanOrEqual(1);
    expect(geometry.cards[2].top, "second row sits below first row").toBeGreaterThan(geometry.cards[0].top);
  } else if (geometry.innerWidth <= 560) {
    for (let i = 1; i < geometry.cards.length; i += 1) {
      expect(geometry.cards[i].top, "mobile cards stack vertically").toBeGreaterThan(geometry.cards[i - 1].top);
    }
  }
});

test("auth pages place OAuth provider buttons above the divider and email/password form", { tag: "@mobile" }, async ({ page }) => {
  const origin = process.env.CODEWIRE_DESIGN_ORIGIN;
  test.skip(!origin, "Run make design-system for fixture checks");
  for (const fixture of ["login.html", "login-preview.html", "signup.html"]) {
    await page.goto(`${origin}/reference/fixtures/${fixture}`);
    await page.evaluate(() => document.fonts.ready);

    const github = page.getByRole("link", { name: "Continue with GitHub" });
    const google = page.getByRole("link", { name: "Continue with Google" });
    const divider = page.locator(".cw-auth-divider");
    const email = page.locator("#email");
    const password = page.locator("#password");

    await expect(github, `${fixture}: GitHub CTA`).toBeVisible();
    await expect(google, `${fixture}: Google CTA`).toBeVisible();
    await expect(divider, `${fixture}: divider text`).toHaveText("or continue with email");
    await expect(email, `${fixture}: email field`).toBeVisible();
    await expect(password, `${fixture}: password field`).toBeVisible();

    const [githubBox, googleBox, dividerBox, emailBox, passwordBox] = await Promise.all([
      github.boundingBox(),
      google.boundingBox(),
      divider.boundingBox(),
      email.boundingBox(),
      password.boundingBox(),
    ]);
    expect(githubBox && googleBox && dividerBox && emailBox && passwordBox, `${fixture}: boxes`).toBeTruthy();
    expect(googleBox!.y, `${fixture}: Google sits below GitHub`).toBeGreaterThan(githubBox!.y + githubBox!.height);
    expect(dividerBox!.y, `${fixture}: divider sits below OAuth buttons`).toBeGreaterThan(googleBox!.y + googleBox!.height);
    expect(emailBox!.y, `${fixture}: email input sits below divider`).toBeGreaterThan(dividerBox!.y + dividerBox!.height);
    expect(passwordBox!.y, `${fixture}: password input sits below email`).toBeGreaterThan(emailBox!.y + emailBox!.height);
  }

  await page.goto(`${origin}/reference/fixtures/signup-invited.html`);
  await expect(page.locator(".cw-auth-alternatives")).toHaveCount(0);
  await expect(page.locator(".cw-auth-divider")).toHaveCount(0);
  await expect(page.locator("#email")).toBeVisible();
});
