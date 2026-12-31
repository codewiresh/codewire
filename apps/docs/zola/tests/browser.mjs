import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import process from "node:process";

const moduleSpecifier = process.env.CODEWIRE_PLAYWRIGHT_MODULE || "playwright";
const { chromium } = await import(moduleSpecifier);
const baseUrl = new URL(process.env.CODEWIRE_DOCS_URL || "http://127.0.0.1:5173/docs");
const screenshotDirectory = resolve(process.env.CODEWIRE_DOCS_SCREENSHOT_DIR || "/tmp/codewire-zola-screenshots");

const ensure = (condition, message) => {
  if (!condition) throw new Error(message);
};

// A test browser never reaches the desktop session: no display variable, so
// nothing it loads can open the owner's X or Wayland server (#3019).
const browserEnvironment = Object.fromEntries(Object.entries(process.env)
  .filter(([name, value]) => value !== undefined && name !== "DISPLAY" && name !== "WAYLAND_DISPLAY"));
const browser = await chromium.launch({ headless: true, env: browserEnvironment });
const context = await browser.newContext({
  viewport: { width: 1440, height: 900 },
  colorScheme: "dark",
});
const externalRequests = new Set();
const browserErrors = [];
const failedResources = [];
const cspViolations = [];

const watchContext = (targetContext) => {
  targetContext.on("request", (request) => {
    const target = new URL(request.url());
    if (["http:", "https:", "ws:", "wss:"].includes(target.protocol) && target.host !== baseUrl.host) {
      externalRequests.add(request.url());
    }
  });
  targetContext.on("requestfailed", (request) => failedResources.push(`${request.resourceType()} ${request.url()} ${request.failure()?.errorText || "failed"}`));
  targetContext.on("response", (response) => {
    const resourceType = response.request().resourceType();
    if (["document", "stylesheet", "script", "image", "font", "fetch"].includes(resourceType) && response.status() >= 400) {
      failedResources.push(`${resourceType} ${response.url()} ${response.status()}`);
    }
  });
};

const watchPage = async (page) => {
  await page.exposeFunction("__recordCspViolation", (violation) => cspViolations.push(violation));
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (event) => {
      globalThis.__recordCspViolation(`${event.violatedDirective} ${event.blockedURI}`);
    });
  });
  page.on("pageerror", (error) => browserErrors.push(error.message));
};

watchContext(context);

await mkdir(screenshotDirectory, { recursive: true });

try {
  const desktop = await context.newPage();
  await watchPage(desktop);
  await desktop.goto(baseUrl.href, { waitUntil: "networkidle" });
  ensure(await desktop.title() === "What is Codewire? · Codewire", "desktop title mismatch");
  ensure(await desktop.locator(".docs-nav-link").count() === 66, "desktop navigation is not the 66-route manifest");
  ensure(await desktop.locator(".docs-nav-link[aria-current='page']").count() === 1, "desktop navigation has no unique active route");
  const resolvedTokenColor = (page, token) => page.evaluate((name) => {
    const probe = document.createElement("div");
    probe.style.backgroundColor = `var(${name})`;
    document.documentElement.append(probe);
    const color = getComputedStyle(probe).backgroundColor;
    probe.remove();
    return color;
  }, token);

  const verifyBrandWordmarkVisible = async (page, mode) => {
    const metrics = await page.evaluate(() => {
      const img = document.querySelector(".docs-brand img");
      const topbar = document.querySelector(".docs-topbar");
      if (!img || !topbar) return { error: "missing .docs-brand img or .docs-topbar" };
      const rect = img.getBoundingClientRect();
      if (!img.complete || img.naturalWidth === 0 || img.naturalHeight === 0) {
        return { error: `wordmark image failed to load (complete=${img.complete}, natural=${img.naturalWidth}x${img.naturalHeight})` };
      }
      if (rect.width < 100 || rect.height < 20) {
        return { error: `wordmark rendered size too small (${rect.width}x${rect.height})` };
      }
      const bgMatch = getComputedStyle(topbar).backgroundColor.match(/\d+/g);
      const bg = bgMatch ? bgMatch.slice(0, 3).map(Number) : [0, 0, 0];
      const bgLuma = 0.2126 * bg[0] + 0.7152 * bg[1] + 0.0722 * bg[2];

      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(rect.width));
      canvas.height = Math.max(1, Math.round(rect.height));
      const ctx = canvas.getContext("2d");
      const filter = getComputedStyle(img).filter;
      if (filter && filter !== "none") ctx.filter = filter;
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
      let opaquePixels = 0;
      let lumaSum = 0;
      for (let i = 0; i < data.length; i += 4) {
        if (data[i + 3] > 128) {
          opaquePixels += 1;
          lumaSum += 0.2126 * data[i] + 0.7152 * data[i + 1] + 0.0722 * data[i + 2];
        }
      }
      const avgLuma = opaquePixels > 0 ? lumaSum / opaquePixels : bgLuma;
      return {
        opaquePixels,
        avgLuma,
        bgLuma,
        contrastDiff: Math.abs(avgLuma - bgLuma),
      };
    });
    ensure(!metrics.error, `${mode} docs wordmark check failed: ${metrics.error}`);
    ensure(
      metrics.opaquePixels > 100,
      `${mode} docs wordmark rendered too few opaque pixels (${metrics.opaquePixels})`,
    );
    ensure(
      metrics.contrastDiff >= 120,
      `${mode} docs wordmark has insufficient contrast against topbar (logo luma=${metrics.avgLuma.toFixed(1)}, bg luma=${metrics.bgLuma.toFixed(1)})`,
    );
  };

  const darkBg = await desktop.locator("body").evaluate((body) => getComputedStyle(body).backgroundColor);
  const expectedDarkBg = await resolvedTokenColor(desktop, "--dark-bg-base");
  ensure(expectedDarkBg && darkBg === expectedDarkBg, `The design-system background token is not active (${darkBg} !== ${expectedDarkBg})`);
  await verifyBrandWordmarkVisible(desktop, "dark");
  const monoLoaded = await desktop.evaluate(async () => {
    await document.fonts.ready;
    return [...document.fonts].some((font) => font.family.replace(/["']/g, "") === "Geist Mono" && font.status === "loaded");
  });
  ensure(monoLoaded, "shared Geist Mono font did not load on the docs page");

  await desktop.keyboard.press("/");
  const search = desktop.locator("[data-docs-search-input]");
  ensure(await search.evaluate((element) => element === document.activeElement), "slash shortcut did not focus search");
  await search.fill("environment statuses");
  const searchOptions = desktop.locator("[data-docs-search-results] [role='option']");
  await searchOptions.first().waitFor({ state: "visible" });
  ensure(await searchOptions.count() > 0, "search returned no local results");
  await search.press("ArrowDown");
  const selected = desktop.locator("[data-docs-search-results] [aria-selected='true'] a");
  const resultUrl = new URL(await selected.getAttribute("href"), baseUrl);
  ensure(!resultUrl.pathname.endsWith("/"), "search result uses a trailing-slash URL");
  await Promise.all([
    desktop.waitForURL((url) => url.pathname === resultUrl.pathname),
    search.press("Enter"),
  ]);
  ensure(await desktop.locator(".docs-nav-link[aria-current='page']").count() === 1, "search navigation lost active-route state");
  await desktop.screenshot({ path: resolve(screenshotDirectory, "docs-desktop-1440x900.png"), fullPage: true });

  await desktop.goto(new URL("docs/reference/openssf", baseUrl.origin + "/").href, { waitUntil: "networkidle" });
  ensure(await desktop.title() === "OpenSSF security posture · Codewire", "OpenSSF page title mismatch");
  ensure(await desktop.locator(".docs-security-posture").count() === 1, "OpenSSF report is missing");
  ensure(await desktop.locator(".docs-security-posture table, .docs-security-unavailable").count() > 0, "OpenSSF report has neither results nor its unavailable state");
  ensure(await desktop.locator("a[href^='https://scorecard.dev/viewer/']").count() > 0, "OpenSSF report has no authoritative viewer link");
  await desktop.screenshot({ path: resolve(screenshotDirectory, "docs-openssf-1440x900.png"), fullPage: true });

  const mobile = await context.newPage();
  await mobile.setViewportSize({ width: 390, height: 844 });
  await watchPage(mobile);
  await mobile.goto(baseUrl.href, { waitUntil: "networkidle" });
  const toggle = mobile.locator("[data-docs-nav-toggle]");
  await toggle.click();
  ensure(await toggle.getAttribute("aria-expanded") === "true", "mobile navigation did not expose expanded state");
  const sidebar = mobile.locator("#docs-sidebar");
  await mobile.waitForFunction(() => document.querySelector("#docs-sidebar")?.getBoundingClientRect().x >= -1);
  const sidebarBox = await sidebar.boundingBox();
  ensure(sidebarBox && sidebarBox.width >= 300, "mobile navigation is not fully visible after opening");
  await mobile.screenshot({ path: resolve(screenshotDirectory, "docs-mobile-390x844.png") });
  await mobile.keyboard.press("Escape");
  ensure(await toggle.getAttribute("aria-expanded") === "false", "Escape did not close mobile navigation");

  // A light system turns the docs light: the white wordmark takes the design tokens' light logo filter, and code takes
  // the light syntax theme.
  const lightContext = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "light" });
  watchContext(lightContext);
  const light = await lightContext.newPage();
  await watchPage(light);
  await light.goto(new URL("docs/environments/codewire-yaml", baseUrl.origin + "/").href, { waitUntil: "networkidle" });
  const lightBg = await light.locator("body").evaluate((body) => getComputedStyle(body).backgroundColor);
  const expectedLightBg = await resolvedTokenColor(light, "--light-bg-base");
  ensure(expectedLightBg && lightBg === expectedLightBg && lightBg !== darkBg, `light docs background does not match --light-bg-base (${lightBg} !== ${expectedLightBg})`);
  const { lightLogoFilter, wordmarkFilter } = await light.locator(".docs-brand img").evaluate((img) => ({
    lightLogoFilter: getComputedStyle(document.documentElement).getPropertyValue("--light-logo-filter").trim(),
    wordmarkFilter: getComputedStyle(img).filter,
  }));
  ensure(lightLogoFilter !== "" && lightLogoFilter !== "none", `the light logo filter token leaves the white wordmark white: ${lightLogoFilter || "unset"}`);
  ensure(wordmarkFilter === lightLogoFilter, `light docs wordmark filter ${wordmarkFilter} is not the light logo filter token ${lightLogoFilter}`);
  await verifyBrandWordmarkVisible(light, "light");
  ensure(await light.locator("pre.z-code").first().evaluate((pre) => getComputedStyle(pre).color) === "rgb(36, 41, 46)", "light docs code does not use the light syntax theme");
  await light.screenshot({ path: resolve(screenshotDirectory, "docs-light-1440x900.png") });
  await lightContext.close();

  ensure(externalRequests.size === 0, `external browser requests detected: ${[...externalRequests].join(", ")}`);
  ensure(browserErrors.length === 0, `browser errors detected: ${browserErrors.join("; ")}`);
  ensure(cspViolations.length === 0, `CSP violations detected: ${cspViolations.join("; ")}`);
  ensure(failedResources.length === 0, `browser resources failed: ${failedResources.join("; ")}`);
  console.log(`browser verification passed; screenshots=${screenshotDirectory}`);
} finally {
  await browser.close();
}
