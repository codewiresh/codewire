#!/usr/bin/env node
/**
 * Generate per-page 1200x630 Open Graph PNG cards for every route in routes.toml.
 *
 * Each card filename carries a deterministic 10-char SHA-256 content hash of its
 * template version + page metadata (`og/<slug>.<hash10>.png`). Editing a page's
 * title/description or bumping OG_TEMPLATE_VERSION produces a fresh filename,
 * removes stale PNGs, and updates `og-manifest.json` so social crawlers and CDNs
 * automatically invalidate old previews.
 *
 * Usage:
 *   node apps/docs/zola/generate_og.mjs [--force] [--only /docs,/docs/quickstart] [--site]
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import process from "node:process";

export const OG_TEMPLATE_VERSION = 2;
const WIDTH = 1200;
const HEIGHT = 630;

const SITE_ROOT = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SITE_ROOT, "../../..");
const ROUTES_PATH = join(SITE_ROOT, "routes.toml");
const MANIFEST_PATH = join(SITE_ROOT, "og-manifest.json");
const OG_DIR = join(SITE_ROOT, "static/og");
const SITE_SHARE_PNG_PATH = join(REPO_ROOT, "packages/codewire-design/assets/share-1200x630.png");
const WORDMARK_PATH = join(SITE_ROOT, "static/codewire-wordmark.svg");
const FONTS_DIR = join(REPO_ROOT, "crates/codewire-dashboard-web/assets/fonts");

const SITE_SHARE_CARD = {
  canonical: "",
  title: "Personal computers for\nagents and humans.",
  description:
    "Persistent Linux VMs with a credential proxy and network controls, locally or in the cloud.",
};

function slugFor(canonical) {
  if (canonical === "/docs") return "index";
  return canonical.replace(/^\/docs\//, "").replaceAll("/", "-");
}

function parseRoutesToml(text) {
  const routes = [];
  let current = null;
  for (const raw of text.splitlines ? text.splitlines() : text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (line === "[[routes]]") {
      if (current) routes.push(current);
      current = {};
      continue;
    }
    if (!current) continue;
    const match = line.match(/^([a-z_]+)\s*=\s*"([^"]*)"$/);
    if (match) current[match[1]] = match[2];
  }
  if (current) routes.push(current);
  return routes;
}

function parseFrontMatter(text, sourcePath) {
  const isToml = text.startsWith("+++\n");
  const isYaml = text.startsWith("---\n");
  if (!isToml && !isYaml) {
    throw new Error(`missing front matter in ${sourcePath}`);
  }
  const delim = isToml ? "\n+++\n" : "\n---\n";
  const end = text.indexOf(delim, 4);
  if (end < 0) throw new Error(`unterminated front matter in ${sourcePath}`);
  const block = text.slice(4, end);
  const values = {};
  for (const raw of block.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const sep = isToml ? "=" : ":";
    const idx = line.indexOf(sep);
    if (idx < 0) continue;
    const key = line.slice(0, idx).trim();
    let val = line.slice(idx + 1).trim();
    if (val.startsWith("[")) {
      try {
        values[key] = JSON.parse(val);
      } catch {
        values[key] = val;
      }
    } else if (val.length >= 2 && ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'")))) {
      val = val.startsWith('"') ? JSON.parse(val) : val.slice(1, -1);
      values[key] = val;
    } else {
      values[key] = val;
    }
  }
  return values;
}

export function cardHash({ canonical, title, description }) {
  const payload = JSON.stringify({
    canonical,
    description,
    template_version: OG_TEMPLATE_VERSION,
    title,
  });
  return createHash("sha256").update(payload).digest("hex").slice(0, 10);
}

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function titleFontSize(title) {
  if (title.length <= 22) return 70;
  if (title.length <= 34) return 60;
  return 50;
}

function renderCardHtml({ canonical, title, description, fonts, wordmarkSvg }) {
  const pathSuffix = canonical || "";
  const titleHtml = String(title)
    .split("\n")
    .map((line) => escapeHtml(line))
    .join("<br>");
  const fontSize = title.includes("\n") ? 72 : titleFontSize(title);

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  @font-face {
    font-family: "Schibsted Grotesk";
    font-style: normal;
    font-weight: 400 900;
    src: url("data:font/woff2;base64,${fonts.sansLatinExt}") format("woff2");
    unicode-range: U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF;
  }
  @font-face {
    font-family: "Schibsted Grotesk";
    font-style: normal;
    font-weight: 400 900;
    src: url("data:font/woff2;base64,${fonts.sansLatin}") format("woff2");
    unicode-range: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD;
  }
  @font-face {
    font-family: "Geist Mono";
    font-style: normal;
    font-weight: 100 900;
    src: url("data:font/woff2;base64,${fonts.mono}") format("woff2");
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: ${WIDTH}px;
    height: ${HEIGHT}px;
    overflow: hidden;
    background: #000000;
    color: #ffffff;
    font-family: "Schibsted Grotesk", -apple-system, BlinkMacSystemFont, sans-serif;
    -webkit-font-smoothing: antialiased;
    text-rendering: geometricPrecision;
  }
  .card {
    width: ${WIDTH}px;
    height: ${HEIGHT}px;
    background: #000000;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    padding: 76px 88px 68px 88px;
  }
  .top {
    display: flex;
    align-items: center;
  }
  .brand svg {
    display: block;
    height: 40px;
    width: auto;
    color: #ffffff;
  }
  .body {
    display: flex;
    flex-direction: column;
    gap: 24px;
    max-width: 1020px;
    margin: auto 0;
  }
  h1 {
    font-size: ${fontSize}px;
    font-weight: 600;
    line-height: 1.05;
    letter-spacing: -0.032em;
    color: #ffffff;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .desc {
    font-size: 27px;
    font-weight: 400;
    line-height: 1.38;
    letter-spacing: -0.01em;
    color: rgba(255, 255, 255, 0.72);
    max-width: 880px;
    display: -webkit-box;
    -webkit-line-clamp: 3;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-top: 24px;
    border-top: 1px solid rgba(255, 255, 255, 0.16);
    font-family: "Geist Mono", monospace;
  }
  .url {
    font-size: 19px;
    color: rgba(255, 255, 255, 0.56);
    letter-spacing: -0.01em;
  }
  .url strong {
    color: #ffffff;
    font-weight: 500;
  }
</style>
</head>
<body>
  <div class="card">
    <header class="top">
      <div class="brand">
        ${wordmarkSvg}
      </div>
    </header>

    <main class="body">
      <h1>${titleHtml}</h1>
      <p class="desc">${escapeHtml(description)}</p>
    </main>

    <footer class="foot">
      <span class="url"><strong>codewire.sh</strong>${escapeHtml(pathSuffix)}</span>
    </footer>
  </div>
</body>
</html>`;
}

function resolveMainCheckoutRoot() {
  try {
    const commonDir = execFileSync("git", ["rev-parse", "--git-common-dir"], {
      cwd: REPO_ROOT,
      encoding: "utf-8",
    }).trim();
    return resolve(REPO_ROOT, commonDir, "..");
  } catch {
    return REPO_ROOT;
  }
}

async function loadPlaywright() {
  const mainRoot = resolveMainCheckoutRoot();
  const roots = mainRoot === REPO_ROOT ? [REPO_ROOT] : [REPO_ROOT, mainRoot];
  const candidates = [process.env.CODEWIRE_PLAYWRIGHT_MODULE];
  for (const root of roots) {
    candidates.push(
      join(root, "node_modules/playwright/index.mjs"),
      join(root, "node_modules/playwright-core/index.mjs"),
    );
    const bunDir = join(root, "node_modules/.bun");
    if (existsSync(bunDir)) {
      for (const entry of readdirSync(bunDir)) {
        if (entry.startsWith("playwright@") || entry.startsWith("playwright-core@")) {
          const pkg = entry.startsWith("playwright-core@") ? "playwright-core" : "playwright";
          candidates.push(join(bunDir, entry, "node_modules", pkg, "index.mjs"));
        }
      }
    }
  }
  candidates.push("playwright", "playwright-core");

  for (const candidate of candidates.filter(Boolean)) {
    try {
      const spec = candidate.startsWith("/") ? pathToFileURL(candidate).href : candidate;
      const mod = await import(spec);
      if (mod?.chromium) return mod.chromium;
    } catch {
      // try next candidate
    }
  }
  throw new Error("Could not locate playwright or playwright-core. Set CODEWIRE_PLAYWRIGHT_MODULE.");
}

function findChromiumExecutable() {
  const candidates = [
    process.env.CODEWIRE_CHROMIUM_BIN,
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  return undefined;
}

async function main() {
  const args = process.argv.slice(2);
  const force = args.includes("--force");
  const renderSite = args.includes("--site");
  const onlyIdx = args.indexOf("--only");
  const onlySet = onlyIdx >= 0 && args[onlyIdx + 1]
    ? new Set(args[onlyIdx + 1].split(",").map((s) => s.trim()).filter(Boolean))
    : null;

  const routes = parseRoutesToml(readFileSync(ROUTES_PATH, "utf-8"));
  if (routes.length === 0) throw new Error("No routes found in routes.toml");

  const fonts = {
    sansLatin: readFileSync(join(FONTS_DIR, "SchibstedGrotesk-latin-5.3.0.woff2")).toString("base64"),
    sansLatinExt: readFileSync(join(FONTS_DIR, "SchibstedGrotesk-latin-ext-5.3.0.woff2")).toString("base64"),
    mono: readFileSync(join(FONTS_DIR, "GeistMono-Variable-1.9.0.woff2")).toString("base64"),
  };

  let wordmarkSvg = readFileSync(WORDMARK_PATH, "utf-8")
    .replace(/<\?xml[^>]*\?>\s*/g, "")
    .replace(/fill="#[^"]*"/g, 'fill="currentColor"');
  if (!wordmarkSvg.includes('fill="currentColor"')) {
    wordmarkSvg = wordmarkSvg.replace("<path ", '<path fill="currentColor" ');
  }

  mkdirSync(OG_DIR, { recursive: true });

  const entries = [];
  for (const route of routes) {
    const canonical = route.canonical;
    const sourcePath = join(SITE_ROOT, route.source);
    const fm = parseFrontMatter(readFileSync(sourcePath, "utf-8"), route.source);
    const title = String(fm.title || "Codewire documentation").trim();
    const description = String(fm.description || "Codewire documentation").trim();
    const hash = cardHash({ canonical, title, description });
    const filename = `${slugFor(canonical)}.${hash}.jpg`;
    entries.push({ canonical, title, description, hash, filename, relFile: `og/${filename}` });
  }

  const toRender = entries.filter((entry) => {
    if (onlySet && !onlySet.has(entry.canonical)) return false;
    if (force) return true;
    return !existsSync(join(OG_DIR, entry.filename));
  });

  if (toRender.length > 0 || renderSite) {
    const chromium = await loadPlaywright();
    const executablePath = findChromiumExecutable();
    const browserEnv = Object.fromEntries(
      Object.entries(process.env).filter(([k, v]) => v !== undefined && k !== "DISPLAY" && k !== "WAYLAND_DISPLAY"),
    );
    const browser = await chromium.launch({
      headless: true,
      executablePath,
      env: browserEnv,
    });
    try {
      const context = await browser.newContext({
        viewport: { width: WIDTH, height: HEIGHT },
        deviceScaleFactor: 1,
        colorScheme: "dark",
      });
      const page = await context.newPage();
      for (const entry of toRender) {
        const html = renderCardHtml({ ...entry, fonts, wordmarkSvg });
        await page.setContent(html, { waitUntil: "load" });
        await page.evaluate(() => document.fonts.ready);
        await page.screenshot({
          path: join(OG_DIR, entry.filename),
          type: "jpeg",
          quality: 92,
          omitBackground: false,
        });
      }
      if (renderSite) {
        const html = renderCardHtml({ ...SITE_SHARE_CARD, fonts, wordmarkSvg });
        await page.setContent(html, { waitUntil: "load" });
        await page.evaluate(() => document.fonts.ready);
        await page.screenshot({
          path: SITE_SHARE_PNG_PATH,
          type: "png",
          omitBackground: false,
        });
        console.log(`Site OG card rendered: ${SITE_SHARE_PNG_PATH}`);
      }
    } finally {
      await browser.close();
    }
  }

  // Only prune stale files and rewrite full manifest on full runs (not --only preview runs).
  if (!onlySet) {
    const keepFiles = new Set(entries.map((e) => e.filename));
    let removed = 0;
    for (const existing of readdirSync(OG_DIR)) {
      if ((existing.endsWith(".png") || existing.endsWith(".jpg")) && !keepFiles.has(existing)) {
        rmSync(join(OG_DIR, existing));
        removed += 1;
      }
    }

    const cards = {};
    for (const entry of [...entries].sort((a, b) => a.canonical.localeCompare(b.canonical))) {
      cards[entry.canonical] = {
        file: entry.relFile,
        hash: entry.hash,
        title: entry.title,
        description: entry.description,
      };
    }
    const manifest = {
      schema: 1,
      template_version: OG_TEMPLATE_VERSION,
      width: WIDTH,
      height: HEIGHT,
      cards,
    };
    writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, "utf-8");
    console.log(`OG cards: rendered ${toRender.length}, kept ${entries.length - toRender.length}, removed ${removed} stale; total ${entries.length}`);
  } else {
    console.log(`OG sample cards rendered: ${toRender.map((e) => e.relFile).join(", ")}`);
  }
}

if (fileURLToPath(import.meta.url) === resolve(process.argv[1] || "")) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
