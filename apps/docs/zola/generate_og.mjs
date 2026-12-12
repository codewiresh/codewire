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
 *   node apps/docs/zola/generate_og.mjs [--force] [--only /docs,/docs/quickstart]
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import process from "node:process";

export const OG_TEMPLATE_VERSION = 1;
const WIDTH = 1200;
const HEIGHT = 630;

const SITE_ROOT = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SITE_ROOT, "../../..");
const ROUTES_PATH = join(SITE_ROOT, "routes.toml");
const MANIFEST_PATH = join(SITE_ROOT, "og-manifest.json");
const OG_DIR = join(SITE_ROOT, "static/og");
const WORDMARK_PATH = join(SITE_ROOT, "static/codewire-wordmark.svg");
const FONTS_DIR = join(REPO_ROOT, "crates/codewire-dashboard-web/assets/fonts");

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
  const pathSuffix = canonical === "/docs" ? "/docs" : canonical;
  const fontSize = titleFontSize(title);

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
    background: #111317;
    color: #e4e6ec;
    font-family: "Schibsted Grotesk", -apple-system, BlinkMacSystemFont, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .canvas {
    position: relative;
    width: ${WIDTH}px;
    height: ${HEIGHT}px;
    padding: 28px;
    background-color: #111317;
    background-image:
      radial-gradient(64% 92% at 12% 10%, rgba(231, 225, 203, 0.16) 0%, transparent 72%),
      radial-gradient(56% 86% at 88% 16%, rgba(124, 198, 235, 0.15) 0%, transparent 70%),
      radial-gradient(68% 84% at 52% 108%, rgba(174, 181, 196, 0.10) 0%, transparent 74%);
  }
  .card {
    position: relative;
    width: 100%;
    height: 100%;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    padding: 46px 54px 40px;
    border-radius: 20px;
    border: 1px solid rgba(231, 225, 203, 0.16);
    background: linear-gradient(155deg, rgba(24, 27, 33, 0.78) 0%, rgba(17, 19, 23, 0.88) 100%);
    overflow: hidden;
  }
  .motif {
    position: absolute;
    right: -64px;
    top: 108px;
    width: 390px;
    height: 360px;
    opacity: 0.20;
    pointer-events: none;
  }
  .top {
    position: relative;
    z-index: 2;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 24px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  .brand svg {
    display: block;
    height: 46px;
    width: auto;
    color: #e7e1cb;
  }
  .body {
    position: relative;
    z-index: 2;
    display: flex;
    flex-direction: column;
    gap: 24px;
    max-width: 820px;
    margin: auto 0;
    padding: 4px 0;
  }
  h1 {
    font-size: ${fontSize}px;
    font-weight: 700;
    line-height: 1.07;
    letter-spacing: -0.032em;
    color: #ebe6d6;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .desc {
    font-size: 34px;
    font-weight: 400;
    line-height: 1.32;
    letter-spacing: -0.012em;
    color: #b7becd;
    max-width: 810px;
    display: -webkit-box;
    -webkit-line-clamp: 3;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .foot {
    position: relative;
    z-index: 2;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-top: 22px;
    border-top: 1px solid rgba(231, 225, 203, 0.12);
    font-family: "Geist Mono", monospace;
  }
  .url {
    font-size: 18px;
    color: #9ba3b4;
    letter-spacing: -0.01em;
  }
  .url strong {
    color: #e7e1cb;
    font-weight: 600;
  }
</style>
</head>
<body>
  <div class="canvas">
    <div class="card">
      <svg class="motif" viewBox="0 0 390 360" fill="none" aria-hidden="true">
        <rect x="172" y="34" width="166" height="86" rx="14" stroke="#e7e1cb" stroke-width="1.5"/>
        <rect x="64" y="154" width="152" height="78" rx="14" stroke="#7cc6eb" stroke-width="1.25" stroke-dasharray="5 5"/>
        <rect x="242" y="154" width="132" height="78" rx="39" stroke="#aeb5c4" stroke-width="1.25"/>
        <rect x="148" y="264" width="166" height="66" rx="12" stroke="#aeb5c4" stroke-width="1.25"/>
        <path d="M255 120 V138 Q255 146 247 146 H148 Q140 146 140 154" stroke="#aeb5c4" stroke-width="1.35"/>
        <path d="M255 120 V138 Q255 146 263 146 H300 Q308 146 308 154" stroke="#e7e1cb" stroke-width="1.35"/>
        <path d="M140 232 V248 Q140 256 148 256 H223 Q231 256 231 264" stroke="#7cc6eb" stroke-width="1.35" stroke-dasharray="4 4"/>
        <circle cx="255" cy="77" r="14" stroke="#e7e1cb" stroke-width="1.35"/>
        <circle cx="308" cy="193" r="10" stroke="#aeb5c4" stroke-width="1.25"/>
      </svg>

      <header class="top">
        <div class="brand">
          ${wordmarkSvg}
        </div>
      </header>

      <main class="body">
        <h1>${escapeHtml(title)}</h1>
        <p class="desc">${escapeHtml(description)}</p>
      </main>

      <footer class="foot">
        <span class="url"><strong>codewire.sh</strong>${escapeHtml(pathSuffix)}</span>
      </footer>
    </div>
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

  if (toRender.length > 0) {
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
