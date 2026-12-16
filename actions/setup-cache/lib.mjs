import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const UUID_RE =
  /^(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const SUPPORTED_TOOLS = new Set(["sccache"]);
const HTTP_TIMEOUT_MS = 15_000;

export const PINNED_SCCACHE_VERSION = "0.17.0";
export const PINNED_SCCACHE_ASSETS = Object.freeze({
  "linux-x64": Object.freeze({
    url: "https://github.com/mozilla/sccache/releases/download/v0.17.0/sccache-v0.17.0-x86_64-unknown-linux-musl.tar.gz",
    sha256: "67c4a96dd237c1f518f6b36083f270f9976d516f1e57fce891755ea782e50006",
    binaryPathInArchive: "sccache-v0.17.0-x86_64-unknown-linux-musl/sccache",
  }),
  "linux-arm64": Object.freeze({
    url: "https://github.com/mozilla/sccache/releases/download/v0.17.0/sccache-v0.17.0-aarch64-unknown-linux-musl.tar.gz",
    sha256: "821a86343191aa1cbab74bd42f9e93c9a63bf85e4742945f40d3ae84193c1c77",
    binaryPathInArchive: "sccache-v0.17.0-aarch64-unknown-linux-musl/sccache",
  }),
});

export function getInput(name, env = process.env) {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  return (env[key] ?? "").trim();
}

export function parseBool(value, defaultValue) {
  const normalized = (value ?? "").trim().toLowerCase();
  if (normalized === "") {
    return defaultValue;
  }
  if (normalized === "true" || normalized === "1" || normalized === "yes") {
    return true;
  }
  if (normalized === "false" || normalized === "0" || normalized === "no") {
    return false;
  }
  throw new Error(`Invalid boolean value: ${JSON.stringify(value)}`);
}

export function validateOrgId(raw) {
  const orgId = (raw ?? "").trim().toLowerCase();
  if (!UUID_RE.test(orgId)) {
    throw new Error("org-id must be a valid UUID");
  }
  return orgId;
}

export function validateOrigin(raw, { allowLoopbackHttp = false } = {}) {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) {
    throw new Error("origin must not be empty");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`origin is not a valid URL: ${trimmed}`);
  }
  const isLoopbackHttp =
    allowLoopbackHttp &&
    parsed.protocol === "http:" &&
    (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost");
  if (parsed.protocol !== "https:" && !isLoopbackHttp) {
    throw new Error(`origin must use https:// (got ${parsed.protocol})`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("origin must not contain credentials");
  }
  if ((parsed.pathname && parsed.pathname !== "/") || parsed.search || parsed.hash) {
    throw new Error("origin must not include a path, query, or fragment");
  }
  return parsed.origin;
}

export function parseTools(raw) {
  const parts = (raw ?? "sccache")
    .split(",")
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  if (parts.length === 0) {
    throw new Error("tools must specify at least one tool (e.g. sccache)");
  }
  for (const tool of parts) {
    if (!SUPPORTED_TOOLS.has(tool)) {
      throw new Error(`Unsupported tool "${tool}". Supported tools: ${[...SUPPORTED_TOOLS].join(", ")}`);
    }
  }
  return [...new Set(parts)];
}

export function parseReadScopes(raw) {
  const parts = (raw ?? "")
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts : undefined;
}

export function maskSecret(value, stream = process.stdout) {
  if (!value) {
    return;
  }
  const safe = String(value).replace(/[\r\n]/g, "");
  stream.write(`::add-mask::${safe}\n`);
}

export function appendKeyValueFile(filePath, key, value) {
  if (!filePath) {
    return;
  }
  if (/[\r\n=]/.test(key)) {
    throw new Error(`Invalid key name: ${JSON.stringify(key)}`);
  }
  const stringValue = String(value);
  let delimiter = `cw_delim_${randomBytes(12).toString("hex")}`;
  while (stringValue.includes(delimiter)) {
    delimiter = `cw_delim_${randomBytes(12).toString("hex")}`;
  }
  appendFileSync(filePath, `${key}<<${delimiter}\n${stringValue}\n${delimiter}\n`, { encoding: "utf8" });
}

export function appendPathFile(filePath, dirPath) {
  if (!filePath) {
    return;
  }
  appendFileSync(filePath, `${dirPath}\n`, { encoding: "utf8" });
}

export async function requestCiOidcJwt({ requestUrl, requestToken, audience, fetchImpl = fetch }) {
  if (!requestUrl || !requestToken) {
    throw new Error(
      "OIDC token endpoint unavailable (ACTIONS_ID_TOKEN_REQUEST_URL / ACTIONS_ID_TOKEN_REQUEST_TOKEN missing). " +
        'Ensure the job sets "permissions: id-token: write".',
    );
  }
  const sep = requestUrl.includes("?") ? "&" : "?";
  const url = `${requestUrl}${sep}audience=${encodeURIComponent(audience)}`;
  const resp = await fetchImpl(url, {
    method: "GET",
    headers: {
      Authorization: `bearer ${requestToken}`,
      Accept: "application/json",
    },
    redirect: "error",
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });
  if (!resp.ok) {
    throw new Error(`CI OIDC token request failed with HTTP ${resp.status}`);
  }
  const body = await resp.json();
  if (!body || typeof body.value !== "string" || body.value.trim() === "") {
    throw new Error("CI OIDC token response missing .value");
  }
  return body.value.trim();
}

export async function exchangeOidcForCacheToken({
  origin,
  orgId,
  jwt,
  writeScope,
  readScopes,
  fetchImpl = fetch,
}) {
  const payload = { org_id: orgId, jwt };
  if (writeScope !== undefined) {
    payload.write_scope = writeScope;
  }
  if (readScopes !== undefined) {
    payload.read_scopes = readScopes;
  }
  const resp = await fetchImpl(`${origin}/v1/auth/oidc/exchange`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(payload),
    redirect: "error",
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });
  if (!resp.ok) {
    let detail = "";
    try {
      const errJson = await resp.json();
      if (errJson && typeof errJson.error === "string") {
        detail = `: ${errJson.error}`;
      }
    } catch {
      // Ignore non-JSON error body
    }
    throw new Error(`Codewire Cache OIDC exchange failed with HTTP ${resp.status}${detail}`);
  }
  const reply = await resp.json();
  if (!reply || typeof reply.token !== "string" || reply.token.trim() === "") {
    throw new Error("Codewire Cache OIDC exchange response missing .token");
  }
  return {
    token: reply.token.trim(),
    writeScope: typeof reply.write_scope === "string" ? reply.write_scope : "",
    readScopes: Array.isArray(reply.read_scopes) ? reply.read_scopes.map(String) : [],
    expiresAt: typeof reply.expires_at === "number" ? reply.expires_at : 0,
  };
}

export function parseSemver(text) {
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(text ?? "");
  if (!m) {
    return null;
  }
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function isVersionAtLeast(found, minimum) {
  for (let i = 0; i < 3; i += 1) {
    if (found[i] > minimum[i]) return true;
    if (found[i] < minimum[i]) return false;
  }
  return true;
}

export function detectSccacheVersion() {
  try {
    const out = execFileSync("sccache", ["--version"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5_000,
    });
    return parseSemver(out);
  } catch {
    return null;
  }
}

export async function ensureSccache({
  install = true,
  platform = process.platform,
  arch = process.arch,
  githubPathFile = process.env.GITHUB_PATH,
  fetchImpl = fetch,
} = {}) {
  const minVersion = parseSemver(PINNED_SCCACHE_VERSION);
  const existing = detectSccacheVersion();
  if (existing && isVersionAtLeast(existing, minVersion)) {
    return { installed: false, version: existing.join(".") };
  }
  if (!install) {
    throw new Error(
      `sccache >= ${PINNED_SCCACHE_VERSION} not found on PATH (found: ${existing ? existing.join(".") : "none"}) ` +
        "and install-sccache is false",
    );
  }
  const key = `${platform}-${arch}`;
  const asset = PINNED_SCCACHE_ASSETS[key];
  if (!asset) {
    throw new Error(
      `Automatic sccache install is only supported on ${Object.keys(PINNED_SCCACHE_ASSETS).join(", ")} (got ${key}). ` +
        `Pre-install sccache >= ${PINNED_SCCACHE_VERSION} and set install-sccache: false.`,
    );
  }
  const resp = await fetchImpl(asset.url, {
    redirect: "follow",
    signal: AbortSignal.timeout(60_000),
  });
  if (!resp.ok) {
    throw new Error(`Failed to download sccache ${PINNED_SCCACHE_VERSION}: HTTP ${resp.status}`);
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  const actualSha = createHash("sha256").update(buf).digest("hex");
  if (actualSha !== asset.sha256) {
    throw new Error(
      `sccache ${PINNED_SCCACHE_VERSION} checksum mismatch: expected ${asset.sha256}, got ${actualSha}`,
    );
  }

  const workDir = mkdtempSync(join(tmpdir(), "codewire-sccache-"));
  try {
    const archivePath = join(workDir, "sccache.tar.gz");
    writeFileSync(archivePath, buf);
    execFileSync("tar", ["-xzf", archivePath, "-C", workDir], { stdio: "ignore", timeout: 30_000 });
    const binDir = join(process.env.RUNNER_TEMP || tmpdir(), `codewire-cache-bin-${PINNED_SCCACHE_VERSION}`);
    mkdirSync(binDir, { recursive: true });
    const dest = join(binDir, "sccache");
    copyFileSync(join(workDir, asset.binaryPathInArchive), dest);
    chmodSync(dest, 0o755);
    appendPathFile(githubPathFile, binDir);
    process.env.PATH = `${binDir}:${process.env.PATH ?? ""}`;
    return { installed: true, version: PINNED_SCCACHE_VERSION, binDir };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

export function formatSccacheSummary(statsOutput) {
  const wanted = new Set([
    "Compile requests",
    "Compile requests executed",
    "Cache hits",
    "Cache misses",
    "Cache hits rate",
    "Cache read errors",
    "Cache write errors",
    "Cache errors",
    "Average cache write",
    "Average cache read hit",
  ]);
  const rows = [];
  for (const line of (statsOutput ?? "").split(/\r?\n/)) {
    const parts = line.trim().split(/\s{2,}/);
    if (parts.length === 2 && wanted.has(parts[0])) {
      rows.push(`| ${parts[0]} | \`${parts[1]}\` |`);
    }
  }
  if (rows.length === 0) {
    return "";
  }
  return ["### Codewire Cache (`sccache`)", "", "| Metric | Value |", "| --- | --- |", ...rows, ""].join("\n");
}
