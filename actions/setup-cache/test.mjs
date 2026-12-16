import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  formatSccacheSummary,
  isVersionAtLeast,
  parseBool,
  parseSemver,
  parseTools,
  validateOrgId,
  validateOrigin,
} from "./lib.mjs";
import { run } from "./main.mjs";
import { runPost } from "./post.mjs";

function makeMemoryStream() {
  let buf = "";
  return {
    write(chunk) {
      buf += String(chunk);
    },
    text() {
      return buf;
    },
  };
}

test("input validation enforces UUID org-id, https origin, and supported tools", () => {
  assert.equal(
    validateOrgId("2954E28D-4083-95CE-C8D8-1844103D94DF"),
    "2954e28d-4083-95ce-c8d8-1844103d94df",
  );
  assert.equal(
    validateOrgId("2954E28D408395CEC8D81844103D94DF"),
    "2954e28d408395cec8d81844103d94df",
  );
  assert.throws(() => validateOrgId("not-a-uuid"), /valid UUID/);

  assert.equal(validateOrigin("https://cache.codewire.sh/"), "https://cache.codewire.sh");
  assert.throws(() => validateOrigin("http://cache.codewire.sh"), /https/);
  assert.throws(() => validateOrigin("https://user:pass@cache.codewire.sh"), /credentials/);
  assert.throws(() => validateOrigin("https://cache.codewire.sh/v1"), /path/);

  assert.deepEqual(parseTools("sccache, sccache"), ["sccache"]);
  assert.throws(() => parseTools("unknown-tool"), /Unsupported tool/);

  assert.equal(parseBool("", false), false);
  assert.equal(parseBool("true", false), true);
  assert.equal(parseBool("false", true), false);
  assert.throws(() => parseBool("maybe", false), /Invalid boolean/);

  assert.equal(isVersionAtLeast(parseSemver("sccache 0.17.0"), [0, 17, 0]), true);
  assert.equal(isVersionAtLeast(parseSemver("sccache 0.16.9"), [0, 17, 0]), false);
});

test("main run exchanges OIDC JWT, masks token, and writes GITHUB_ENV/OUTPUT/STATE", async () => {
  const seen = { oidcAudience: null, oidcAuth: null, exchangeBody: null };
  const server = createServer((req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (req.method === "GET" && u.pathname === "/oidc") {
      seen.oidcAudience = u.searchParams.get("audience");
      seen.oidcAuth = req.headers.authorization;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ value: "mock-ci-oidc-jwt" }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/v1/auth/oidc/exchange") {
      let raw = "";
      req.on("data", (c) => {
        raw += c;
      });
      req.on("end", () => {
        seen.exchangeBody = JSON.parse(raw);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            token: "cache-token-secret-xyz",
            write_scope: "main",
            read_scopes: ["main"],
            expires_at: Math.floor(Date.now() / 1000) + 1800,
          }),
        );
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const origin = `http://127.0.0.1:${port}`;
  const dir = mkdtempSync(join(tmpdir(), "cw-setup-cache-test-"));
  const envFile = join(dir, "env");
  const outFile = join(dir, "out");
  const stateFile = join(dir, "state");
  writeFileSync(envFile, "");
  writeFileSync(outFile, "");
  writeFileSync(stateFile, "");

  try {
    const stdout = makeMemoryStream();
    const stderr = makeMemoryStream();
    const orgId = "11111111-2222-3333-4444-555555555555";
    const result = await run({
      allowLoopbackHttp: true,
      ensureSccacheImpl: async () => ({ installed: false, version: "0.17.0" }),
      stdout,
      stderr,
      env: {
        "INPUT_ORG-ID": orgId,
        INPUT_ORIGIN: origin,
        INPUT_TOOLS: "sccache",
        "INPUT_FAIL-ON-ERROR": "true",
        ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/oidc?api-version=2.0`,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req-tok-123",
        GITHUB_ENV: envFile,
        GITHUB_OUTPUT: outFile,
        GITHUB_STATE: stateFile,
      },
    });

    assert.equal(result.ok, true);
    assert.equal(seen.oidcAudience, `${origin}/orgs/${orgId}`);
    assert.equal(seen.oidcAuth, "bearer req-tok-123");
    assert.deepEqual(seen.exchangeBody, { org_id: orgId, jwt: "mock-ci-oidc-jwt" });

    assert.match(stdout.text(), /::add-mask::cache-token-secret-xyz/);

    const envText = readFileSync(envFile, "utf8");
    assert.match(envText, /CODEWIRE_CACHE_URL<<cw_delim_[0-9a-f]+\nhttp:\/\/127\.0\.0\.1:\d+\n/);
    assert.match(envText, /SCCACHE_WEBDAV_ENDPOINT<<cw_delim_[0-9a-f]+\nhttp:\/\/127\.0\.0\.1:\d+\/v1\/webdav\n/);
    assert.match(envText, /SCCACHE_WEBDAV_TOKEN<<cw_delim_[0-9a-f]+\ncache-token-secret-xyz\n/);
    assert.match(envText, /SCCACHE_WEBDAV_DISABLE_CREATE_DIR<<cw_delim_[0-9a-f]+\ntrue\n/);
    assert.match(envText, /RUSTC_WRAPPER<<cw_delim_[0-9a-f]+\nsccache\n/);
    assert.match(envText, /CARGO_INCREMENTAL<<cw_delim_[0-9a-f]+\n0\n/);

    const outText = readFileSync(outFile, "utf8");
    assert.match(outText, /cache-enabled<<cw_delim_[0-9a-f]+\ntrue\n/);
    assert.match(outText, /write-scope<<cw_delim_[0-9a-f]+\nmain\n/);
    assert.match(outText, /read-scopes<<cw_delim_[0-9a-f]+\n\["main"\]\n/);

    const stateText = readFileSync(stateFile, "utf8");
    assert.match(stateText, /CACHE_ENABLED<<cw_delim_[0-9a-f]+\ntrue\n/);
    assert.match(stateText, /SCCACHE_ENABLED<<cw_delim_[0-9a-f]+\ntrue\n/);

    // Verify exact GITHUB_STATE -> STATE_<key> handoff into runPost().
    const postEnv = {};
    const stateRe = /^([^<]+)<<([^\n]+)\n([\s\S]*?)\n\2$/gm;
    for (const match of stateText.matchAll(stateRe)) {
      postEnv[`STATE_${match[1]}`] = match[3];
    }
    const postCalls = [];
    runPost({
      env: postEnv,
      stdout: makeMemoryStream(),
      execFile(cmd, args) {
        postCalls.push([cmd, ...args]);
        return "";
      },
    });
    assert.deepEqual(postCalls, [
      ["sccache", "--show-stats"],
      ["sccache", "--stop-server"],
    ]);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("read-only input sends explicit empty write_scope and rejects conflicting write-scope", async () => {
  let exchangeBody = null;
  const server = createServer((req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    if (req.method === "GET" && u.pathname === "/oidc") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ value: "mock-ci-oidc-jwt" }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/v1/auth/oidc/exchange") {
      let raw = "";
      req.on("data", (c) => {
        raw += c;
      });
      req.on("end", () => {
        exchangeBody = JSON.parse(raw);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            token: "ro-cache-token",
            write_scope: null,
            read_scopes: ["main"],
            expires_at: Math.floor(Date.now() / 1000) + 1800,
          }),
        );
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const origin = `http://127.0.0.1:${port}`;
  const orgId = "11111111-2222-3333-4444-555555555555";
  const prevExitCode = process.exitCode;
  try {
    const roResult = await run({
      allowLoopbackHttp: true,
      ensureSccacheImpl: async () => ({ installed: false, version: "0.17.0" }),
      stdout: makeMemoryStream(),
      stderr: makeMemoryStream(),
      env: {
        "INPUT_ORG-ID": orgId,
        INPUT_ORIGIN: origin,
        "INPUT_READ-ONLY": "true",
        "INPUT_FAIL-ON-ERROR": "true",
        ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/oidc`,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req-tok-ro",
      },
    });
    assert.equal(roResult.ok, true);
    assert.deepEqual(exchangeBody, { org_id: orgId, jwt: "mock-ci-oidc-jwt", write_scope: "" });
    assert.equal(roResult.writeScope, "");

    const conflictResult = await run({
      allowLoopbackHttp: true,
      ensureSccacheImpl: async () => ({ installed: false, version: "0.17.0" }),
      stdout: makeMemoryStream(),
      stderr: makeMemoryStream(),
      env: {
        "INPUT_ORG-ID": orgId,
        INPUT_ORIGIN: origin,
        "INPUT_READ-ONLY": "true",
        "INPUT_WRITE-SCOPE": "main",
        "INPUT_FAIL-ON-ERROR": "true",
        ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/oidc`,
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req-tok-ro",
      },
    });
    assert.equal(conflictResult.ok, false);
    assert.match(conflictResult.error, /read-only cannot be combined/);
  } finally {
    process.exitCode = prevExitCode;
    server.close();
  }
});

test("main run degrades softly by default when OIDC endpoint is missing", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cw-setup-cache-soft-"));
  const outFile = join(dir, "out");
  const stateFile = join(dir, "state");
  writeFileSync(outFile, "");
  writeFileSync(stateFile, "");
  const stdout = makeMemoryStream();
  const stderr = makeMemoryStream();
  const prevExitCode = process.exitCode;
  try {
    const result = await run({
      stdout,
      stderr,
      env: {
        "INPUT_ORG-ID": "11111111-2222-3333-4444-555555555555",
        GITHUB_OUTPUT: outFile,
        GITHUB_STATE: stateFile,
      },
    });
    assert.equal(result.ok, false);
    assert.match(stdout.text(), /::warning::Codewire Cache setup skipped/);
    assert.equal(stderr.text(), "");
    assert.match(readFileSync(outFile, "utf8"), /cache-enabled<<cw_delim_[0-9a-f]+\nfalse\n/);
  } finally {
    process.exitCode = prevExitCode;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("post step writes formatted sccache stats to GITHUB_STEP_SUMMARY and stops server", () => {
  const sampleStats = [
    "Compile requests                       4",
    "Compile requests executed              1",
    "Cache hits                             1",
    "Cache misses                           0",
    "Cache hits rate                   100.00 %",
    "Cache read errors                      0",
    "Cache write errors                     0",
    "Cache errors                           0",
    "Average cache write                0.000 s",
    "Average cache read hit             0.152 s",
  ].join("\n");

  const summary = formatSccacheSummary(sampleStats);
  assert.match(summary, /\| Cache hits rate \| `100\.00 %` \|/);
  assert.match(summary, /\| Average cache read hit \| `0\.152 s` \|/);

  const dir = mkdtempSync(join(tmpdir(), "cw-setup-cache-post-"));
  const summaryFile = join(dir, "summary.md");
  writeFileSync(summaryFile, "");
  const calls = [];
  const stdout = makeMemoryStream();
  try {
    runPost({
      env: { STATE_SCCACHE_ENABLED: "true", GITHUB_STEP_SUMMARY: summaryFile },
      stdout,
      execFile(cmd, args) {
        calls.push([cmd, ...args]);
        if (args[0] === "--show-stats") return sampleStats;
        return "";
      },
    });
    assert.deepEqual(calls, [
      ["sccache", "--show-stats"],
      ["sccache", "--stop-server"],
    ]);
    assert.match(readFileSync(summaryFile, "utf8"), /### Codewire Cache \(`sccache`\)/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
