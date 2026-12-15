import {
  appendKeyValueFile,
  ensureSccache,
  exchangeOidcForCacheToken,
  getInput,
  maskSecret,
  parseBool,
  parseReadScopes,
  parseTools,
  requestCiOidcJwt,
  validateOrgId,
  validateOrigin,
} from "./lib.mjs";

export async function run({
  env = process.env,
  fetchImpl = fetch,
  allowLoopbackHttp = false,
  ensureSccacheImpl = ensureSccache,
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  const failOnError = parseBool(getInput("fail-on-error", env), false);
  const outputFile = env.GITHUB_OUTPUT;
  const envFile = env.GITHUB_ENV;
  const stateFile = env.GITHUB_STATE;

  try {
    const orgId = validateOrgId(getInput("org-id", env));
    const origin = validateOrigin(getInput("origin", env) || "https://cache.codewire.sh", {
      allowLoopbackHttp,
    });
    const tools = parseTools(getInput("tools", env) || "sccache");
    const installSccache = parseBool(getInput("install-sccache", env), true);
    const readOnly = parseBool(getInput("read-only", env), false);
    const rawWriteScope = getInput("write-scope", env);
    if (readOnly && rawWriteScope !== "") {
      throw new Error("read-only cannot be combined with a non-empty write-scope");
    }
    const writeScope = readOnly ? "" : rawWriteScope === "" ? undefined : rawWriteScope;
    const readScopes = parseReadScopes(getInput("read-scopes", env));

    const audience = `${origin}/orgs/${orgId}`;
    const oidcJwt = await requestCiOidcJwt({
      requestUrl: env.ACTIONS_ID_TOKEN_REQUEST_URL,
      requestToken: env.ACTIONS_ID_TOKEN_REQUEST_TOKEN,
      audience,
      fetchImpl,
    });

    const exchanged = await exchangeOidcForCacheToken({
      origin,
      orgId,
      jwt: oidcJwt,
      writeScope,
      readScopes,
      fetchImpl,
    });
    maskSecret(exchanged.token, stdout);

    appendKeyValueFile(envFile, "CODEWIRE_CACHE_URL", origin);

    let sccacheEnabled = false;
    if (tools.includes("sccache")) {
      const sc = await ensureSccacheImpl({
        install: installSccache,
        githubPathFile: env.GITHUB_PATH,
        fetchImpl,
      });
      stdout.write(`Codewire Cache: using sccache ${sc.version}${sc.installed ? " (installed)" : ""}\n`);
      appendKeyValueFile(envFile, "SCCACHE_WEBDAV_ENDPOINT", `${origin}/v1/webdav`);
      appendKeyValueFile(envFile, "SCCACHE_WEBDAV_TOKEN", exchanged.token);
      appendKeyValueFile(envFile, "SCCACHE_WEBDAV_DISABLE_CREATE_DIR", "true");
      appendKeyValueFile(envFile, "RUSTC_WRAPPER", "sccache");
      appendKeyValueFile(envFile, "CARGO_INCREMENTAL", "0");
      sccacheEnabled = true;
    }

    appendKeyValueFile(outputFile, "cache-enabled", "true");
    appendKeyValueFile(outputFile, "write-scope", exchanged.writeScope);
    appendKeyValueFile(outputFile, "read-scopes", JSON.stringify(exchanged.readScopes));

    appendKeyValueFile(stateFile, "CACHE_ENABLED", "true");
    appendKeyValueFile(stateFile, "SCCACHE_ENABLED", sccacheEnabled ? "true" : "false");

    stdout.write(
      `Codewire Cache configured (write_scope=${exchanged.writeScope || "<read-only>"}, ` +
        `read_scopes=${JSON.stringify(exchanged.readScopes)})\n`,
    );
    return { ok: true, writeScope: exchanged.writeScope, readScopes: exchanged.readScopes };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    appendKeyValueFile(outputFile, "cache-enabled", "false");
    appendKeyValueFile(outputFile, "write-scope", "");
    appendKeyValueFile(outputFile, "read-scopes", "[]");
    appendKeyValueFile(stateFile, "CACHE_ENABLED", "false");
    appendKeyValueFile(stateFile, "SCCACHE_ENABLED", "false");

    if (failOnError) {
      stderr.write(`::error::Codewire Cache setup failed: ${message}\n`);
      process.exitCode = 1;
      return { ok: false, error: message };
    }
    stdout.write(`::warning::Codewire Cache setup skipped (continuing with cold build): ${message}\n`);
    return { ok: false, error: message };
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await run();
}
