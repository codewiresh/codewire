import { afterAll, beforeAll, expect, mock, setDefaultTimeout, test } from "bun:test";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import * as fsPromises from "node:fs/promises";
import { DevUxError } from "./dev-ux-ownership";

const realFsPromises = { ...fsPromises };
let rejectedRemovalPath = "";
mock.module("node:fs/promises", () => ({
  ...realFsPromises,
  rm: async (...args: Parameters<typeof rm>) => {
    if (args[0] === rejectedRemovalPath) throw new Error("hostile-owned-remove-error-canary");
    return realFsPromises.rm(...args);
  },
}));

let activeContext: FakeContext;
let launchEnvironment: Record<string, string> = {};
let persistentProfile = "";
let browserOrigin = "https://codewire-dev.sh";
let redirectMode = "";
let rejectAction = false;
let cleanupSignalEmitted = false;
let credentialFills = 0;
let deviceGotoUrls: string[] = [];
const settingsSignOutButtons = ["Sign out", "Sign out", "Sign out of this browser"];
let matchedSignOutButtons: string[] = [];
let uxInvocations = 0;
let uxConfig = "";
mock.module("./dev-ux-walkthrough", () => ({
  runDevUxWalkthrough: async (_page: unknown, options: {
    owned: import("./dev-ux-ownership").OwnedUxSandbox; deadline: number;
    own: () => import("./dev-ux-ownership").OwnedUxSandbox;
  }) => {
    uxInvocations += 1;
    const history = redirectMode === "ux-large-history" ? LARGE_HISTORY : [];
    // The setup-retry step claims two more Sandboxes beside the walk's own.
    const claimed = redirectMode.startsWith("ux-several") ? [options.owned, options.own(), options.own()] : [options.owned];
    let rows: object[] = [...history];
    await writeFile(join(uxConfig, "ux-resource.json"), JSON.stringify(rows));
    for (const [index, owned] of claimed.entries()) {
      await owned.admit(options.deadline);
      owned.beforeCreate();
      rows = [...rows, {
        name: owned.name, id: `00000000-0000-4000-8000-00000000000${(9 + index).toString(16)}`,
        org_id: ORG, created_by: USER, state: "running",
      }];
      await writeFile(join(uxConfig, "ux-resource.json"), JSON.stringify(rows));
    }
    if (redirectMode === "ux-large-history") await options.owned.createdId(options.deadline);
    if (redirectMode === "ux-signal") process.emit("SIGTERM", "SIGTERM");
    if (redirectMode === "ux-timeout") await new Promise(() => {});
    if (redirectMode === "ux-stage-timeout") throw new DevUxError("terminal-attach", "timeout");
    if (!["ux-success", "ux-large-history", "ux-cleanup-failure", "ux-several", "ux-several-cleanup-failure"].includes(redirectMode)) throw new Error("hostile-ux-private-value-canary");
  },
}));

class FakeResponse {
  constructor(private readonly path: string, private readonly code: number) {}
  url() { return `https://codewire-dev.sh${this.path}`; }
  status() { return this.code; }
  request() { return { method: () => "POST" }; }
}

class FakeContext {
  page = new FakePage(this);
  session = false;
  signOuts = 0;
  async newPage() {
    if (redirectMode === "hostile-browser-page") throw new Error("hostile-browser-private-payload-canary");
    return this.page as never;
  }
  async cookies() {
    return this.session ? [{ name: "codewire.session_token" }] : [];
  }
  async close() {
    this.page.abortPending();
    if (redirectMode === "hostile-browser-close") throw new Error("hostile-browser-private-payload-canary");
    if (redirectMode === "cleanup-signal" && !cleanupSignalEmitted) {
      cleanupSignalEmitted = true;
      process.emit("SIGTERM", "SIGTERM");
    }
  }
}

class FakePage {
  private current = "about:blank";
  private challenge = "";
  private pending?: {
    predicate: (response: FakeResponse) => boolean;
    resolve: (response: FakeResponse) => void;
    reject: (error: Error) => void;
  };
  constructor(private readonly owner: FakeContext) {}
  async goto(url: string) {
    const parsed = new URL(url);
    if (parsed.pathname === "/device") {
      deviceGotoUrls.push(url);
      this.challenge = parsed.searchParams.get("user_code") ?? "";
      this.current = `${browserOrigin}/login?return_to=${encodeURIComponent(parsed.pathname + parsed.search)}`;
    } else if (parsed.pathname === "/settings/") {
      this.current = url;
    } else {
      this.current = url;
    }
  }
  url() { return this.current; }
  context() { return this.owner as never; }
  setDefaultTimeout(_timeout: number) {}
  setDefaultNavigationTimeout(_timeout: number) {}
  locator(selector: string) {
    return {
      waitFor: async () => {},
      fill: async (_value: string) => {
        if (selector !== "#email" && selector !== "#password" && selector !== "#code") {
          throw new Error("unexpected selector");
        }
        credentialFills += 1;
      },
    };
  }
  getByRole(role: string, options?: { name?: RegExp | string }) {
    if (role === "group" && options?.name === "Device code") {
      return {
        getByRole: (nestedRole: string) => {
          if (nestedRole !== "textbox") throw new Error("unexpected nested role");
          return {
            count: async () => 8,
            evaluateAll: async () => this.challenge.replace("-", "").split(""),
          };
        },
      };
    }
    if (role === "status") return { textContent: async () => "Device approved" };
    if (role !== "button") throw new Error("unexpected role");
    const name = options?.name?.source ?? "";
    return { click: async () => {
      if (name.includes("sign in")) {
        if (rejectAction) throw new Error("synthetic click rejection");
        this.owner.session = true;
        const origin = redirectMode === "external-two-factor" ? "https://evil.invalid" : "https://codewire-dev.sh";
        this.current = `${origin}/two-factor?return_to=device`;
        this.respond("/login/_actions/sign-in", 303);
      } else if (name.includes("verify")) {
        const origin = redirectMode === "external-device" ? "https://evil.invalid" : "https://codewire-dev.sh";
        this.current = `${origin}/device?user_code=${this.challenge}`;
        this.respond("/two-factor/_actions/validate", 303);
      } else if (name.includes("approve device")) {
        this.respond("/device/_actions/approve", 200);
      } else if (name.includes("sign out")) {
        matchedSignOutButtons = settingsSignOutButtons.filter((label) => options!.name instanceof RegExp
          && options.name.test(label));
        if (matchedSignOutButtons.length !== 1) throw new Error("synthetic strict locator ambiguity");
        if (redirectMode === "hostile-sign-out") throw new Error("hostile-password-token-body-canary");
        if (redirectMode === "sign-out-failure") {
          this.respond("/settings/_actions/sign-out", 500);
          return;
        }
        this.owner.session = false;
        this.owner.signOuts += 1;
        this.current = "https://codewire-dev.sh/login";
        this.respond("/settings/_actions/sign-out", 303);
      } else throw new Error("unexpected button");
    } };
  }
  waitForResponse(predicate: (response: FakeResponse) => boolean) {
    return new Promise<FakeResponse>((resolve, reject) => {
      this.pending = { predicate, resolve, reject };
    }) as never;
  }
  abortPending() {
    this.pending?.reject(new Error("synthetic page closed"));
    this.pending = undefined;
  }
  async waitForURL(expected: RegExp) {
    if (!expected.test(this.current)) throw new Error("unexpected URL");
  }
  private respond(path: string, status: number) {
    const response = new FakeResponse(path, status);
    if (!this.pending?.predicate(response)) throw new Error("unexpected response");
    this.pending.resolve(response);
    this.pending = undefined;
  }
}

mock.module("@playwright/test", () => ({
  chromium: {
    launchPersistentContext: async (profile: string, options: { env?: Record<string, string> }) => {
      persistentProfile = profile;
      launchEnvironment = options.env ?? {};
      if (redirectMode === "hostile-browser-launch") throw new Error("hostile-browser-private-payload-canary");
      activeContext = new FakeContext();
      return activeContext;
    },
  },
}));

const helper = await import("./prepare-dev-smoke-browser-auth");

const USER = "11111111111111111111111111111111";
const ORG = "22222222222222222222222222222222";
// The dedicated organization keeps every destroyed Sandbox. Three hundred of
// them, listed as the CLI lists them, overflow the 64 KiB private output cap.
const LARGE_HISTORY = Array.from({ length: 300 }, (_, index) => ({
  name: `dev-ux-${crypto.randomUUID()}`,
  id: `00000000-0000-4000-8000-${(index + 100).toString().padStart(12, "0")}`,
  org_id: ORG, created_by: USER, state: "destroyed",
}));
const EMAIL = "dedicated-smoke@example.test";
// Hang guards, not subjects. Every journey here launches prlimit and a fake
// cw, and a loaded CI guest has stalled one such launch past bun's default
// 5 s test timeout. Each journey's deadline is far beyond that, and the test
// timeout leaves room after it for cleanup, so a slow launch still finishes
// and a real hang still fails. Only the bounded-timeout test passes its own.
const JOURNEY_DEADLINE_MS = 20_000;
setDefaultTimeout(60_000);
const SECRET = "JBSWY3DPEHPK3PXP";
let root = "";
let binRoot = "";

beforeAll(async () => { root = await mkdtemp("/dev/shm/cw-browser-auth-test."); });
// The fake cw must be executable, and /dev/shm is not; keep it in the
// checkout's ignored scratch directory, never as a new entry in the source tree.
beforeAll(async () => {
  const scratch = join(process.cwd(), ".tmp");
  await mkdir(scratch, { recursive: true });
  binRoot = await mkdtemp(join(scratch, "cw-browser-auth-bin-test."));
});
afterAll(async () => {
  await rm(root, { recursive: true, force: true });
  await rm(binRoot, { recursive: true, force: true });
});

function document() {
  return {
    version: "codewire-dev-smoke-browser-auth-v1",
    userId: USER,
    email: EMAIL,
    organizationId: ORG,
    password: "DedicatedSmoke9#pass",
    totpSecret: SECRET,
  } as const;
}

async function fixture(mode = "success") {
  browserOrigin = mode === "external-login" ? "https://evil.invalid" : "https://codewire-dev.sh";
  redirectMode = mode;
  rejectAction = mode === "action-rejection" || mode === "cleanup-signal";
  cleanupSignalEmitted = false;
  credentialFills = 0;
  deviceGotoUrls = [];
  matchedSignOutButtons = [];
  uxInvocations = 0;
  const directory = await mkdtemp(`${root}/case.`);
  const config = join(directory, "login");
  uxConfig = config;
  const credential = join(directory, "dedicated.json");
  const cwDirectory = await mkdtemp(`${binRoot}/case.`);
  const cw = join(cwDirectory, "cw");
  await mkdir(config, { mode: 0o700 });
  await writeFile(credential, `${JSON.stringify(document())}\n`, { mode: 0o600 });
  const whoami = mode === "wrong-identity"
    ? JSON.stringify({ id: "3".repeat(32), email: EMAIL })
    : JSON.stringify({ id: USER, email: EMAIL });
  const loginUrl = mode === "bare-device-url"
    ? "https://codewire-dev.sh/device"
    : "https://codewire-dev.sh/device?user_code=ABCD-1234";
  const login = mode === "drift"
    ? "printf 'changed challenge output\\n'; exit 1"
    : mode === "mismatched-query-blocks"
      ? `printf '%s\\n' "If browser doesn't open, visit: https://codewire-dev.sh/device?user_code=WXYZ-5678" 'Your code: ABCD-1234'
         exec sleep 30`
    : mode === "login-http"
      ? `printf '%s\\n' "If browser doesn't open, visit: ${loginUrl}" 'Your code: ABCD-1234'
         printf '%s\\n' 'Error: poll for the device token: HTTP status server error (503 Service Unavailable) (hostile-cw-stderr-canary)' >&2
         exit 1`
    : mode === "timeout"
      ? "exec sleep 30"
      : `printf '%s\\n' "If browser doesn't open, visit: ${loginUrl}" 'Your code: ABCD-1234'
         cat >"$CW_CONFIG_DIR/config.json" <<'JSON'
{"server_url":"https://codewire-dev.sh","default_org":"${ORG}"}
JSON
         cat >"$CW_CONFIG_DIR/credentials.json" <<'JSON'
{"issuer":"https://codewire-dev.sh","client_id":"codewire-cli","access_token":"synthetic-access","refresh_token":"synthetic-refresh","expires_at_unix":4102444800,"scope":"openid profile email offline_access codewire.api"}
JSON
         chmod 600 "$CW_CONFIG_DIR/config.json" "$CW_CONFIG_DIR/credentials.json"
         ${mode === "signal" ? "exec sleep 30" : "exit 0"}`;
  await writeFile(cw, `#!/bin/sh
set -eu
test -z "\${OPENAI_API_KEY+x}\${CODEWIRE_API_KEY+x}\${BAO_TOKEN+x}\${DISPLAY+x}\${BROWSER+x}" || exit 91
# As the server lists them: without --all, destroying and destroyed rows are omitted.
list_rows='const fs=require("node:fs"); const path=process.env.CW_CONFIG_DIR+"/ux-resource.json"; const rows=fs.existsSync(path)?JSON.parse(fs.readFileSync(path,"utf8")):[]; console.log(JSON.stringify(rows.filter(row=>process.argv[1]==="all"||!["destroying","destroyed"].includes(row.state)).map(({id,name,state})=>({type:"sandbox",name,placement:"platform",selected:false,state,daemon_health:"unavailable",id})),null,2));'
case " $* " in
  *" login --org "*) ${login} ;;
  *" whoami --output json "*) printf '%s\\n' '${whoami}' ;;
  *" org list --output json "*) printf '%s\\n' '[{"id":"${ORG}","role":"owner","slug":"dedicated-smoke"}]' ;;
  *" org current "*) printf 'ID: ${ORG}\\nRole: owner\\n' ;;
  *" --cloud ls --output json "*)
    ${mode === "ux-lookup-dns" ? `printf '%s\\n' 'Error: list orgs: dns error: failed to lookup address information: Try again (hostile-cw-stderr-canary)' >&2; exit 1` : ":"}
    "${process.execPath}" -e "$list_rows" live ;;
  *" --cloud ls --all --output json "*)
    printf 'list-all\\n' >>"${directory}/audit"
    "${process.execPath}" -e "$list_rows" all ;;
  *" trust "*)
    "${process.execPath}" -e 'const rows=JSON.parse(require("node:fs").readFileSync(process.env.CW_CONFIG_DIR+"/ux-resource.json","utf8")); const row=rows.find(row=>row.id===process.argv[1]); if(!row)process.exit(92); console.log(JSON.stringify({environment:{id:row.id,org_id:row.org_id,type:"sandbox",state:row.state,isolation_tier:"standard"}},null,2));' "$4" ;;
  *" --cloud info "*)
    "${process.execPath}" -e 'const rows=JSON.parse(require("node:fs").readFileSync(process.env.CW_CONFIG_DIR+"/ux-resource.json","utf8")); const row=rows.find(row=>row.id===process.argv[1]); if(!row||["destroying","destroyed"].includes(row.state))process.exit(92); console.log(JSON.stringify(row));' "$5" ;;
  *" --cloud rm --yes "*)
    printf 'destroy\\n' >>"${directory}/audit"
    ${mode.endsWith("cleanup-failure") ? "exit 96" : ":"}
    "${process.execPath}" -e 'const fs=require("node:fs"); const path=process.env.CW_CONFIG_DIR+"/ux-resource.json"; fs.writeFileSync(path+".next", JSON.stringify(JSON.parse(fs.readFileSync(path,"utf8")).map(row=>row.id===process.argv[1]?{...row,state:"destroyed"}:row))); fs.renameSync(path+".next", path);' "$6" ;;
  *" logout "*) printf 'logout\\n' >>"${directory}/audit"; rm -f -- "$CW_CONFIG_DIR/config.json" "$CW_CONFIG_DIR/credentials.json" ;;
  *) exit 92 ;;
esac
`, { mode: 0o700 });
  await chmod(cw, 0o700);
  return {
    directory, config, credential, cw,
    args: [
      "--cw-bin", cw, "--config-dir", config, "--credential-file", credential,
      "--expected-user-id", USER, "--expected-email", EMAIL, "--expected-org-id", ORG,
      "--chromium-executable", "/usr/bin/true",
    ],
  };
}

test("credential and challenge contracts are exact and value-blind", () => {
  expect(helper.validateCredentialDocument(document(), {
    expectedUserId: USER, expectedEmail: EMAIL, expectedOrgId: ORG,
  })).toEqual(document());
  expect(() => helper.validateCredentialDocument({ ...document(), extra: "secret" }, {
    expectedUserId: USER, expectedEmail: EMAIL, expectedOrgId: ORG,
  })).toThrow("invalid-credential-document");
  expect(helper.parseDeviceChallenge([
    "If browser doesn't open, visit: https://codewire-dev.sh/device?user_code=ABCD-1234",
    "Your code: ABCD-1234",
  ])).toEqual({
    verificationUrl: "https://codewire-dev.sh/device?user_code=ABCD-1234",
    userCode: "ABCD-1234",
  });
  expect(helper.parseDeviceChallenge([
    "Opening browser to authorize...",
    "If browser doesn't open, visit: https://codewire-dev.sh/device?user_code=ABCD-1234",
    "Your code: ABCD-1234",
  ])).toEqual({
    verificationUrl: "https://codewire-dev.sh/device?user_code=ABCD-1234",
    userCode: "ABCD-1234",
  });
  expect(helper.parseDeviceChallenge([
    "Opening browser to authorize...",
    "If browser doesn't open, visit: https://codewire-dev.sh/device",
    "Your code: ABCD-1234",
  ])).toEqual({ verificationUrl: "https://codewire-dev.sh/device", userCode: "ABCD-1234" });
  for (const changed of [
    ["Visit https://codewire-dev.sh/device", "Your code: ABCD-1234"],
    ["If browser doesn't open, visit: https://evil.invalid/device", "Your code: ABCD-1234"],
    ["If browser doesn't open, visit: https://codewire-dev.sh/device", "Code: ABCD-1234"],
    ["If browser doesn't open, visit: https://codewire-dev.sh/device?user_code=WXYZ-5678", "Your code: ABCD-1234"],
    ["If browser doesn't open, visit: https://codewire-dev.sh/device?user_code=ABCD-1234&extra=1", "Your code: ABCD-1234"],
    ["If browser doesn't open, visit: https://codewire-dev.sh/device?other=1", "Your code: ABCD-1234"],
    ["If browser doesn't open, visit: https://codewire-dev.sh/device?", "Your code: ABCD-1234"],
    ["If browser doesn't open, visit: https://codewire-dev.sh/device?user_code=ABCD-1234#frag", "Your code: ABCD-1234"],
  ]) expect(() => helper.parseDeviceChallenge(changed)).toThrow("device-challenge-invalid");
});

test("device login accepts ?user_code= without doubling it and rejects invalid challenge pairs immediately", async () => {
  for (const mode of ["success", "bare-device-url"]) {
    const value = await fixture(mode);
    await helper.main(value.args, JOURNEY_DEADLINE_MS);
    expect(deviceGotoUrls).toEqual(["https://codewire-dev.sh/device?user_code=ABCD-1234"]);
    expect((await readdir(value.config)).sort()).toEqual(["config.json", "credentials.json"]);
  }
  const invalid = await fixture("mismatched-query-blocks");
  const failure = await helper.main(invalid.args, JOURNEY_DEADLINE_MS).catch((error) => error);
  expect(failure).toBeInstanceOf(helper.FixedStageError);
  expect(failure.stage).toBe("device-challenge-invalid");
  expect(failure.failureClass).toBe("assertion");
  expect(await readdir(invalid.config)).toEqual([]);
});

test("child environments contain only the fixed non-secret allowlist", () => {
  process.env.OPENAI_API_KEY = "ambient-canary";
  process.env.BAO_TOKEN = "ambient-canary";
  const env = helper.childEnvironment("/config", "/home", "/runtime");
  expect(Object.keys(env).sort()).toEqual([
    "CW_CONFIG_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME", "LC_ALL", "LOGNAME", "PATH",
    "SHELL", "TERM", "USER", "XDG_RUNTIME_DIR",
  ]);
  expect(JSON.stringify(env)).not.toContain("ambient-canary");
  delete process.env.OPENAI_API_KEY;
  delete process.env.BAO_TOKEN;
});

test("identity checks bind user, email, exact owner organization and current organization", () => {
  const expected = { expectedUserId: USER, expectedEmail: EMAIL, expectedOrgId: ORG };
  expect(() => helper.assertIdentityResponses(
    { id: USER, email: EMAIL }, [{ id: ORG, role: "owner" }, { id: "other", role: "member" }],
    `ID: ${ORG}\nRole: owner\n`, expected,
  )).not.toThrow();
  expect(() => helper.assertIdentityResponses(
    { id: "3".repeat(32), email: EMAIL }, [{ id: ORG, role: "owner" }],
    `ID: ${ORG}\nRole: owner\n`, expected,
  )).toThrow("identity-mismatch");
  expect(() => helper.assertIdentityResponses(
    { id: USER, email: EMAIL }, [{ id: ORG, role: "owner" }, { id: ORG, role: "member" }],
    `ID: ${ORG}\nRole: owner\n`, expected,
  )).toThrow("organization-mismatch");
});

test("ordinary browser selectors prepare a fresh CLI login and sign out without artifacts", async () => {
  const value = await fixture();
  await helper.main(value.args, JOURNEY_DEADLINE_MS);
  expect((await readdir(value.config)).sort()).toEqual(["config.json", "credentials.json"]);
  expect(activeContext.signOuts).toBe(1);
  expect(uxInvocations).toBe(0);
  expect(persistentProfile).toBe(join(value.config, ".browser-profile"));
  expect(Object.keys(launchEnvironment).sort()).toEqual([
    "HOME", "LC_ALL", "PATH", "TMPDIR", "TZ", "XDG_RUNTIME_DIR",
  ]);
  expect(launchEnvironment.TMPDIR).toBe(join(value.config, ".browser-temp"));
  expect(JSON.stringify(launchEnvironment)).not.toContain(document().password);
  const source = await readFile(new URL("./prepare-dev-smoke-browser-auth.ts", import.meta.url), "utf8");
  expect(source.startsWith("#!")).toBe(false);
  expect(source).toContain("`--no-env-file`, `--config=/dev/null`");
  for (const forbidden of ["global-setup", "helpers/seed", "storageState", "recordVideo", "trace:", "screenshot:", "console.log"] ) {
    expect(source).not.toContain(forbidden);
  }
});

test("UX is opt-in and refuses arbitrary argument values", async () => {
  const value = await fixture();
  expect(helper.parseOptions(value.args).uxWalkthrough).toBe(false);
  expect(helper.parseOptions([...value.args, "--ux-walkthrough", "enabled"]).uxWalkthrough).toBe(true);
  expect(helper.parseOptions([...value.args, "--ux-walkthrough", "enabled"]).uxWalkthroughSlice).toBe("all");
  expect(helper.parseOptions([...value.args, "--ux-walkthrough", "core"]).uxWalkthroughSlice).toBe("core");
  expect(helper.parseOptions([...value.args, "--ux-walkthrough", "pages"]).uxWalkthroughSlice).toBe("pages");
  expect(helper.parseOptions([...value.args, "--ux-walkthrough", "terminal"]).uxWalkthroughSlice).toBe("terminal");
  expect(helper.parseOptions([...value.args, "--ux-walkthrough", "lifecycle"]).uxWalkthroughSlice).toBe("lifecycle");
  for (const extra of [["--ux-walkthrough", "false"], ["--ux-walkthrough"],
    ["--ux-walkthrough", "enabled", "--ux-walkthrough", "enabled"]]) {
    expect(() => helper.parseOptions([...value.args, ...extra])).toThrow("invalid-arguments");
  }
});

test("wrong identity prevents all UX mutation and revokes the owned login", async () => {
  const value = await fixture("wrong-identity");
  const failure = await helper.main([...value.args, "--ux-walkthrough", "enabled"], JOURNEY_DEADLINE_MS)
    .catch((error) => error);
  expect(failure.stage).toBe("identity-mismatch");
  expect(failure.failureClass).toBe("assertion");
  expect(uxInvocations).toBe(0);
  expect(await readFile(join(value.directory, "audit"), "utf8")).toBe("logout\n");
});

// The class each failed journey reports beside its fixed stage (#3132).
const UX_FAILURE_CLASSES: Record<string, string> = {
  "ux-failure": "unexpected", "ux-signal": "unexpected", "ux-timeout": "timeout",
  "ux-stage-timeout": "timeout", "ux-cleanup-failure": "assertion", "ux-several-cleanup-failure": "assertion",
};

for (const mode of ["ux-success", "ux-large-history", "ux-several", "ux-failure", "ux-signal", "ux-timeout", "ux-stage-timeout",
  "ux-cleanup-failure", "ux-several-cleanup-failure"]) {
  test(`${mode}: cleanup is independent of browser and precedes OAuth logout`, async () => {
    const value = await fixture(mode);
    // In ux-timeout the walkthrough never resolves, so it waits out the whole
    // journey deadline: a shorter one would have to outlast reaching the
    // walkthrough, which a loaded host can delay by seconds.
    const result = await helper.main([...value.args, "--ux-walkthrough", "enabled"], JOURNEY_DEADLINE_MS)
      .catch((error) => error);
    expect(uxInvocations).toBe(1);
    const audit = await readFile(join(value.directory, "audit"), "utf8");
    // Each claimed Sandbox is removed by its own ID, once, even when another's removal failed.
    const removals = "destroy\n".repeat(mode.startsWith("ux-several") ? 3 : 1);
    if (["ux-success", "ux-large-history", "ux-several"].includes(mode)) {
      expect(result).toBeUndefined();
      expect(audit).toBe(removals);
    } else {
      expect(result).toBeInstanceOf(helper.FixedStageError);
      expect(`${result.message} ${result.cleanupFailures}`).not.toContain("hostile-ux-private-value-canary");
      expect(audit).toBe(`${removals}logout\n`);
      expect(await readdir(value.config)).toEqual([]);
      if (mode.endsWith("cleanup-failure")) {
        expect(result.cleanupFailures.filter((failure: string) => failure === "ux-sandbox-remove:failed"))
          .toHaveLength(mode === "ux-several-cleanup-failure" ? 3 : 1);
        expect(result.stage).toBe("cleanup-incomplete");
      }
      if (mode === "ux-signal") expect(result.stage).toBe("signal-sigterm");
      if (mode === "ux-timeout") expect(result.stage).toBe("total-timeout");
      if (mode === "ux-stage-timeout") expect(result.stage).toBe("terminal-attach");
      expect(result.failureClass).toBe(UX_FAILURE_CLASSES[mode]);
    }
  });
}

// A cw lookup that fails names its cause from the shell smoke's closed set,
// never its stderr, and no Sandbox is created or removed.
test("a failed cw lookup carries its cw failure class, not an assertion", async () => {
  const value = await fixture("ux-lookup-dns");
  const result = await helper.main([...value.args, "--ux-walkthrough", "enabled"], JOURNEY_DEADLINE_MS)
    .catch((error) => error);
  expect(result).toBeInstanceOf(helper.FixedStageError);
  expect(result.stage).toBe("identity-command");
  expect(result.failureClass).toBe("dns");
  expect(helper.failureLines(result)).toEqual([
    "[dev-smoke-browser-auth] ERROR: identity-command",
    "[dev-smoke-browser-auth] failure-class: dns",
  ]);
  expect(await readFile(join(value.directory, "audit"), "utf8")).toBe("logout\n");
  expect(await readdir(value.config)).toEqual([]);
});

// A failed device login names its cause from the same closed set, never its
// stderr, and leaves nothing in the owned config.
test("a failed device login carries its cw failure class, not an assertion", async () => {
  const value = await fixture("login-http");
  const result = await helper.main(value.args, JOURNEY_DEADLINE_MS).catch((error) => error);
  expect(result).toBeInstanceOf(helper.FixedStageError);
  expect(result.stage).toBe("cli-device-login");
  expect(result.failureClass).toBe("http_503");
  expect(helper.failureLines(result)).toEqual([
    "[dev-smoke-browser-auth] ERROR: cli-device-login",
    "[dev-smoke-browser-auth] failure-class: http_503",
  ]);
  expect(await readdir(value.config)).toEqual([]);
});

test("the large-history fixture would overflow a whole-history list", () => {
  const listed = LARGE_HISTORY.map(({ id, name, state }) => ({
    type: "sandbox", name, placement: "platform", selected: false, state, daemon_health: "unavailable", id,
  }));
  expect(Buffer.byteLength(`${JSON.stringify(listed, null, 2)}\n`)).toBeGreaterThan(64 * 1024);
});

test("external redirects are rejected before each credential or device action", async () => {
  for (const [mode, stage, fills] of [
    ["external-login", "browser-login-route", 0],
    ["external-two-factor", "browser-two-factor-route", 2],
    ["external-device", "browser-device-route", 3],
  ] as const) {
    const value = await fixture(mode);
    const failure = await helper.main(value.args, JOURNEY_DEADLINE_MS).catch((error) => error);
    expect(failure.stage).toBe(stage);
    expect(failure.failureClass).toBe("navigation");
    expect(credentialFills).toBe(fills);
    expect(await readdir(value.config)).toEqual([]);
  }
});

test("a rejected browser action is reduced to a fixed stage without an unhandled response", async () => {
  const value = await fixture("action-rejection");
  const failure = await helper.main(value.args, JOURNEY_DEADLINE_MS).catch((error) => error);
  expect(failure.stage).toBe("browser-flow");
  expect(failure.failureClass).toBe("unexpected");
  expect(await readdir(value.config)).toEqual([]);
});

test("signal handling remains active and idempotent through browser cleanup", async () => {
  const listeners = process.listenerCount("SIGTERM");
  const value = await fixture("cleanup-signal");
  await expect(helper.main(value.args, JOURNEY_DEADLINE_MS)).rejects.toThrow("signal-sigterm");
  expect(cleanupSignalEmitted).toBe(true);
  expect(process.listenerCount("SIGTERM")).toBe(listeners);
  expect(await readdir(value.config)).toEqual([]);
});

test("multiple session revoke controls select only sign out of this browser", async () => {
  expect(settingsSignOutButtons.filter((label) => /sign out/i.test(label))).toHaveLength(3);
  const value = await fixture();
  await helper.main(value.args, JOURNEY_DEADLINE_MS);
  expect(matchedSignOutButtons).toEqual(["Sign out of this browser"]);
  expect(activeContext.signOuts).toBe(1);
  expect(activeContext.session).toBe(false);
});

test("browser sign-out failure is reported after remaining local cleanup", async () => {
  const value = await fixture("sign-out-failure");
  const failure = await helper.main(value.args, JOURNEY_DEADLINE_MS).catch((error) => error);
  expect(failure.stage).toBe("browser-sign-out");
  expect(failure.cleanupFailures).toEqual(["browser-sign-out:failed"]);
  expect(activeContext.session).toBe(true);
  expect(await readdir(value.config)).toEqual([]);
  expect(JSON.parse(await readFile(value.credential, "utf8"))).toEqual(document());
});

test("opaque browser errors never enter original or cleanup diagnostics", async () => {
  const value = await fixture("hostile-sign-out");
  const failure = await helper.main(value.args, JOURNEY_DEADLINE_MS).catch((error) => error);
  expect(failure.stage).toBe("browser-sign-out");
  expect(failure.cleanupFailures).toEqual(["browser-sign-out:failed"]);
  expect(JSON.stringify(failure)).not.toContain("hostile-password-token-body-canary");
  expect(await readdir(value.config)).toEqual([]);
});

for (const stage of ["browser-launch", "browser-page", "browser-close"]) {
  test(`opaque ${stage} failure is localized without disclosing payloads`, async () => {
    const value = await fixture(`hostile-${stage}`);
    const failure = await helper.main(value.args, JOURNEY_DEADLINE_MS).catch((error) => error);
    expect(failure).toBeInstanceOf(helper.FixedStageError);
    expect(failure.stage).toBe(stage);
    expect(failure.message).toBe(stage);
    expect(failure.failureClass).toBe("unexpected");
    expect(JSON.stringify(failure)).not.toContain("hostile-browser-private-payload-canary");
    expect(await readdir(value.config)).toEqual([]);
    expect(JSON.parse(await readFile(value.credential, "utf8"))).toEqual(document());
  });
}

test("successful body with failed owned-directory cleanup is still nonzero", async () => {
  const value = await fixture();
  rejectedRemovalPath = join(value.config, ".browser-profile");
  try {
    const failure = await helper.main(value.args, JOURNEY_DEADLINE_MS).catch((error) => error);
    expect(failure.stage).toBe("cleanup-incomplete");
    expect(failure.cleanupFailures).toContain("browser-profile-remove:failed");
    expect(JSON.stringify(failure)).not.toContain("hostile-owned-remove-error-canary");
  } finally {
    rejectedRemovalPath = "";
  }
});

test("wrong identity and challenge drift revoke the owned login and clear only config contents", async () => {
  for (const mode of ["wrong-identity", "drift"]) {
    const value = await fixture(mode);
    await expect(helper.main(value.args, JOURNEY_DEADLINE_MS)).rejects.toBeInstanceOf(helper.FixedStageError);
    expect(await readdir(value.config)).toEqual([]);
    expect(JSON.parse(await readFile(value.credential, "utf8"))).toEqual(document());
  }
});

test("timeout and signal are bounded and clear the owned login", async () => {
  const timed = await fixture("timeout");
  await expect(helper.main(timed.args, 30)).rejects.toThrow("total-timeout");
  expect(await readdir(timed.config)).toEqual([]);

  // Signal once main owns a running login: it installs its handlers before
  // starting the login, and this login saves its credentials before it waits.
  // A fixed delay instead raced setup on a loaded host and signalled no one.
  const signaled = await fixture("signal");
  let settled = false;
  const run = helper.main(signaled.args, JOURNEY_DEADLINE_MS).finally(() => { settled = true; });
  const saved = join(signaled.config, "credentials.json");
  while (!settled && !await stat(saved).then(() => true, () => false)) await Bun.sleep(5);
  process.emit("SIGTERM", "SIGTERM");
  await expect(run).rejects.toThrow("signal-sigterm");
  expect(await readdir(signaled.config)).toEqual([]);
});

// The fixed ERROR line deploy matches stays first and unchanged; one closed
// class follows it, and no message, payload or value ever does.
test("failure lines name the fixed stage, then one closed class", () => {
  const failure = new helper.FixedStageError("browser-flow", "timeout");
  failure.cleanupFailures = ["browser-sign-out:failed"];
  expect(helper.failureLines(failure)).toEqual([
    "[dev-smoke-browser-auth] ERROR: browser-flow",
    "[dev-smoke-browser-auth] failure-class: timeout",
    "[dev-smoke-browser-auth] CLEANUP: browser-sign-out:failed",
  ]);
  for (const [stage, failureClass] of [["total-timeout", "timeout"], ["browser-login-route", "navigation"],
    ["signal-sigterm", "unexpected"], ["identity-command", "assertion"], ["cleanup-incomplete", "assertion"]]) {
    expect(helper.failureLines(new helper.FixedStageError(stage))).toEqual([
      `[dev-smoke-browser-auth] ERROR: ${stage}`, `[dev-smoke-browser-auth] failure-class: ${failureClass}`,
    ]);
  }
  expect(helper.failureLines(new Error("hostile-private-value-canary"))).toEqual([
    "[dev-smoke-browser-auth] ERROR: unexpected-failure",
    "[dev-smoke-browser-auth] failure-class: unexpected",
  ]);
});
