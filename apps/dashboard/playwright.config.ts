import { defineConfig, devices } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { designFixtureMobileTag, designFixtureSpecPattern } from "./e2e/helpers/design-fixtures";
import { mobileLayoutSpecPattern } from "./e2e/helpers/mobile-layout";

const dashboardDir = path.dirname(fileURLToPath(import.meta.url));
const e2eDir = path.join(dashboardDir, "e2e");
const repoRoot = path.resolve(dashboardDir, "../..");
const dashboardUrl = (process.env.PLAYWRIGHT_BASE_URL || "http://127.0.0.1:5173").replace(/\/$/, "");
const designOrigin = (process.env.CODEWIRE_DESIGN_ORIGIN || "http://127.0.0.1:4174").replace(/\/$/, "");
const apiOrigin = process.env.CODEWIRE_API_ORIGIN
  || process.env.SERVER_URL
  || "http://127.0.0.1:8080";
const identityOrigin = process.env.CODEWIRE_IDENTITY_ORIGIN || apiOrigin;
const billingOrigin = process.env.CODEWIRE_BILLING_ORIGIN || "http://127.0.0.1:8081";
const browserApiOrigin = process.env.CODEWIRE_BROWSER_API_ORIGIN || apiOrigin;
const chromiumExecutable = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
const useDevShm = process.env.CODEWIRE_PLAYWRIGHT_USE_DEV_SHM === "1";
const skipSharedSetup = process.env.PLAYWRIGHT_SKIP_SHARED_SETUP === "1";
const localOnlyResolverRule = "--host-resolver-rules=MAP * ^NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1";
// Keep the browser off the host GPU. Hardware video acceleration is the only
// path from its GPU process to a host GPU driver: on a workstation with an
// NVIDIA card it loads the VA-API driver, which opens /dev/nvidia* and a CUDA
// context. When that driver blocks, the GPU process stops producing frames,
// and every click waits out its timeout for a stable element while the page
// itself still answers (#3019). No spec plays video, and CI runners have no
// GPU, so every browser renders the same way. The browser runtime spec in
// e2e/ssr-dashboard.design-system.ssr.ts checks the GPU process holds no
// host GPU device.
const hostGpuIsolation = ["--disable-accelerated-video-decode", "--disable-accelerated-video-encode"];
// A test browser never reaches the desktop session. With no display variable,
// nothing it loads can open the owner's X or Wayland server. A missing X
// socket once sent such a connection to a firewall prompt, and every frame
// stalled (#3019).
const desktopVariables = new Set(["DISPLAY", "WAYLAND_DISPLAY"]);
const browserEnvironment = Object.fromEntries(Object.entries(process.env)
  .filter((entry): entry is [string, string] => entry[1] !== undefined && !desktopVariables.has(entry[0])));
// A fixture test's time limit also covers its page's creation, which took
// over 30 s on a CI guest whose disk wrote at 0.5-3 s per write
// (browserContext.newPage, PR #3413). Nothing a fixture test checks is
// bounded by this limit; its own steps use their own deadlines.
const designFixtureTimeout = 60_000;
// The design-fixture gate runs without retries, so "on-first-retry" kept no
// trace of a failure. Its runner (scripts/ci/verify/run-design-fixtures.sh)
// asks for the failing tests' traces instead, without screenshots, DOM
// snapshots or sources: a stalled newPage (#4678) needs the calls and their
// timing, and this light trace cost no measurable CPU over the full gate.
const designFixtureTrace = process.env.CODEWIRE_PLAYWRIGHT_FAILURE_TRACE === "1"
  ? { mode: "retain-on-failure" as const, screenshots: false, snapshots: false, sources: false }
  : "on-first-retry" as const;
const designFixtureProjects = [
  {
    name: "design-fixtures-desktop",
    // Every design-fixture spec opens its own page against the read-only static
    // design server and holds no shared state (run-design-fixtures.sh,
    // design-fixtures.test.ts). Keep fullyParallel scoped to these two projects
    // so large fixture files fan out across all workers without changing the
    // serial live-application SSR projects below.
    fullyParallel: true,
    testMatch: designFixtureSpecPattern,
    timeout: designFixtureTimeout,
    use: {
      ...devices["Desktop Chrome"],
      baseURL: designOrigin,
      viewport: { width: 1440, height: 900 },
      trace: designFixtureTrace,
      screenshot: "only-on-failure" as const,
    },
  },
  // Only the fixture tests that look at the page at the mobile width
  // (e2e/helpers/design-fixtures-mobile.ts); the rest run once, above.
  {
    name: "design-fixtures-mobile",
    fullyParallel: true,
    testMatch: designFixtureSpecPattern,
    grep: new RegExp(designFixtureMobileTag),
    timeout: designFixtureTimeout,
    use: {
      ...devices["Pixel 5"],
      baseURL: designOrigin,
      viewport: { width: 390, height: 844 },
      trace: designFixtureTrace,
    },
  },
];

export default defineConfig({
  // Under CI Playwright records the pull request's diff by itself, and to do
  // so runs `git fetch origin <base> --depth=1`. That makes the job's whole
  // checkout shallow at the base commit, and every later step that asks git
  // for the merge base finds none: the docs date check failed that way for
  // every pull request that ran the web and the docs lanes together (#4835,
  // #4818, 2026-11-15). Nothing here reads that record.
  captureGitInfo: { commit: false, diff: false },
  // Keep discovery inside apps/dashboard/e2e so Playwright never walks build
  // output (target/, .tmp/) while a concurrent cargo build removes temp
  // directories (#6573). Playwright applies testIgnore only after walking
  // testDir, so narrowing testDir is what prunes the walk.
  testDir: e2eDir,
  globalSetup: skipSharedSetup ? undefined : path.join(dashboardDir, "e2e/global-setup.ts"),
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  // One retry in CI: a second retry mostly spent minutes rerunning a flaky
  // test (#2975). A test that needs more goes to the quarantine lane
  // (e2e/helpers/quarantine.ts) with its issue and last day.
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  // The JSON report records every test's duration, retries and outcome. CI
  // uploads it from every dashboard run, green or red (#2974).
  reporter: [["html"], ["json", { outputFile: path.join(dashboardDir, "test-report/results.json") }]],
  use: {
    launchOptions: {
      args: [localOnlyResolverRule, ...hostGpuIsolation],
      env: browserEnvironment,
      executablePath: chromiumExecutable,
      ignoreDefaultArgs: useDevShm ? ["--disable-dev-shm-usage"] : undefined,
    },
  },
  projects: [
    // The seeded login's form sign-in and two-factor proof. Specs sign in as
    // their own per-worker identities (e2e/helpers/test.ts), so nothing waits
    // for this project or reads a session from it.
    {
      name: "setup",
      testMatch: /apps\/dashboard\/e2e\/auth\.setup\.ts/,
      use: { baseURL: dashboardUrl },
    },
    {
      name: "dashboard-ssr-desktop",
      testMatch: /apps\/dashboard\/e2e\/ssr-dashboard\..*\.ssr\.ts/,
      testIgnore: designFixtureSpecPattern,
      use: {
        ...devices["Desktop Chrome"],
        baseURL: dashboardUrl,
        viewport: { width: 1440, height: 900 },
        trace: "on-first-retry",
        screenshot: "only-on-failure",
      },
    },
    // Only the specs that check the mobile layout (e2e/helpers/mobile-layout.ts).
    {
      name: "dashboard-ssr-mobile",
      testMatch: mobileLayoutSpecPattern,
      use: {
        ...devices["Pixel 5"],
        baseURL: dashboardUrl,
        viewport: { width: 390, height: 844 },
        trace: "on-first-retry",
      },
    },
    // Editable design fixtures need no dashboard, identity or shared setup.
    // scripts/ci/verify/run-design-fixtures.sh serves them, sets the origin and
    // owns this gate; without an origin these projects are not defined at all.
    ...(process.env.CODEWIRE_DESIGN_ORIGIN ? designFixtureProjects : []),
  ],
  webServer: process.env.PLAYWRIGHT_BASE_URL ? undefined : {
    command: 'CARGO_TARGET_DIR="$(scripts/ci/verify/resolve-cargo-target-dir.sh)" cargo run --locked -p codewire-dashboard-web',
    cwd: repoRoot,
    env: {
      ...process.env,
      CODEWIRE_DASHBOARD_LISTEN_ADDR: "127.0.0.1:5173",
      CODEWIRE_PUBLIC_ORIGIN: dashboardUrl,
      CODEWIRE_API_ORIGIN: apiOrigin,
      CODEWIRE_CREDENTIAL_ORIGIN: apiOrigin,
      CODEWIRE_IDENTITY_ORIGIN: identityOrigin,
      CODEWIRE_BILLING_ORIGIN: billingOrigin,
      CODEWIRE_BROWSER_API_ORIGIN: browserApiOrigin,
    },
    url: `${dashboardUrl}/healthz`,
    reuseExistingServer: !process.env.CI,
    timeout: 120000,
  },
});
