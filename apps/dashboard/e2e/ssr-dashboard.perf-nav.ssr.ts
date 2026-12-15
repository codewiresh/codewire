// covers: src/server_timing.rs src/routes/environments.rs
// covers: src/routes/settings.rs src/routes/billing.rs src/routes/credentials.rs
// covers: src/routes/secrets_presets.rs
import { expect, test } from "./helpers/test";
import { ensureWorkerIdentity } from "./helpers/worker-identity";
import { cleanupTestOrg, ensureTestOrg } from "./helpers/org";

interface TransitionSample {
  name: string;
  url: string;
  status: number;
  clickToPaintMs: number;
  ttfbMs: number | null;
  serverTiming: string;
  requests: number;
  fragmentRequests: string[];
  transferKb: number;
}

const perfOrgSlug = `e2e-perf-nav-${Date.now()}-${crypto.randomUUID().slice(0, 8)}`;

test.describe("dashboard navigation performance scorecard", () => {
  test.beforeAll(async ({}, testInfo) => {
    if (testInfo.project.name !== "dashboard-ssr-desktop") return;
    await ensureTestOrg(
      "Perf Nav Organization",
      perfOrgSlug,
      await ensureWorkerIdentity(testInfo.workerIndex),
    );
  });

  test.afterAll(async ({}, testInfo) => {
    if (testInfo.project.name === "dashboard-ssr-desktop") await cleanupTestOrg(perfOrgSlug);
  });

  test("measures core transition timings, Server-Timing phases, and fragment budgets", async ({ page }, testInfo) => {
    test.skip(testInfo.project.name !== "dashboard-ssr-desktop", "desktop performance benchmark");

    const samples: TransitionSample[] = [];

    const measureStep = async (
      name: string,
      action: () => Promise<void>,
      ready: () => Promise<void>,
    ): Promise<TransitionSample> => {
      let documentStatus = 0;
      let serverTiming = "";
      let requestCount = 0;
      let transferBytes = 0;
      const fragmentRequests: string[] = [];

      const onRequest = (req: import("@playwright/test").Request) => {
        const pathname = new URL(req.url()).pathname;
        requestCount += 1;
        if (pathname.includes("/_fragments/")) fragmentRequests.push(pathname);
      };
      const onResponse = async (res: import("@playwright/test").Response) => {
        const req = res.request();
        if (req.isNavigationRequest() && req.frame() === page.mainFrame()) {
          documentStatus = res.status();
          serverTiming = await res.headerValue("server-timing").catch(() => null) ?? "";
        }
        const len = Number(await res.headerValue("content-length").catch(() => null) ?? 0);
        if (Number.isFinite(len) && len > 0) transferBytes += len;
      };

      page.on("request", onRequest);
      page.on("response", onResponse);

      const started = performance.now();
      await action();
      await ready();
      await page.evaluate(() => new Promise<void>((resolve) => {
        requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
      }));
      const clickToPaintMs = Math.round((performance.now() - started) * 10) / 10;

      // Brief settle window to catch any spurious post-load resync refetches.
      await page.waitForTimeout(300);

      page.off("request", onRequest);
      page.off("response", onResponse);

      const navMetrics = await page.evaluate(() => {
        const nav = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
        const resources = performance.getEntriesByType("resource") as PerformanceResourceTiming[];
        const encoded = resources.reduce((sum, entry) => sum + (entry.transferSize || entry.encodedBodySize || 0), 0);
        return {
          ttfbMs: nav ? Math.round((nav.responseStart - nav.fetchStart) * 10) / 10 : null,
          docBytes: nav ? (nav.transferSize || nav.encodedBodySize || 0) : 0,
          resourceBytes: encoded,
        };
      });

      const finalTransferBytes = transferBytes || (navMetrics.docBytes + navMetrics.resourceBytes);
      const sample: TransitionSample = {
        name,
        url: new URL(page.url()).pathname,
        status: documentStatus || 200,
        clickToPaintMs,
        ttfbMs: navMetrics.ttfbMs,
        serverTiming,
        requests: requestCount,
        fragmentRequests,
        transferKb: Math.round((finalTransferBytes / 1024) * 10) / 10,
      };
      samples.push(sample);
      return sample;
    };

    // 1. Account Home
    const home = await measureStep(
      "Home (/dashboard/)",
      async () => { await page.goto("/dashboard/"); },
      async () => {
        await expect(page.locator("main").getByRole("heading", { level: 1 })).toBeVisible();
      },
    );
    expect(home.status).toBe(200);
    expect(home.serverTiming).toContain("total;dur=");
    expect(home.serverTiming).toContain("shell;dur=");

    // 2. Home -> Org Sandboxes
    const org = await measureStep(
      "Home -> Org",
      async () => { await page.goto(`/${perfOrgSlug}/`); },
      async () => {
        await expect(page.locator("main").getByRole("heading", { level: 1 })).toBeVisible();
      },
    );
    expect(org.status).toBe(200);
    expect(org.serverTiming).toContain("total;dur=");
    expect(org.serverTiming).toContain("shell;dur=");

    // 3. Org -> Account Settings
    const settings = await measureStep(
      "Org -> Settings",
      async () => { await page.goto(`/settings/?org=${perfOrgSlug}`); },
      async () => {
        await expect(page.locator("main").getByRole("heading", { level: 1 })).toBeVisible();
      },
    );
    expect(settings.status).toBe(200);
    expect(settings.serverTiming).toContain("total;dur=");
    expect(settings.serverTiming).toContain("shell;dur=");

    // 4. Settings -> Billing
    const billing = await measureStep(
      "Settings -> Billing",
      async () => { await page.goto(`/${perfOrgSlug}/billing/`); },
      async () => {
        await expect(page.locator("main").getByRole("heading", { level: 1 })).toBeVisible();
      },
    );
    expect(billing.status).toBe(200);
    expect(billing.serverTiming).toContain("total;dur=");
    expect(billing.serverTiming).toContain("shell;dur=");
    expect(billing.serverTiming).toContain("reads;dur=");
    // Initial SSE handshake must not trigger a redundant billing stack refetch.
    expect(billing.fragmentRequests.filter((p) => p.endsWith("/_fragments/billing"))).toHaveLength(0);

    // 5. Billing -> Credentials
    const credentials = await measureStep(
      "Billing -> Credentials",
      async () => { await page.goto(`/settings/credentials/?org=${perfOrgSlug}`); },
      async () => {
        await expect(page.locator("main").getByRole("heading", { level: 1 })).toBeVisible();
      },
    );
    expect(credentials.status).toBe(200);
    expect(credentials.serverTiming).toContain("total;dur=");
    expect(credentials.serverTiming).toContain("shell;dur=");

    // 6. Credentials -> Org Secrets
    const secrets = await measureStep(
      "Credentials -> Org Secrets",
      async () => { await page.goto(`/${perfOrgSlug}/secrets/`); },
      async () => {
        await expect(page.locator("main").getByRole("heading", { level: 1 })).toBeVisible();
      },
    );
    expect(secrets.status).toBe(200);
    expect(secrets.serverTiming).toContain("total;dur=");

    // 7. Browser Back (Secrets -> Credentials)
    const back1 = await measureStep(
      "Back (Secrets -> Credentials)",
      async () => { await page.goBack(); },
      async () => {
        await expect(page).toHaveURL(/\/settings\/credentials\//);
        await expect(page.locator("main").getByRole("heading", { level: 1 })).toBeVisible();
      },
    );
    expect(back1.status).toBe(200);

    // 8. Browser Back (Credentials -> Billing)
    const back2 = await measureStep(
      "Back (Credentials -> Billing)",
      async () => { await page.goBack(); },
      async () => {
        await expect(page).toHaveURL(new RegExp(`/${perfOrgSlug}/billing/`));
        await expect(page.locator("main").getByRole("heading", { level: 1 })).toBeVisible();
      },
    );
    expect(back2.status).toBe(200);

    await testInfo.attach("perf-nav-scorecard.json", {
      body: Buffer.from(JSON.stringify(samples, null, 2)),
      contentType: "application/json",
    });

    const header = "| Transition | Click-to-Paint (ms) | TTFB (ms) | Requests | Transfer (KB) | Server-Timing |";
    const sep = "|---|---:|---:|---:|---:|---|";
    const rows = samples.map((s) =>
      `| ${s.name} | ${s.clickToPaintMs} | ${s.ttfbMs ?? "—"} | ${s.requests} | ${s.transferKb} | \`${s.serverTiming || "none"}\` |`,
    );
    console.log(`\n${header}\n${sep}\n${rows.join("\n")}\n`);
  });
});
