// covers: src/credentials_connect.rs src/environment_source_forms.rs src/environment_sources.rs
// covers: src/routes/credentials.rs src/routes/environment_drafts.rs src/routes/environments.rs
// covers: src/routes/github_repositories.rs templates/environment-create-form.html
// covers: templates/environment-source-fields.html templates/github-repositories.html
// covers: templates/organization-environments-content.html
// covers: templates/organization-environments.html templates/settings-credentials.html
import { expectCreateDraftSaved } from "./helpers/create-draft";
import { openSandboxSection, returnToSandboxOverview, selectStartFrom } from "./helpers/environment-journey";
import { randomUUID } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { bypassTwoFactor, cleanupUser, createAuthenticatedSession, getUserId, seedSyntheticUser } from "./helpers/db";
import { cleanupTestOrg, ensureTestOrg } from "./helpers/org";
import {
  destroyGithubCheckout, githubCheckoutImage, githubCheckoutInstall, githubCheckoutName,
  githubConnectionMetadata, githubGitCounters, profileCurrentRevision, verifyGithubCheckout,
  verifyGithubLargeTransfers,
} from "./helpers/github-checkout";

const ssrUrl = (process.env.PLAYWRIGHT_BASE_URL || "http://127.0.0.1:5173").replace(/\/$/, "");

async function openGithubConnection(page: Page) {
  await page.getByRole("button", { name: "Add credential", exact: true }).click();
  await page.getByRole("dialog", { name: "Add credential", exact: true })
    .getByRole("button", { name: "GitHub", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Connect GitHub", exact: true })).toBeVisible();
}

// GitHub's settings page for one user or organization installation.
const githubAcceptPage = /^https:\/\/github\.com\/(?:organizations\/[A-Za-z0-9-]+\/)?settings\/installations\/\d+$/;

async function completeGithubAppConnection(
  page: Page,
  code: string,
  alterCallback?: (url: URL) => void,
  options?: { trigger?: "authorize" | "install"; afterInstallCode?: string },
) {
  const trigger = options?.trigger ?? "authorize";
  const afterInstallCode = options?.afterInstallCode;
  const expectedInstalls = trigger === "install" || afterInstallCode ? 1 : 0;
  const expectedAuthorizes = trigger === "authorize" && afterInstallCode ? 2 : 1;
  const dialog = page.locator("dialog[open]");
  const actionPath = trigger === "install"
    ? "/settings/credentials/_actions/github/install"
    : "/settings/credentials/_actions/github/authorize";
  const buttonName = trigger === "install" ? "Install GitHub App" : "Continue to GitHub";
  const form = dialog.locator(`form[action^="${actionPath}"]`);
  const action = await form.getAttribute("action");
  if (!action) throw new Error(`GitHub App ${trigger} form omitted its action`);
  expect(new URL(action, ssrUrl).pathname).toBe(actionPath);
  const formId = await form.getAttribute("id");
  if (!formId) throw new Error(`GitHub App ${trigger} form omitted its identity`);
  const submitButton = dialog.getByRole("button", { name: buttonName, exact: true });
  await expect(submitButton).toHaveAttribute("form", formId);
  // Only GitHub's external authorization and App-install navigations are
  // synthetic. Native form submission, redirects, Origin/CSRF, cookies, the
  // real local Setup URL and callback handlers, token exchange and protected
  // storage all keep their checked-in implementation.
  // page.route only intercepts the first request in a redirect chain. Use the
  // pinned Chromium transport's exact external Request-stage interception so
  // the native BFF POST and its redirect are not replaced by a request client.
  const transport = await page.context().newCDPSession(page);
  let mainFrameId = "";
  let callbackUrl = "";
  let authorizeCount = 0;
  let installCount = 0;
  let callbackCount = 0;
  const pending = new Set<string>();
  let resolveProvider!: () => void;
  let rejectProvider!: (error: unknown) => void;
  const providerReturn = new Promise<void>((resolve, reject) => {
    resolveProvider = resolve;
    rejectProvider = reject;
  });
  const maybeResolveProvider = () => {
    if (authorizeCount === expectedAuthorizes && installCount === expectedInstalls) {
      resolveProvider();
    }
  };
  const authorizeProvider = async (event: {
    requestId: string; frameId: string; resourceType: string; request: { method: string; url: string };
  }) => {
    expect(event.frameId).toBe(mainFrameId);
    expect(event.resourceType).toBe("Document");
    expect(event.request.method).toBe("GET");
    expect(authorizeCount).toBeLessThan(expectedAuthorizes);
    const currentCode = authorizeCount === 0 ? code : afterInstallCode!;
    authorizeCount += 1;
    const target = new URL(event.request.url);
    expect(target.origin).toBe("https://github.com");
    expect(target.pathname).toBe("/login/oauth/authorize");
    expect(target.searchParams.get("client_id")).toBe("Iv1.kindsynthetic");
    expect(target.searchParams.get("redirect_uri")).toBe(`${ssrUrl}/api/v1/github/oauth/callback`);
    expect([...target.searchParams.keys()].sort()).toEqual(["client_id", "redirect_uri", "state"]);
    const state = target.searchParams.get("state");
    if (!state) throw new Error("GitHub App authorization omitted its state fence");
    const stateCookie = (await page.context().cookies(`${ssrUrl}/api/v1/github/oauth/callback`))
      .find((cookie) => cookie.name === "codewire_github_app_authorization");
    // Assert cookie behavior in the browser as well as the server's wire
    // policy: Chromium may omit raw Set-Cookie after a fulfilled redirect.
    expect(stateCookie?.httpOnly).toBe(true);
    expect(stateCookie?.sameSite).toBe("Lax");
    expect(stateCookie?.path).toBe("/api/v1/github/oauth/");
    const callback = new URL(target.searchParams.get("redirect_uri")!);
    callback.searchParams.set("code", currentCode);
    callback.searchParams.set("state", state);
    if (authorizeCount === 1) alterCallback?.(callback);
    callbackUrl = callback.toString();
    await transport.send("Fetch.fulfillRequest", {
      requestId: event.requestId, responseCode: 302,
      responseHeaders: [{ name: "Location", value: callbackUrl }, { name: "Cache-Control", value: "no-store" }],
      body: "",
    });
  };
  const installProvider = async (event: {
    requestId: string; frameId: string; resourceType: string; request: { method: string; url: string };
  }) => {
    expect(event.frameId).toBe(mainFrameId);
    expect(event.resourceType).toBe("Document");
    expect(event.request.method).toBe("GET");
    expect(installCount).toBeLessThan(expectedInstalls);
    installCount += 1;
    const target = new URL(event.request.url);
    expect(target.origin).toBe("https://github.com");
    expect(target.pathname).toBe("/apps/codewire-synthetic/installations/new");
    const installCookie = (await page.context().cookies(`${ssrUrl}/settings/credentials/`))
      .find((cookie) => cookie.name === "codewire_github_app_install");
    expect(installCookie?.httpOnly).toBe(true);
    expect(installCookie?.sameSite).toBe("Lax");
    expect(installCookie?.path).toBe("/settings/credentials/");
    const setupReturn = `${ssrUrl}/settings/credentials/?setup_action=install&installation_id=41`;
    await transport.send("Fetch.fulfillRequest", {
      requestId: event.requestId, responseCode: 302,
      responseHeaders: [{ name: "Location", value: setupReturn }, { name: "Cache-Control", value: "no-store" }],
      body: "",
    });
  };
  const onPaused = (event: Parameters<typeof authorizeProvider>[0]) => {
    pending.add(event.requestId);
    if (githubAcceptPage.test(event.request.url)) {
      // #2712: the callback sends the person to GitHub's own page for
      // accepting the updated permissions. Answer it here, never off-cluster.
      void transport.send("Fetch.fulfillRequest", {
        requestId: event.requestId, responseCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "text/html" }], body: "",
      }).then(() => pending.delete(event.requestId), rejectProvider);
      return;
    }
    const handler = event.request.url.startsWith("https://github.com/apps/")
      ? installProvider
      : authorizeProvider;
    void handler(event).then(() => {
      pending.delete(event.requestId);
      maybeResolveProvider();
    }, async (error: unknown) => {
      try {
        await transport.send("Fetch.failRequest", { requestId: event.requestId, errorReason: "Aborted" });
        pending.delete(event.requestId);
      } catch { /* Final cleanup retries; preserve the failed provider assertion. */ }
      rejectProvider(error);
    });
  };
  transport.on("Fetch.requestPaused", onPaused);
  let primaryFailure: unknown;
  try {
    const { frameTree } = await transport.send("Page.getFrameTree");
    mainFrameId = frameTree.frame.id;
    await transport.send("Fetch.enable", { patterns: [
      { urlPattern: "https://github.com/login/oauth/authorize*", resourceType: "Document", requestStage: "Request" },
      { urlPattern: "https://github.com/apps/*/installations/new*", resourceType: "Document", requestStage: "Request" },
      { urlPattern: "https://github.com/settings/installations/*", resourceType: "Document", requestStage: "Request" },
      {
        urlPattern: "https://github.com/organizations/*/settings/installations/*",
        resourceType: "Document", requestStage: "Request",
      },
    ] });
    const [submission, response] = await Promise.all([
      page.waitForResponse((response) => response.request().method() === "POST"
        && response.url() === new URL(action, ssrUrl).toString(), { timeout: 30_000 }),
      page.waitForResponse((response) => {
        if (response.request().method() !== "GET") return false;
        const url = new URL(response.url());
        if (url.origin !== ssrUrl || url.pathname !== "/api/v1/github/oauth/callback") return false;
        callbackCount += 1;
        return callbackCount === expectedAuthorizes;
      }, { timeout: 30_000 }),
      submitButton.click({ timeout: 30_000 }),
      providerReturn,
    ]);
    expect(submission.status()).toBe(303);
    expect(await submission.request().headerValue("origin")).toBe(ssrUrl);
    expect(submission.headers()["cache-control"]).toBe("no-store");
    const cookie = await submission.headerValue("set-cookie") || "";
    if (trigger === "install") {
      expect(cookie).toContain("codewire_github_app_install=");
      expect(cookie).toContain("Path=/settings/credentials/");
    } else {
      expect(cookie).toContain("codewire_github_app_authorization=");
      expect(cookie).toContain("Path=/api/v1/github/oauth/");
    }
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");
    expect(response.status()).toBe(303);
    expect(response.headers()["cache-control"]).toBe("no-store, max-age=0");
    expect(response.headers()["referrer-policy"]).toBe("no-referrer");
    const completion = response.headers().location;
    if (!completion) throw new Error("GitHub App callback omitted its completion redirect");
    expect(completion).not.toContain(code);
    if (afterInstallCode) expect(completion).not.toContain(afterInstallCode);
    await expect(page).toHaveURL(new URL(completion, ssrUrl).toString());
    // The exact Max-Age=0 clearing header is covered by security.rs. Here
    // require its observable effect before replaying the consumed callback.
    const cookies = await page.context().cookies();
    expect(cookies.some((cookie) => cookie.name === "codewire_github_app_authorization")).toBe(false);
    expect(cookies.some((cookie) => cookie.name === "codewire_github_app_install")).toBe(false);
    expect(authorizeCount).toBe(expectedAuthorizes);
    expect(installCount).toBe(expectedInstalls);
    return callbackUrl;
  } catch (error) {
    primaryFailure = error;
    throw error;
  } finally {
    const cleanupFailures: unknown[] = [];
    for (const requestId of pending) {
      try { await transport.send("Fetch.failRequest", { requestId, errorReason: "Aborted" }); }
      catch (error) { cleanupFailures.push(error); }
    }
    try { await transport.send("Fetch.disable"); } catch (error) { cleanupFailures.push(error); }
    transport.off("Fetch.requestPaused", onPaused);
    try { await transport.detach(); } catch (error) { cleanupFailures.push(error); }
    if (!primaryFailure && cleanupFailures.length) {
      throw new AggregateError(cleanupFailures, "Synthetic GitHub navigation cleanup failed");
    }
  }
}

test.describe("managed provider credential browser journey", () => {
  test.skip(
    process.env.PLAYWRIGHT_KIND_CREDENTIAL_FIXTURE !== "1",
    "requires the managed non-promotable Kind credential fixture",
  );
  test.use({ storageState: { cookies: [], origins: [] } });

  test("connects the account's one GitHub, browses and checks out without choosing it, then deletes and reconnects it", { tag: "@kind-heavy" }, async ({ page, isMobile }) => {
    test.skip(!!isMobile, "desktop credential lifecycle contract");
    test.setTimeout(600_000);
    const name = "synthetic-user";
    // The provider's verified fixture username is deliberately stable. A fresh
    // synthetic owner per attempt keeps retries independent without finding or
    // deleting another user's credential by its display name.
    const email = `e2e-github-${randomUUID()}@codewire.sh`;
    const slug = `github-journey-${randomUUID().replaceAll("-", "")}`;
    let orgId = "";
    let primaryFailure: unknown;
    await seedSyntheticUser(email, "GitHub enrollment fixture");
    try {
      await bypassTwoFactor(email);
      const owner = await getUserId(email);
      if (!owner) throw new Error("Synthetic GitHub owner was not created");
      orgId = await ensureTestOrg("GitHub repository journey", slug, owner);
      const session = await createAuthenticatedSession(email);
      await page.context().addCookies([{
        name: "codewire.session_token", value: session.token, url: ssrUrl,
        httpOnly: true, sameSite: "Lax",
      }]);

      // Begin in the real Create form and take its native setup link. The
      // Settings detour must retain this draft, not invent a fresh one after
      // provider authorization or implicitly attach the newly added profile.
      const setupDispatches: string[] = [];
      const observeSetup = (request: import("@playwright/test").Request) => {
        if (/PrepareEnvironment|\/_actions\/sandboxes\/(?:create|prepare)/.test(request.url())) setupDispatches.push(request.url());
      };
      page.on("request", observeSetup);
      const create = await page.goto(`/${slug}/new/`);
      expect(create?.status()).toBe(200);
      const draftForm = page.locator("[data-environment-form]");
      await expect(draftForm).toHaveAttribute("data-create-draft-actor", owner);
      await expect(draftForm).toHaveAttribute("data-create-draft-organization", orgId);
      const draft = await draftForm.getAttribute("data-create-draft-id");
      expect(draft).toMatch(/^[0-9a-f-]{36}$/);
      await openSandboxSection(page, "Resources");
      await page.locator("#environment-create-card").getByLabel("CPU", { exact: true }).selectOption("2000");
      const ttl = page.getByLabel("Delete after", { exact: true });
      await expect(ttl).toBeVisible();
      await ttl.fill("3600s");
      await returnToSandboxOverview(page);
      await page.getByRole("textbox", { name: "Name", exact: true }).fill("setup-name-not-persisted");
      await expectCreateDraftSaved(page);
      const settingsPath = `/settings/credentials/?creation_draft=${draft}`;
      // #4905: the link names the dialog it means, so Settings opens on it.
      const arrivalPath = `${settingsPath}&dialog=connect-github#connect-github`;
      await selectStartFrom(page, "repositories");
      await page.getByRole("button", { name: "Add repository", exact: true }).click();
      const setupLink = page.getByRole("link", { name: "Connect GitHub", exact: true });
      await expect(setupLink).toHaveAttribute("href", arrivalPath);
      await setupLink.click();
      // Leaving through the setup link keeps the draft, so the guard asks to
      // leave rather than to discard; identify it by behavior, not heading.
      const leave = page.locator("dialog[open]");
      await expect(leave).toHaveCount(1);
      await leave.getByRole("button", { name: "Keep editing", exact: true }).click();
      await expect(page.getByRole("textbox", { name: "Name", exact: true })).toHaveValue("setup-name-not-persisted");
      await expect(draftForm).toHaveAttribute("data-create-draft-id", draft!);
      if (!(await setupLink.isVisible())) {
        await page.getByRole("button", { name: "Add repository", exact: true }).click();
      }
      await setupLink.click();
      await leave.getByRole("button", { name: "Save draft and leave", exact: true }).click();
      await expect(page).toHaveURL(`${ssrUrl}${arrivalPath}`);
      // Connect GitHub is open on arrival, with no Add credential step.
      const connection = page.getByRole("dialog", { name: "Connect GitHub", exact: true });
      await expect(connection).toBeVisible();
      await expect(page.locator("dialog[open]")).toHaveCount(1);
      const returnLink = page.getByRole("link", { name: "Return to Create Sandbox", exact: true });
      await expect(returnLink).toHaveAttribute("href", `/${slug}/new/?creation_draft=${draft}`);
      const form = connection.locator("form:not(.cw-dialog-launcher)");
      await expect(form.locator('[name="name"]')).toHaveCount(0);
      await expect(connection.getByRole("button", { name: "Continue to GitHub", exact: true }).locator("svg use"))
        .toHaveAttribute("href", /^\/assets\/codewire\/icons-v2\.svg\?h=[0-9a-f]{16}#icon-github$/);
      await expect(connection).toContainText("Your verified GitHub username names this connection");
      await expect(connection).not.toContainText("one-time code");
      await expect(connection.getByRole("button", { name: "Configure GitHub access", exact: true }))
        .toHaveAttribute("form", "install-github-app-form");
      await expect(connection.locator("form#install-github-app-form"))
        .toHaveAttribute("action", `/settings/credentials/_actions/github/install?creation_draft=${draft}`);
      await expect(connection).toContainText("choose Only select repositories");
      expect(await githubConnectionMetadata(owner)).toEqual([]);
      // These returns never reach provider exchange or publish a credential.
      // Each retry starts from the newly rendered form and a fresh state cookie.
      for (const { alter, preservesNavigation } of [
        { alter: (url: URL) => url.searchParams.append("code", "duplicate-code"), preservesNavigation: false },
        { alter: (url: URL) => url.searchParams.append("state", "duplicate-state"), preservesNavigation: false },
        { alter: (url: URL) => url.searchParams.set("state", "wrong-state"), preservesNavigation: false },
        { alter: (url: URL) => url.searchParams.set("code", "invalid?code"), preservesNavigation: true },
      ]) {
        await page.goto(settingsPath);
        await openGithubConnection(page);
        await completeGithubAppConnection(page, "kind-synthetic-code-one", alter);
        const failurePath = preservesNavigation ? `${settingsPath}&` : "/settings/credentials/?";
        await expect(page).toHaveURL(`${ssrUrl}${failurePath}error=github-app-failed&dialog=connect-github`);
        await expect(connection).toBeVisible();
        await expect(page.getByRole("region", { name: "Credentials", exact: true }).locator(".cw-credential-row")).toHaveCount(0);
        expect(await githubConnectionMetadata(owner)).toEqual([]);
      }
      await page.goto(settingsPath);
      await openGithubConnection(page);
      // Missing installation on the first attempt redirects to GitHub App
      // installation, chains back into OAuth after Setup URL return, and stops
      // after one hop if the installation is still missing.
      await completeGithubAppConnection(page, "kind-synthetic-code-uninstalled", undefined, {
        afterInstallCode: "kind-synthetic-code-uninstalled",
      });
      await expect(page).toHaveURL(`${ssrUrl}${settingsPath}&error=github-installation-required&dialog=connect-github`);
      await expect(connection.getByRole("alert")).toContainText("No credential was changed");
      await expect(connection.getByRole("button", { name: "Install GitHub App", exact: true })).toBeFocused();
      await expect(page.getByRole("region", { name: "Credentials", exact: true }).locator(".cw-credential-row")).toHaveCount(0);
      expect(await githubConnectionMetadata(owner)).toEqual([]);
      // Clicking Install GitHub App installs the App, returns through Setup
      // URL, chains into OAuth automatically and completes on Settings.
      const completedCallback = await completeGithubAppConnection(page, "kind-synthetic-code-one", undefined, {
        trigger: "install",
      });
      await expect(page).toHaveURL(`${ssrUrl}${settingsPath}&message=github-app-connected`);
      await expect(page.getByRole("status")).toHaveText("GitHub connected through the GitHub App.");
      // The synthetic installation granted everything Codewire needs (#2712).
      await expect(page.getByRole("region", { name: "GitHub permissions", exact: true })).toHaveCount(0);
      const enrolled = await githubConnectionMetadata(owner);
      expect(enrolled).toHaveLength(1);
      // App user authorization publishes OAuth material; the separate
      // github_app auth kind does not describe this user-token connection.
      expect(enrolled[0]).toMatchObject({
        user_id: owner, organization_id: null, provider: "github", authentication_kind: "oauth",
        status: "active", revocation_generation: "1", material_generation: "1", protected_material_present: true,
      });
      // A consumed callback must not publish again or advance either generation.
      await page.goto(completedCallback);
      await expect(page).toHaveURL(`${ssrUrl}/settings/credentials/?error=github-app-failed&dialog=connect-github`);
      expect(await githubConnectionMetadata(owner)).toEqual(enrolled);
      await page.goto(settingsPath);
      const beforePicker = await githubGitCounters();
      let rendered = await page.locator("body").textContent();
      expect(rendered?.includes("gho_")).toBe(false);
      expect(rendered?.includes("ghu_")).toBe(false);
      expect(rendered?.includes("oauth_token")).toBe(false);

      const credentialRows = page.getByRole("region", { name: "Credentials", exact: true }).locator(".cw-credential-row");
      let row = credentialRows.filter({ hasText: name });
      await expect(row).toHaveCount(1);
      await expect(row.locator("strong").first()).toHaveText(name);
      await expect(row.getByText("Rename", { exact: true })).toHaveCount(0);
      rendered = await page.locator("body").textContent();
      expect(rendered?.includes("gho_")).toBe(false);
      expect(rendered?.includes("ghu_")).toBe(false);
      expect(rendered?.includes("oauth_token")).toBe(false);

      // The account keeps exactly its one connection; once connected, Settings
      // offers no second Connect GitHub (the store refuses one regardless).
      expect(await githubConnectionMetadata(owner)).toEqual(enrolled);
      await page.goto(settingsPath);
      await expect(row).toHaveCount(1);

      // Every personal profile includes the account's GitHub connection; a
      // profile never selects or pins a GitHub credential.
      // Created under a draft name, then renamed from its row menu.
      const createdName = "github-repository-draft";
      const profileName = "github-repository-browser";
      await page.getByRole("button", { name: "Create profile", exact: true }).click();
      const createProfile = page.locator('form[action^="/settings/credentials/_actions/profiles/create"]');
      await expect(page.getByRole("dialog", { name: "Create profile", exact: true })).toBeVisible();
      await expect(createProfile.getByRole("combobox", { name: "GitHub", exact: true })).toHaveCount(0);
      // The native pattern already blocks malformed names. Prove the server
      // negative separately through this same browser cookie jar and the exact
      // real form action, without changing the pattern or any auth guard.
      const profileAction = await createProfile.getAttribute("action");
      if (!profileAction) throw new Error("Create profile omitted its native action");
      const profileCsrf = await createProfile.locator('[name="_csrf"]').inputValue();
      const validation = await page.context().request.post(new URL(profileAction, ssrUrl).toString(), {
        form: { _csrf: profileCsrf, name: " ", codex: "", openai: "", anthropic: "", ssh: "" },
        headers: { Origin: ssrUrl, Referer: page.url() },
        maxRedirects: 0,
      });
      expect(validation.status()).toBe(303);
      expect(validation.headers().location).toBe(`${settingsPath}&error=profile-invalid&dialog=create-profile`);
      await page.goto(new URL(validation.headers().location, ssrUrl).toString());
      await expect(page.getByRole("dialog", { name: "Create profile", exact: true })).toBeVisible();
      await expect(returnLink).toHaveAttribute("href", `/${slug}/new/?creation_draft=${draft}`);
      await createProfile.getByRole("textbox", { name: "Profile name", exact: true }).fill(createdName);
      await page.getByRole("dialog", { name: "Create profile", exact: true })
        .getByRole("button", { name: "Create profile", exact: true }).click();
      await expect(page).toHaveURL(`${ssrUrl}${settingsPath}&message=profile-created`);
      let profileRow = page.locator(".cw-profile-row", { hasText: createdName });
      await expect(profileRow).toHaveCount(1);
      await expect(profileRow).toContainText(`GitHub: @${name}`);
      const profileId = await profileRow.locator('[name="profile_id"]').first().inputValue();
      expect(await profileCurrentRevision(profileId)).toBe(1);
      // A rename relabels the profile in place: same identity, no new revision.
      await profileRow.locator("details.cw-menu > summary").click();
      await profileRow.getByRole("button", { name: "Rename", exact: true }).click();
      const renameProfile = page.getByRole("dialog", { name: `Rename ${createdName}`, exact: true });
      await renameProfile.getByRole("textbox", { name: "New name", exact: true }).fill(profileName);
      await renameProfile.getByRole("button", { name: "Save name", exact: true }).click();
      await expect(page).toHaveURL(`${ssrUrl}${settingsPath}&message=profile-renamed`);
      await expect(page.getByRole("status")).toHaveText("Profile renamed.");
      await expect(page.locator(".cw-profile-row", { hasText: createdName })).toHaveCount(0);
      profileRow = page.locator(".cw-profile-row", { hasText: profileName });
      await expect(profileRow).toHaveCount(1);
      await expect(profileRow.locator('[name="profile_id"]').first()).toHaveValue(profileId);
      expect(await profileCurrentRevision(profileId)).toBe(1);

      const restored = page.waitForResponse((response) => response.url().endsWith(`/${slug}/_fragments/create-draft`));
      await returnLink.click();
      await expect(page).toHaveURL(`${ssrUrl}/${slug}/new/?creation_draft=${draft}`);
      await expect(draftForm).toHaveAttribute("data-create-draft-id", draft!);
      await expect(draftForm).toHaveAttribute("data-create-draft-actor", owner);
      await expect(draftForm).toHaveAttribute("data-create-draft-organization", orgId);
      await expect(page.locator(`[name="credential_profile"] option[value="${profileId}@1"]`)).toContainText(profileName);
      const currentCsrf = await draftForm.locator('[name="_csrf"]').inputValue();
      // The draft comes back by itself; the new profile is offered, not chosen.
      const restoreResponse = await restored;
      expect(restoreResponse.status()).toBe(200);
      expect(restoreResponse.headers()["cache-control"]).toBe("private, no-store");
      await expect(draftForm.locator('[name="_csrf"]')).toHaveValue(currentCsrf);
      await expect(draftForm).toHaveAttribute("data-create-draft-id", draft!);
      await expect(page.locator('[name="cpu"]')).toHaveValue("2000");
      await expect(page.locator('[name="ttl"]')).toHaveValue("3600s");
      await expect(page.locator('[name="credential_profile"]')).toHaveValue("");
      expect(setupDispatches).toEqual([]);
      await page.getByRole("textbox", { name: "Name", exact: true }).fill(githubCheckoutName);

      // Repository browsing uses the account's connection directly, with no
      // profile selected and nothing to choose.
      await selectStartFrom(page, "repositories");
      await page.getByRole("button", { name: "Add repository", exact: true }).click();
      const browser = page.locator("[data-github-browser]");
      await expect(browser).toHaveAttribute("data-github-state", "connected");
      const choices = browser.locator("[data-select-github-repository]");
      await expect(choices).toHaveCount(50);
      const afterPicker = await githubGitCounters();
      expect(afterPicker.appRefresh).toBe(beforePicker.appRefresh + 1);
      await expect(browser.getByRole("button", { name: /synthetic-user\/repository-50/ })).toBeDisabled();
      await browser.getByRole("searchbox", { name: "Search GitHub or paste a Git URL", exact: true }).fill("repository-51");
      await expect(choices).toHaveCount(1);
      await expect(choices.first()).toContainText("synthetic-user/repository-51");
      await browser.getByRole("searchbox", { name: "Search GitHub or paste a Git URL", exact: true }).clear();
      await expect(choices).toHaveCount(50);
      await browser.locator("[data-github-scroll]").evaluate((el) => { el.scrollTop = el.scrollHeight; });
      await expect(choices).toHaveCount(51);
      await browser.getByRole("button", { name: /synthetic-user\/repository-01/ }).click();
      await expect(page.locator("[data-sandbox-repository-picker]")).toBeHidden();
      const source = page.locator("[data-repository-row]").first();
      await expect(source.getByRole("textbox", { name: "Repository URL", exact: true }))
        .toHaveValue("https://github.com/synthetic-user/repository-01.git");
      await expect(source.getByRole("textbox", { name: "Branch", exact: true })).toHaveValue("main");
      await expect(source.getByRole("textbox", { name: "Mount path", exact: true })).toHaveValue("repository-01");
      // Selecting the repository is the authorization: a private checkout runs
      // through the account's GitHub connection with no profile selected.
      await expect(page.locator('[name="credential_profile"]')).toHaveValue("");
      await source.getByRole("textbox", { name: "Branch", exact: true }).fill("my-working-branch");
      // Added once: reopening the picker shows it disabled, and nothing is duplicated.
      await page.getByRole("button", { name: "Add repository", exact: true }).click();
      await expect(browser.getByRole("button", { name: /synthetic-user\/repository-01/ })).toBeDisabled();
      await page.keyboard.press("Escape");
      await expect(page.locator("[data-repository-row]")).toHaveCount(1);
      await expect(source.getByRole("textbox", { name: "Branch", exact: true })).toHaveValue("my-working-branch");
      await expect(page.getByRole("textbox", { name: "Name", exact: true })).toHaveValue(githubCheckoutName);
      rendered = await page.locator("body").textContent();
      expect(rendered?.includes("gho_")).toBe(false);
      expect(rendered?.includes("ghu_")).toBe(false);
      expect(rendered?.includes("oauth_token")).toBe(false);

      await source.getByRole("textbox", { name: "Branch", exact: true }).fill("main");
      await openSandboxSection(page, "Runtime image");
      await page.locator("#environment-image").fill(githubCheckoutImage);
      await returnToSandboxOverview(page);
      await openSandboxSection(page, "Runtime commands");
      await page.getByRole("textbox", { name: "Install command" }).fill(githubCheckoutInstall);
      await expect(page.getByRole("textbox", { name: "Install command" })).toHaveValue(githubCheckoutInstall);
      await returnToSandboxOverview(page);
      await openSandboxSection(page, "Resources");
      await page.getByLabel("Delete after").fill("3600s");
      await returnToSandboxOverview(page);
      const before = await githubGitCounters();
      expect(setupDispatches).toEqual([]);
      page.off("request", observeSetup);
      await page.getByRole("button", { name: "Create Sandbox", exact: true }).click();
      await expect(page).toHaveURL(new RegExp(`^${ssrUrl}/${slug}/[0-9a-f-]{36}/\\?message=environment-created$`));
      await verifyGithubCheckout(page, orgId, before);
      // #4280: a clone over 256 MiB and a push over 4 MiB, streamed.
      test.setTimeout(test.info().timeout + 600_000);
      await verifyGithubLargeTransfers(page, orgId);
      await destroyGithubCheckout(page, orgId);

      // #2712: a reconnect whose installations still have the grant from
      // before Codewire asked for write access saves the connection, then
      // sends the person straight to the first installation's GitHub settings
      // page to accept (the helper answers it on-cluster, never following it).
      const reconnectWith = async (code: string) => {
        await page.goto("/settings/credentials/");
        row = credentialRows.filter({ hasText: name });
        await row.locator("details.cw-menu > summary").click();
        await row.getByRole("button", { name: "Reconnect", exact: true }).click();
        await page.locator("dialog[open]").getByRole("checkbox").check();
        await completeGithubAppConnection(page, code);
      };
      await reconnectWith("kind-synthetic-code-limited");
      // The helper requires the page to be exactly the callback's Location.
      await expect(page).toHaveURL("https://github.com/settings/installations/41");
      // Nothing is carried in a cookie: the page checks live when they return.
      expect((await page.context().cookies()).map((cookie) => cookie.name))
        .not.toContain("codewire_github_accept");
      const permissions = page.getByRole("region", { name: "GitHub permissions", exact: true });
      // The page's placeholder for the notice, gone once the fragment has
      // answered: an absence is only read after that.
      const placeholder = page.locator('[hx-get$="/github-permissions"]');
      // A page load another site starts never asks for the notice, so a link
      // elsewhere cannot make the dashboard call GitHub or renew a token: the
      // page carries no placeholder for it.
      await Promise.all([
        page.waitForURL(`${ssrUrl}/settings/credentials/`),
        page.evaluate((target) => { window.location.assign(target); }, `${ssrUrl}/settings/credentials/`),
      ]);
      await expect(credentialRows.filter({ hasText: name })).toHaveCount(1);
      await expect(placeholder).toHaveCount(0);
      await expect(permissions).toHaveCount(0);
      // Back on Codewire by the person's own navigation (or a Setup URL
      // return when the App has one), the page loads first and the notice
      // fills in after it (#5206), naming both.
      await page.goto("/settings/credentials/?installation_id=41&setup_action=update");
      await expect(page.getByRole("status")).toHaveText("GitHub permissions updated.");
      const waiting = "GitHub is waiting for you to accept Codewire's updated permissions on";
      await expect(permissions).toContainText(`${waiting} synthetic-user.`);
      await expect(permissions).toContainText(`${waiting} synthetic-works.`);
      const review = permissions.getByRole("link", { name: "Review on GitHub", exact: true });
      await expect(review).toHaveCount(2);
      await expect(review.nth(0)).toHaveAttribute("href", "https://github.com/settings/installations/41");
      await expect(review.nth(1))
        .toHaveAttribute("href", "https://github.com/organizations/synthetic-works/settings/installations/42");
      await expect(credentialRows.filter({ hasText: name })).toHaveCount(1);
      // It lasts: a visit inside the check window shows the person's last
      // answer, and a later one asks again, while GitHub holds the earlier grant.
      await page.goto("/settings/credentials/");
      await expect(permissions).toContainText(`${waiting} synthetic-user.`);
      // Once GitHub reports the full grant for the connection, it is gone.
      // The synthetic provider models the accepted grant as a login whose
      // installation lists it; reconnecting stores that connection.
      await reconnectWith("kind-synthetic-code-one");
      await expect(page).toHaveURL(/\/settings\/credentials\/\?(?:.*&)?message=github-app-connected$/);
      await page.goto("/settings/credentials/");
      await expect(credentialRows.filter({ hasText: name })).toHaveCount(1);
      await expect(placeholder).toHaveCount(0);
      await expect(permissions).toHaveCount(0);
      // A GitHub error during the live check shows nothing and never blocks
      // the page: this login's listing answers its connect, then fails.
      await reconnectWith("kind-synthetic-code-unreliable");
      await expect(page).toHaveURL("https://github.com/settings/installations/41");
      await page.goto("/settings/credentials/");
      await expect(credentialRows.filter({ hasText: name })).toHaveCount(1);
      await expect(placeholder).toHaveCount(0);
      await expect(permissions).toHaveCount(0);

      // Disconnect revokes the connection, which asks GitHub to revoke its
      // access token, then deletes it (#4717), and leaves every profile as it
      // was: profiles show GitHub as missing, Create cannot browse.
      await page.goto("/settings/credentials/");
      row = credentialRows.filter({ hasText: name });
      await row.locator("details.cw-menu > summary").click();
      await row.getByRole("button", { name: "Disconnect GitHub", exact: true }).click();
      await page.getByRole("dialog", { name: "Disconnect GitHub?", exact: true })
        .getByRole("button", { name: "Disconnect GitHub", exact: true }).click();
      await expect(page).toHaveURL(/\/settings\/credentials\/\?(?:.*&)?message=github-disconnected(?:-confirmed)?(?:&|$)/);
      await expect(page.locator(".cw-alert--success")).toContainText("https://github.com/settings/installations");
      await expect(credentialRows.filter({ hasText: name })).toHaveCount(0);
      expect(await githubConnectionMetadata(owner)).toEqual([]);
      profileRow = page.locator(".cw-profile-row", { hasText: profileName });
      await expect(profileRow).toContainText("GitHub: missing");
      expect(await profileCurrentRevision(profileId)).toBe(1);
      await page.goto(`/${slug}/new/`);
      await selectStartFrom(page, "repositories");
      await page.getByRole("button", { name: "Add repository", exact: true }).click();
      await expect(page.locator("[data-github-browser]")).toHaveAttribute("data-github-state", "not-configured");
      await expect(page.locator("[data-github-browser]").getByRole("link", { name: "Connect GitHub", exact: true })).toBeVisible();

      // Reconnect restores GitHub for every profile without a new revision.
      await page.goto("/settings/credentials/");
      await openGithubConnection(page);
      await completeGithubAppConnection(page, "kind-synthetic-code-one");
      await expect(page).toHaveURL(/message=github-app-connected/);
      expect(await githubConnectionMetadata(owner)).toHaveLength(1);
      profileRow = page.locator(".cw-profile-row", { hasText: profileName });
      await expect(profileRow).toContainText(`GitHub: @${name}`);
      expect(await profileCurrentRevision(profileId)).toBe(1);
    } catch (error) {
      primaryFailure = error;
      throw error;
    } finally {
      // Allow bounded normal teardown even when creation/verification timed out.
      test.setTimeout(test.info().timeout + 150_000);
      try {
        // Never remove ownership records unless normal destruction or absence
        // is proved. Playwright owns this test's isolated browser context and
        // closes it itself, including after a timeout.
        if (orgId) await destroyGithubCheckout(page, orgId);
        const cleanupFailures: unknown[] = [];
        for (const cleanup of [() => cleanupTestOrg(slug), () => cleanupUser(email)]) {
          try { await cleanup(); } catch (error) { cleanupFailures.push(error); }
        }
        if (cleanupFailures.length) {
          throw new AggregateError(cleanupFailures, "GitHub fixture cleanup failed", { cause: cleanupFailures[0] });
        }
      } catch (error) {
        if (primaryFailure !== undefined) {
          // Playwright serializes Error.cause, but not AggregateError.errors.
          throw new AggregateError([primaryFailure, error], "GitHub journey and cleanup failed", { cause: primaryFailure });
        }
        throw error;
      }
    }
  });
});
