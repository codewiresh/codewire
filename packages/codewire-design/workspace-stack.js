// Kept-alive SPA workspace stack for instant (0ms) cross-sandbox switching
// on Sandbox workspace pages (#8001).
//
// Keeps up to 6 recently visited `.cw-workspace` panes mounted inside `.cw-app`
// in LRU order. Inactive panes are hidden via `hidden` with their element IDs
// stashed into `data-cw-stashed-id` so canonical IDs (`#sandbox-ports`,
// `#sandbox-details-card`, etc.) always resolve uniquely to the active pane
// while live xterm.js canvases and WebSockets stay connected.
//
// Evicted panes, deleted hidden sandboxes, auth failures (401/403), and
// sign-out cleanly dispose all xterm instances, WebSockets, EventSources,
// observers, timers, and DOM nodes.
(() => {
  "use strict";

  const app = document.querySelector("[data-dashboard-app]");
  const initialWorkspace = document.querySelector(".cw-main.cw-workspace[data-sandbox-environment-id]");
  if (
    !document.body?.hasAttribute("data-durable-terminal-page")
    || !app
    || !(initialWorkspace instanceof HTMLElement)
    || typeof window.fetch !== "function"
    || typeof window.DOMParser !== "function"
  ) {
    return;
  }

  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const SANDBOX_PATH_RE = /^\/([a-z0-9]+(?:-[a-z0-9]+)*)\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/?$/i;
  const ALLOWED_QUERY_PARAMS = new Set(["open", "list_search", "list_state"]);
  const DEFAULT_MAX_PANES = 6;
  const MAX_HTML_BYTES = 512 * 1024;

  const currentActor = (root = document) =>
    (root.querySelector("[data-account-id]")?.getAttribute("data-account-id") || "").trim();

  const railSlugOf = (root = document) =>
    root.querySelector(".cw-sidebar-slot [data-rail-slug]")?.getAttribute("data-rail-slug")
    || root.querySelector("[data-durable-terminal]")?.dataset.terminalOrgSlug
    || "";

  const normalizePathname = (pathname) => (pathname.endsWith("/") ? pathname : `${pathname}/`);

  const initialEnvId = (initialWorkspace.dataset.sandboxEnvironmentId || "").trim().toLowerCase();
  const initialSlug = railSlugOf(document);
  const initialActor = currentActor(document);
  const initialWsOrigin = document.body.dataset.terminalWebsocketOrigin || "";
  if (!UUID_RE.test(initialEnvId) || !initialSlug) return;

  const maxPanes = () => {
    const raw = Number.parseInt(document.body.dataset.workspaceStackLimit || "", 10);
    if (Number.isFinite(raw) && raw >= 2 && raw <= 16) return raw;
    return DEFAULT_MAX_PANES;
  };

  // Map preserves insertion order: oldest first, most-recently-used last.
  const stack = new Map();
  let activeEnvId = initialEnvId;
  let navSequence = 0;
  let activeFetchController = null;

  const parseUrl = (href) => {
    try {
      return new URL(href, window.location.href);
    } catch {
      return null;
    }
  };

  const isAuthRedirectUrl = (rawUrl) => {
    const parsed = parseUrl(rawUrl || "");
    if (!parsed) return false;
    return parsed.pathname === "/login"
      || parsed.pathname.startsWith("/login/")
      || parsed.pathname === "/2fa"
      || parsed.pathname.startsWith("/2fa/");
  };

  const parseSandboxUrl = (href) => {
    const url = parseUrl(href);
    if (!url || url.origin !== window.location.origin) return null;
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    const match = SANDBOX_PATH_RE.exec(url.pathname);
    if (!match) return null;
    const slug = match[1];
    const envId = match[2].toLowerCase();
    if (slug !== initialSlug) return null;
    for (const key of url.searchParams.keys()) {
      if (!ALLOWED_QUERY_PARAMS.has(key)) return null;
    }
    return { url, slug, envId, openSpec: url.searchParams.get("open") || null };
  };

  const cleanDisplayUrl = (url) => {
    const next = new URL(url.href);
    next.searchParams.delete("open");
    return `${normalizePathname(next.pathname)}${next.search}${next.hash}`;
  };

  const closeTopLayerControls = (workspaceEl) => {
    for (const dialog of workspaceEl.querySelectorAll("dialog[open]")) {
      if (dialog instanceof HTMLDialogElement) dialog.close();
    }
    for (const popover of workspaceEl.querySelectorAll("[popover]")) {
      try {
        if (popover.matches(":popover-open") && typeof popover.hidePopover === "function") {
          popover.hidePopover();
        }
      } catch { /* Ignore browsers without popover API. */ }
    }
    for (const details of workspaceEl.querySelectorAll("details[open]")) {
      details.removeAttribute("open");
    }
  };

  const stashIds = (workspaceEl) => {
    for (const el of workspaceEl.querySelectorAll("[id]")) {
      if (!el.id) continue;
      el.dataset.cwStashedId = el.id;
      el.removeAttribute("id");
    }
  };

  const restoreIds = (workspaceEl) => {
    for (const el of workspaceEl.querySelectorAll("[data-cw-stashed-id]")) {
      const stashed = el.dataset.cwStashedId;
      if (stashed) el.id = stashed;
      delete el.dataset.cwStashedId;
    }
  };

  const attachControllers = (workspaceEl) => {
    const termRoot = workspaceEl.querySelector("[data-durable-terminal]");
    const readinessRoot = workspaceEl.querySelector("[data-terminal-readiness]");
    const metricsRoot = workspaceEl.querySelector('[data-durable-terminal][data-metrics-stream="true"]');
    const terminal = termRoot && globalThis.CodewireDurableTerminal?.mount
      ? globalThis.CodewireDurableTerminal.mount(termRoot)
      : null;
    const readiness = readinessRoot && globalThis.CodewireTerminalReadiness?.mount
      ? globalThis.CodewireTerminalReadiness.mount(readinessRoot)
      : null;
    const metrics = metricsRoot && globalThis.CodewireSandboxMetrics?.mount
      ? globalThis.CodewireSandboxMetrics.mount(metricsRoot)
      : null;
    const setup = globalThis.CodewireSetupProgress?.mount
      ? globalThis.CodewireSetupProgress.mount(workspaceEl)
      : null;
    const resize = [];
    if (globalThis.CodewireSandboxResize?.mount) {
      for (const dlg of workspaceEl.querySelectorAll("dialog[data-resize-account-id]")) {
        const handle = globalThis.CodewireSandboxResize.mount(dlg);
        if (handle) resize.push(handle);
      }
    }
    const desktop = [];
    if (globalThis.CodewireDesktopViewer?.mount) {
      for (const panel of workspaceEl.querySelectorAll("[data-desktop-panel]")) {
        const handle = globalThis.CodewireDesktopViewer.mount(panel);
        if (handle) desktop.push(handle);
      }
    }
    return { terminal, readiness, metrics, setup, resize, desktop };
  };

  const ensureControllers = (entry) => {
    if (!entry.controllers) entry.controllers = attachControllers(entry.element);
    return entry.controllers;
  };

  const deactivatePane = (entry) => {
    if (!entry) return;
    const controllers = ensureControllers(entry);
    closeTopLayerControls(entry.element);
    controllers.metrics?.setActive?.(false);
    stashIds(entry.element);
    entry.element.hidden = true;
  };

  const disposeEntry = (envId, reason = "lru") => {
    const entry = stack.get(envId);
    if (!entry) return;
    const controllers = ensureControllers(entry);
    closeTopLayerControls(entry.element);
    controllers.terminal?.dispose?.(reason);
    controllers.readiness?.dispose?.();
    controllers.metrics?.dispose?.();
    controllers.setup?.dispose?.();
    for (const handle of controllers.resize || []) handle.dispose?.();
    for (const handle of controllers.desktop || []) handle.dispose?.();
    entry.element.remove();
    stack.delete(envId);
    if (activeEnvId === envId) activeEnvId = null;
    document.dispatchEvent(new CustomEvent("codewire:workspace:disposed", {
      detail: { environmentId: envId, reason },
    }));
  };

  const disposeAll = (reason = "reset") => {
    if (activeFetchController) {
      activeFetchController.abort();
      activeFetchController = null;
    }
    for (const envId of [...stack.keys()]) {
      disposeEntry(envId, reason);
    }
  };

  const evictIfNeeded = () => {
    const limit = maxPanes();
    while (stack.size > limit) {
      let victim = null;
      for (const key of stack.keys()) {
        if (key !== activeEnvId) {
          victim = key;
          break;
        }
      }
      if (!victim) break;
      disposeEntry(victim, "lru");
    }
  };

  const activatePane = (
    entry,
    { openSpec = null, sessionDetail = null, pushHistory = true, targetUrl = null } = {},
  ) => {
    if (activeEnvId && activeEnvId !== entry.envId) {
      deactivatePane(stack.get(activeEnvId));
    }
    restoreIds(entry.element);
    entry.element.hidden = false;

    // Refresh LRU order so active pane is most-recently-used.
    stack.delete(entry.envId);
    stack.set(entry.envId, entry);
    activeEnvId = entry.envId;

    const displayHref = targetUrl ? cleanDisplayUrl(targetUrl) : entry.pathname;
    if (pushHistory) {
      try {
        window.history.pushState(
          { cwWorkspaceStack: true, envId: entry.envId, slug: entry.slug },
          "",
          displayHref,
        );
      } catch { /* History push failure is non-fatal. */ }
    }

    if (entry.title) document.title = entry.title;

    const controllers = ensureControllers(entry);
    controllers.metrics?.setActive?.(true);

    const activeSessionDetail = sessionDetail || controllers.terminal?.getActiveSession?.() || null;
    document.dispatchEvent(new CustomEvent("codewire:workspace:switched", {
      detail: {
        environmentId: entry.envId,
        slug: entry.slug,
        pathname: entry.pathname,
        sessionDetail: activeSessionDetail,
      },
    }));

    controllers.terminal?.activate?.(openSpec);
    evictIfNeeded();
  };

  const validateFetchedDocument = (doc, expectedEnvId) => {
    if (!doc.body?.hasAttribute("data-durable-terminal-page")) return null;
    const nextWorkspace = doc.querySelector(".cw-main.cw-workspace[data-sandbox-environment-id]");
    if (!(nextWorkspace instanceof HTMLElement)) return null;
    const nextEnvId = (nextWorkspace.dataset.sandboxEnvironmentId || "").trim().toLowerCase();
    if (!UUID_RE.test(nextEnvId)) return null;
    if (expectedEnvId && nextEnvId !== expectedEnvId) return null;

    // Actor safety: fail closed whenever actor ID is missing or changed.
    const nextActor = currentActor(doc);
    if (initialActor && (!nextActor || nextActor !== initialActor)) {
      disposeAll("auth");
      return null;
    }

    // Org rail consistency: cross-org navigation reloads the sidebar cleanly.
    const nextSlug = railSlugOf(doc);
    if (nextSlug !== initialSlug) return null;

    // CSP connect-src boundary: websocket origin must match the active page's policy.
    const nextWsOrigin = doc.body.dataset.terminalWebsocketOrigin || "";
    if (nextWsOrigin !== initialWsOrigin) return null;

    return {
      envId: nextEnvId,
      slug: nextSlug,
      workspace: nextWorkspace,
      title: doc.title || "",
    };
  };

  const navigate = async (
    href,
    { environmentId = null, openSpec = null, sessionDetail = null, pushHistory = true } = {},
  ) => {
    const parsed = parseSandboxUrl(href);
    if (!parsed) {
      window.location.assign(href);
      return false;
    }
    const targetEnvId = (environmentId || parsed.envId).toLowerCase();
    const effectiveOpen = openSpec ?? parsed.openSpec;

    const seq = ++navSequence;
    if (activeFetchController) {
      activeFetchController.abort();
      activeFetchController = null;
    }

    // Fast path (0ms): sandbox is already mounted in the kept-alive stack.
    const existing = stack.get(targetEnvId);
    if (existing) {
      activatePane(existing, {
        openSpec: effectiveOpen,
        sessionDetail,
        pushHistory,
        targetUrl: parsed.url,
      });
      return true;
    }

    // First-time visit: fetch sandbox HTML and mount into the stack.
    const controller = new AbortController();
    activeFetchController = controller;
    try {
      const response = await window.fetch(parsed.url.href, {
        method: "GET",
        credentials: "same-origin",
        redirect: "follow",
        signal: controller.signal,
        headers: {
          Accept: "text/html",
          "X-Codewire-Workspace-Stack": "1",
        },
      });
      if (seq !== navSequence) return false;
      const finalUrl = response.url || parsed.url.href;
      if (response.status === 401 || response.status === 403 || isAuthRedirectUrl(finalUrl)) {
        disposeAll("auth");
        window.location.assign(finalUrl);
        return false;
      }
      const contentType = (response.headers.get("content-type") || "").toLowerCase();
      if (!response.ok || !contentType.includes("text/html")) {
        window.location.assign(finalUrl);
        return false;
      }
      const html = await response.text();
      if (seq !== navSequence) return false;
      if (!html || html.length > MAX_HTML_BYTES) {
        window.location.assign(finalUrl);
        return false;
      }
      const doc = new DOMParser().parseFromString(html, "text/html");
      const validated = validateFetchedDocument(doc, targetEnvId);
      if (!validated) {
        window.location.assign(finalUrl);
        return false;
      }

      // Deactivate outgoing pane before appending so canonical IDs never collide.
      if (activeEnvId && activeEnvId !== validated.envId) {
        deactivatePane(stack.get(activeEnvId));
      }

      const imported = document.importNode(validated.workspace, true);
      imported.hidden = false;
      app.appendChild(imported);

      // Update URL before booting controllers so durable-terminal.js sees the
      // target URL and clean query state.
      const finalParsed = parseUrl(finalUrl) || parsed.url;
      const displayHref = cleanDisplayUrl(finalParsed);
      if (pushHistory) {
        try {
          window.history.pushState(
            { cwWorkspaceStack: true, envId: validated.envId, slug: validated.slug },
            "",
            displayHref,
          );
        } catch { /* History push failure is non-fatal. */ }
      }
      if (validated.title) document.title = validated.title;

      if (typeof window.htmx?.process === "function") {
        window.htmx.process(imported);
      }
      imported.dispatchEvent(new CustomEvent("htmx:afterSwap", {
        bubbles: true,
        detail: { target: imported, elt: imported },
      }));

      const entry = {
        envId: validated.envId,
        slug: validated.slug,
        element: imported,
        title: validated.title,
        pathname: normalizePathname(finalParsed.pathname),
        controllers: null,
      };
      stack.set(validated.envId, entry);
      activeEnvId = validated.envId;
      const controllers = ensureControllers(entry);

      document.dispatchEvent(new CustomEvent("codewire:workspace:switched", {
        detail: {
          environmentId: entry.envId,
          slug: entry.slug,
          pathname: entry.pathname,
          sessionDetail: sessionDetail || controllers.terminal?.getActiveSession?.() || null,
        },
      }));

      if (effectiveOpen) controllers.terminal?.activate?.(effectiveOpen);
      evictIfNeeded();
      return true;
    } catch (error) {
      if (error?.name === "AbortError") return false;
      window.location.assign(parsed.url.href);
      return false;
    } finally {
      if (activeFetchController === controller) activeFetchController = null;
    }
  };

  // Seed the initial SSR workspace into the LRU stack.
  stack.set(initialEnvId, {
    envId: initialEnvId,
    slug: initialSlug,
    element: initialWorkspace,
    title: document.title || "",
    pathname: normalizePathname(window.location.pathname),
    controllers: null,
  });

  try {
    window.history.replaceState(
      { ...(window.history.state || {}), cwWorkspaceStack: true, envId: initialEnvId, slug: initialSlug },
      "",
      window.location.href,
    );
  } catch { /* History replacement is optional. */ }

  // Browser Back/Forward navigation.
  window.addEventListener("popstate", () => {
    const parsed = parseSandboxUrl(window.location.href);
    if (parsed) {
      void navigate(parsed.url.href, {
        environmentId: parsed.envId,
        openSpec: parsed.openSpec,
        pushHistory: false,
      });
    } else {
      disposeAll("leave");
      window.location.reload();
    }
  });

  // Dispose hidden deleted sandboxes and evict all on 401/403 or sign-out.
  document.addEventListener("codewire:workspace:evict", (event) => {
    const reason = event.detail?.reason || "evict";
    const envId = (event.detail?.environmentId || "").toLowerCase();
    if (reason === "auth") {
      disposeAll("auth");
      return;
    }
    if (envId && envId !== activeEnvId && stack.has(envId)) {
      disposeEntry(envId, reason);
    }
  });

  document.addEventListener("codewire:sandbox-status", (event) => {
    const detail = event.detail;
    const envId = (detail?.environmentId || "").toLowerCase();
    if (!envId || envId === activeEnvId || !stack.has(envId)) return;
    if (detail.state === "destroyed" || detail.deleted === true) {
      disposeEntry(envId, "deleted");
    }
  });

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    const isSignOutForm = form.matches("form#sign-out, form[data-sign-out-current], form[data-sign-out]");
    let isSignOutAction = false;
    try {
      const action = new URL(event.submitter?.getAttribute("formaction") || form.action, window.location.href);
      isSignOutAction = action.origin === window.location.origin && action.pathname === "/settings/_actions/sign-out";
    } catch { /* Ignore invalid form action. */ }
    if (isSignOutForm || isSignOutAction) {
      disposeAll("sign-out");
    }
  }, true);

  globalThis.CodewireWorkspaceStack = {
    canHandleUrl: (href) => Boolean(parseSandboxUrl(href)),
    navigate,
    getMountedIds: () => [...stack.keys()],
    getActiveId: () => activeEnvId,
    evict: (envId, reason = "manual") => disposeEntry(String(envId || "").toLowerCase(), reason),
    disposeAll,
  };
})();
