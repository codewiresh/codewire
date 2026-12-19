// Persistent console app shell router with hover/pointerdown speculative
// prefetch, actor-scoped in-memory SWR fragment cache, and instant Back/Forward
// (#7903).
//
// Only activates on console documents rendered with `<div data-dashboard-app>`
// and `<main class="cw-main">`, and only soft-swaps responses explicitly marked
// `X-Codewire-Shell-Swap: 1` by the server (strict default CSP, same org rail
// context, and no unloaded route scripts). CSP-divergent routes (Billing/Stripe,
// OAuth Settings/Credentials, Terminal/xterm), cross-org switches, redirects,
// and expired sessions always fall back cleanly to native browser navigation.
(() => {
  "use strict";

  const SHELL_META_SELECTOR = 'meta[name="cw-shell-swap"][content="1"]';
  const app = document.querySelector("[data-dashboard-app]");
  const initialActor = (document.querySelector("[data-account-id]")?.getAttribute("data-account-id") || "").trim();
  // Fail closed: only activate on server-approved default-CSP console documents
  // that carry a non-empty authenticated actor ID and do not opt out of history.
  if (
    !app
    || !document.querySelector("main.cw-main")
    || !document.head?.querySelector(SHELL_META_SELECTOR)
    || !initialActor
    || document.querySelector('[hx-history="false"]')
  ) {
    return;
  }
  if (typeof window.fetch !== "function" || typeof window.DOMParser !== "function") return;

  const SHELL_SWAP_HEADER = "x-codewire-shell-swap";
  const HOVER_INTENT_MS = 65;
  const FRESH_TTL_MS = 15_000;
  const SWR_TTL_MS = 5 * 60 * 1000;
  const MAX_CACHE_ENTRIES = 16;
  const MAX_HTML_BYTES = 512 * 1024;
  const BLOCKED_PREFIXES = [
    "/login",
    "/signup",
    "/logout",
    "/docs",
    "/api/",
    "/_events/",
    "/_fragments/",
    "/_actions/",
    "/assets/",
  ];

  // Actor-scoped in-memory LRU cache: `${actor}\0${pathname}${search}` -> entry.
  const cache = new Map();
  const inflight = new Map();
  let navSequence = 0;
  let activeController = null;
  let hoverTimer = null;

  const currentActor = () =>
    (document.querySelector("[data-account-id]")?.getAttribute("data-account-id") || "").trim();

  const currentRailSlug = () =>
    document.querySelector(".cw-sidebar-slot [data-rail-slug]")?.getAttribute("data-rail-slug") || "";

  const canonicalKey = (url) => `${url.pathname}${url.search}`;
  const cacheKey = (url) => `${currentActor()}\0${canonicalKey(url)}`;

  const normalizeAssetPath = (raw) => {
    if (!raw) return "";
    try {
      return new URL(raw, window.location.origin).pathname;
    } catch {
      return "";
    }
  };

  const loadedScriptPaths = () => {
    const paths = new Set();
    for (const script of document.querySelectorAll("script[src]")) {
      const path = normalizeAssetPath(script.getAttribute("src"));
      if (path) paths.add(path);
    }
    return paths;
  };

  const loadedStylesheetPaths = () => {
    const paths = new Set();
    for (const link of document.querySelectorAll('link[rel="stylesheet"][href]')) {
      const path = normalizeAssetPath(link.getAttribute("href"));
      if (path) paths.add(path);
    }
    return paths;
  };

  const parseUrl = (href) => {
    try {
      return new URL(href, window.location.href);
    } catch {
      return null;
    }
  };

  const eligibleLink = (anchor) => {
    if (!(anchor instanceof HTMLAnchorElement)) return null;
    if (anchor.hasAttribute("download") || anchor.hasAttribute("data-shell-hard-nav")) return null;
    if (anchor.target && anchor.target !== "_self") return null;
    if (anchor.rel && /\bexternal\b/i.test(anchor.rel)) return null;
    if (
      anchor.hasAttribute("hx-get")
      || anchor.hasAttribute("hx-post")
      || anchor.hasAttribute("hx-put")
      || anchor.hasAttribute("hx-patch")
      || anchor.hasAttribute("hx-delete")
      || anchor.hasAttribute("hx-boost")
    ) {
      return null;
    }
    const rawHref = anchor.getAttribute("href");
    if (!rawHref || rawHref.startsWith("#")) return null;
    const url = parseUrl(rawHref);
    if (!url || url.origin !== window.location.origin) return null;
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (BLOCKED_PREFIXES.some((prefix) => url.pathname === prefix || url.pathname.startsWith(prefix))) {
      return null;
    }
    // Switching org via `?org=...` changes sidebar context; keep native nav.
    if (url.searchParams.has("org")) {
      const targetOrg = url.searchParams.get("org") || "";
      if (targetOrg && targetOrg !== currentRailSlug()) return null;
    }
    // Same document + hash jump stays native.
    if (url.pathname === window.location.pathname && url.search === window.location.search) {
      return null;
    }
    return url;
  };

  const evictCache = () => {
    cache.clear();
    inflight.clear();
  };

  const markCacheStale = () => {
    for (const entry of cache.values()) {
      entry.stale = true;
    }
  };

  const setCacheEntry = (key, entry) => {
    if (!currentActor()) return;
    cache.delete(key);
    cache.set(key, entry);
    while (cache.size > MAX_CACHE_ENTRIES) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cache.delete(oldest);
    }
  };

  const getCacheEntry = (key) => {
    if (!currentActor()) return null;
    const entry = cache.get(key);
    if (!entry) return null;
    if (Date.now() - entry.fetchedAt > SWR_TTL_MS) {
      cache.delete(key);
      return null;
    }
    // Refresh LRU order.
    cache.delete(key);
    cache.set(key, entry);
    return entry;
  };

  // Seed current page into cache so immediate Back returns in <10ms.
  // Never seed pages that opt out of client history (e.g. one-time keys).
  const seedCurrentPage = () => {
    const main = document.querySelector("main.cw-main");
    if (!main || document.querySelector('[hx-history="false"]')) return;
    const key = cacheKey(new URL(window.location.href));
    if (cache.has(key)) return;
    const html = `<!doctype html>${document.documentElement.outerHTML}`;
    if (html.length <= MAX_HTML_BYTES) {
      setCacheEntry(key, {
        html,
        finalUrl: window.location.href,
        shellSwap: true,
        fetchedAt: Date.now(),
        stale: false,
      });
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

  const fetchDocument = (url, { signal, prefetch = false } = {}) => {
    const key = cacheKey(url);
    const existingInflight = inflight.get(key);
    if (existingInflight && prefetch) return existingInflight;

    const promise = window.fetch(url.href, {
      method: "GET",
      credentials: "same-origin",
      redirect: "follow",
      signal,
      headers: {
        Accept: "text/html",
        "X-Codewire-Shell": "1",
      },
    })
      .then(async (response) => {
        const finalUrl = response.url || url.href;
        const authRejected = response.status === 401
          || response.status === 403
          || isAuthRedirectUrl(finalUrl);
        if (!response.ok) {
          return {
            shellSwap: false,
            finalUrl,
            status: response.status,
            authRejected,
            transientError: response.status >= 500,
          };
        }
        const contentType = (response.headers.get("content-type") || "").toLowerCase();
        const shellSwap = response.headers.get(SHELL_SWAP_HEADER) === "1"
          && contentType.includes("text/html")
          && !authRejected;
        if (!shellSwap) {
          return {
            shellSwap: false,
            finalUrl,
            status: response.status,
            authRejected,
            transientError: false,
          };
        }
        const html = await response.text();
        if (!html || html.length > MAX_HTML_BYTES) {
          return {
            shellSwap: false,
            finalUrl,
            status: response.status,
            authRejected: false,
            transientError: false,
          };
        }
        const entry = {
          html,
          finalUrl,
          shellSwap: true,
          status: response.status,
          authRejected: false,
          transientError: false,
          fetchedAt: Date.now(),
          stale: false,
        };
        setCacheEntry(key, entry);
        return entry;
      })
      .finally(() => {
        if (inflight.get(key) === promise) inflight.delete(key);
      });

    if (prefetch) inflight.set(key, promise);
    return promise;
  };

  const canSoftSwapDocument = (doc) => {
    const nextMain = doc.querySelector("main.cw-main");
    if (!nextMain || doc.querySelector('[hx-history="false"]')) return false;
    if (!doc.head?.querySelector(SHELL_META_SELECTOR)) return false;
    // Actor safety: fail closed whenever actor ID is missing or changed.
    const nextActor = (doc.querySelector("[data-account-id]")?.getAttribute("data-account-id") || "").trim();
    const actor = currentActor();
    if (!actor || !nextActor || actor !== nextActor) {
      evictCache();
      return false;
    }
    // Keep org rail consistent: cross-org navigation reloads the sidebar cleanly.
    const nextSlug = doc.querySelector(".cw-sidebar-slot [data-rail-slug]")?.getAttribute("data-rail-slug") || "";
    const curSlug = currentRailSlug();
    if (nextSlug !== curSlug) return false;

    // Require every script on the target page (except head theme bootstrap) to
    // already be loaded so route-specific modules are never missing.
    const loadedScripts = loadedScriptPaths();
    for (const script of doc.querySelectorAll("head script[src]")) {
      const path = normalizeAssetPath(script.getAttribute("src"));
      if (!path || path.endsWith("/theme-v1.js")) continue;
      if (!loadedScripts.has(path)) return false;
    }
    return true;
  };

  const ensureStylesheets = async (doc) => {
    const loaded = loadedStylesheetPaths();
    const pending = [];
    for (const link of doc.querySelectorAll('head link[rel="stylesheet"][href]')) {
      const href = link.getAttribute("href");
      const path = normalizeAssetPath(href);
      if (!href || !path || loaded.has(path)) continue;
      loaded.add(path);
      const clone = document.createElement("link");
      clone.rel = "stylesheet";
      clone.href = href;
      const integrity = link.getAttribute("integrity");
      if (integrity) clone.integrity = integrity;
      pending.push(new Promise((resolve) => {
        clone.addEventListener("load", () => resolve(), { once: true });
        clone.addEventListener("error", () => resolve(), { once: true });
      }));
      document.head.appendChild(clone);
    }
    if (pending.length) await Promise.all(pending);
  };

  const syncSidebarActiveLinks = (pathname) => {
    for (const link of document.querySelectorAll(".cw-sidebar-slot a[href], .cw-mobile-drawer a[href]")) {
      const url = parseUrl(link.getAttribute("href") || "");
      if (!url || url.origin !== window.location.origin) continue;
      if (url.pathname === pathname && !url.search) {
        link.setAttribute("aria-current", "page");
      } else if (link.getAttribute("aria-current") === "page") {
        link.removeAttribute("aria-current");
      }
    }
  };

  const prefersReducedMotion = () =>
    Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches);

  const applySwap = async (
    entry,
    targetUrl,
    { pushHistory = true, restoreScrollY = null, morphInPlace = false } = {},
  ) => {
    const doc = new DOMParser().parseFromString(entry.html, "text/html");
    if (!canSoftSwapDocument(doc)) return false;

    await ensureStylesheets(doc);

    const currentMain = document.querySelector("main.cw-main");
    const nextMain = doc.querySelector("main.cw-main");
    if (!currentMain || !nextMain) return false;

    if (pushHistory) {
      try {
        window.history.replaceState(
          { ...(window.history.state || {}), cwScrollY: window.scrollY },
          "",
          window.location.href,
        );
        window.history.pushState({ cwShell: true, cwScrollY: 0 }, "", entry.finalUrl || targetUrl.href);
      } catch {
        return false;
      }
    }

    const finalUrl = parseUrl(entry.finalUrl || targetUrl.href) || targetUrl;
    const imported = document.importNode(nextMain, true);
    let committed = false;
    const commitSwap = () => {
      if (committed) return;
      committed = true;

      let activeMain;
      if (morphInPlace && typeof window.__codewireMorph?.morphElement === "function") {
        activeMain = window.__codewireMorph.morphElement(currentMain, imported);
      } else {
        currentMain.replaceWith(imported);
        activeMain = imported;
      }

      if (doc.title) document.title = doc.title;
      const nextRoute = doc.body?.dataset?.route;
      if (typeof nextRoute === "string") document.body.dataset.route = nextRoute;
      if (!morphInPlace) app.dataset.mobileOpen = "false";

      syncSidebarActiveLinks(finalUrl.pathname);

      if (typeof window.htmx?.process === "function") {
        window.htmx.process(activeMain);
      }
      // Notify dashboard.js's htmx:afterSwap enhancers for the updated <main>.
      activeMain.dispatchEvent(new CustomEvent("htmx:afterSwap", {
        bubbles: true,
        detail: { target: activeMain, elt: activeMain },
      }));

      if (!morphInPlace) {
        if (typeof restoreScrollY === "number") {
          window.scrollTo(0, restoreScrollY);
        } else if (finalUrl.hash) {
          const hashTarget = document.getElementById(finalUrl.hash.slice(1));
          if (hashTarget) hashTarget.scrollIntoView();
          else window.scrollTo(0, 0);
        } else {
          window.scrollTo(0, 0);
        }
      }
    };

    const shouldTransition = !morphInPlace
      && document.visibilityState === "visible"
      && !prefersReducedMotion()
      && typeof document.startViewTransition === "function";

    if (shouldTransition) {
      try {
        const transition = document.startViewTransition(commitSwap);
        await transition.updateCallbackDone;
      } catch {
        commitSwap();
      }
    } else {
      commitSwap();
    }

    document.dispatchEvent(new CustomEvent("codewire:shell-navigated", {
      detail: { url: finalUrl.href, pathname: finalUrl.pathname, morphed: morphInPlace },
    }));
    return true;
  };

  const revalidateInBackground = (url, expectedSeq) => {
    fetchDocument(url, { prefetch: true })
      .then(async (fresh) => {
        if (expectedSeq !== navSequence) return;
        const currentUrl = new URL(window.location.href);
        if (canonicalKey(currentUrl) !== canonicalKey(url)) return;
        if (!fresh?.shellSwap) {
          evictCache();
          if (fresh?.authRejected || !fresh?.transientError) {
            window.location.assign(fresh?.finalUrl || url.href);
          }
          return;
        }
        const swapped = await applySwap(fresh, url, {
          pushHistory: false,
          restoreScrollY: window.scrollY,
          morphInPlace: true,
        });
        if (!swapped) {
          evictCache();
          window.location.assign(fresh.finalUrl || url.href);
        }
      })
      .catch(() => { /* Transient network error during background revalidation is non-fatal. */ });
  };

  const navigate = async (url, { pushHistory = true, restoreScrollY = null } = {}) => {
    const seq = ++navSequence;
    if (activeController) activeController.abort();
    activeController = new AbortController();

    const key = cacheKey(url);
    const cached = getCacheEntry(key);
    if (cached?.shellSwap) {
      const swapped = await applySwap(cached, url, { pushHistory, restoreScrollY });
      if (swapped) {
        const isStale = cached.stale || (Date.now() - cached.fetchedAt > FRESH_TTL_MS);
        if (isStale) revalidateInBackground(url, seq);
        return;
      }
      window.location.assign(url.href);
      return;
    }

    try {
      const pending = inflight.get(key);
      const entry = pending
        ? await pending
        : await fetchDocument(url, { signal: activeController.signal });
      if (seq !== navSequence) return;
      if (entry?.shellSwap) {
        const swapped = await applySwap(entry, url, { pushHistory, restoreScrollY });
        if (swapped) return;
      }
    } catch (error) {
      if (error?.name === "AbortError") return;
    }
    window.location.assign(url.href);
  };

  const maybePrefetch = (anchor) => {
    if (navigator.connection?.saveData) return;
    const url = eligibleLink(anchor);
    if (!url) return;
    const key = cacheKey(url);
    const cached = getCacheEntry(key);
    if (cached && !cached.stale && Date.now() - cached.fetchedAt <= FRESH_TTL_MS) return;
    if (inflight.has(key)) return;
    fetchDocument(url, { prefetch: true }).catch(() => { /* Prefetch is best-effort. */ });
  };

  // Seed initial page so immediate Back works from in-memory SWR cache.
  seedCurrentPage();

  // Click interception for eligible internal console links.
  document.addEventListener("click", (event) => {
    if (event.defaultPrevented || event.button !== 0) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const target = event.target instanceof Element ? event.target : null;
    const anchor = target?.closest("a[href]");
    const url = eligibleLink(anchor);
    if (!url) return;
    event.preventDefault();
    void navigate(url, { pushHistory: true });
  });

  // Hover intent (65ms), pointerdown, and keyboard focus prefetching.
  document.addEventListener("pointerover", (event) => {
    if (event.pointerType !== "mouse" || !(event.target instanceof Element)) return;
    const anchor = event.target.closest("a[href]");
    if (!anchor) return;
    window.clearTimeout(hoverTimer);
    hoverTimer = window.setTimeout(() => maybePrefetch(anchor), HOVER_INTENT_MS);
  }, { passive: true });

  document.addEventListener("pointerout", (event) => {
    if (event.pointerType !== "mouse" || !(event.target instanceof Element)) return;
    if (event.target.closest("a[href]")) window.clearTimeout(hoverTimer);
  }, { passive: true });

  document.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || !(event.target instanceof Element)) return;
    const anchor = event.target.closest("a[href]");
    if (anchor) maybePrefetch(anchor);
  }, { passive: true });

  document.addEventListener("focusin", (event) => {
    const anchor = event.target instanceof Element ? event.target.closest("a[href]") : null;
    if (anchor) maybePrefetch(anchor);
  }, { passive: true });

  // Instant Back/Forward from actor-scoped SWR cache.
  window.addEventListener("popstate", (event) => {
    const url = parseUrl(window.location.href);
    if (!url) return;
    const restoreScrollY = typeof event.state?.cwScrollY === "number" ? event.state.cwScrollY : 0;
    void navigate(url, { pushHistory: false, restoreScrollY });
  });

  // Cache invalidation on mutations, sign-out, and SSE live updates.
  document.addEventListener("submit", (event) => {
    if (!(event.target instanceof HTMLFormElement)) return;
    const method = (event.target.getAttribute("method") || "get").toLowerCase();
    if (method !== "get" || event.target.matches("form#sign-out, form[data-sign-out-current], form[data-sign-out]")) {
      evictCache();
    }
  }, true);

  for (const kind of ["sandbox", "resize", "credit", "audit", "network_policy", "mesh_message", "resync"]) {
    document.body.addEventListener(`codewire:live:${kind}`, markCacheStale);
  }
})();
