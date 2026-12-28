// The page's one live stream (#4762; private-docs designs/live-updates.md
// §2.4, §3a). It relays /_events/live as DOM events on <body>:
// codewire:live:sandbox, :resize, :credit, :audit, :session and :network_policy
// carry ids in `detail` ({organization, environment}); codewire:live:resync
// means "refresh everything shown". Regions subscribe and re-fetch through
// routes that re-authorize; this script never fetches page content itself.
//
// The stream is closed while the tab is hidden, and showing the tab opens it
// again; orchestration's first event is always resync, so the page catches up
// once. A resync from the stream waits a random moment of up to a second, so
// the pages a restart or a listener gap resyncs together don't all re-fetch at
// the same instant. When the stream answers busy, or keeps failing, the page falls back
// to a resync on focus and on show, and once a minute while visible: the one
// timer for server state the live-state rule allows.
(() => {
  if (typeof window.EventSource !== "function") return;
  const KINDS = ["sandbox", "resize", "credit", "audit", "session", "network_policy", "mesh_message", "resync"];
  const FALLBACK_MS = 60_000;
  // Minimum wait before retrying SSE after entering fallback on an explicit
  // demand or visibility return, so a 401/403 refusal never tight-loops.
  const RECOVER_COOLDOWN_MS = 5_000;
  const ENSURE_COOLDOWN_MS = 2_000;
  // EventSource retries a dropped stream by itself; this many failures in a
  // row without an event means it isn't coming back soon.
  const MAX_FAILURES = 3;
  const RESYNC_SPREAD_MS = 1_000;
  // Orchestration always emits an initial `resync` frame as soon as a stream
  // connects. When a freshly SSR'd document opens its very first stream within
  // this window, treat that first frame as the stream-ready handshake instead
  // of triggering a duplicate storm of fragment refetches; emit `connected` so
  // transitional views (such as in-flight Sandbox setup/retry) can still close
  // the SSR-to-SSE race window. Reconnects, tab returns, bfcache restores, and
  // mid-stream resyncs still emit `resync`.
  const INITIAL_HANDSHAKE_FRESH_MS = 5_000;

  let source = null;
  let failures = 0;
  let fallback = null;
  let fallbackAt = 0;
  let ensureTimer = null;
  let resyncPending = false;
  let initialHandshakePending = true;

  const emit = (kind, detail) => {
    document.body.dispatchEvent(new CustomEvent(`codewire:live:${kind}`, { detail }));
  };

  // Resyncs that arrive while one waits are one resync.
  const resyncSoon = () => {
    if (resyncPending) return;
    resyncPending = true;
    window.setTimeout(() => {
      resyncPending = false;
      emit("resync", {});
    }, Math.random() * RESYNC_SPREAD_MS);
  };

  const clearEnsureTimer = () => {
    if (ensureTimer === null) return;
    window.clearTimeout(ensureTimer);
    ensureTimer = null;
  };

  const stopFallback = () => {
    clearEnsureTimer();
    if (!fallback) return;
    window.clearInterval(fallback);
    fallback = null;
  };

  const recover = () => {
    if (document.visibilityState !== "visible") return;
    stopFallback();
    failures = 0;
    open();
  };

  const startFallback = () => {
    if (fallback) return;
    close();
    fallbackAt = Date.now();
    // Periodically retry opening the SSE stream while visible so a transient
    // 503 during a deploy or a temporary `busy` limit never kills live updates
    // for the rest of the tab's lifetime (#7075).
    fallback = window.setInterval(() => {
      if (document.visibilityState === "visible") recover();
    }, FALLBACK_MS);
    emit("resync", {});
  };

  const close = () => {
    initialHandshakePending = false;
    clearEnsureTimer();
    source?.close();
    source = null;
  };

  const open = () => {
    if (source || fallback || document.visibilityState !== "visible") return;
    source = new EventSource("/_events/live");
    for (const kind of KINDS) {
      source.addEventListener(kind, (event) => {
        failures = 0;
        let detail = {};
        try {
          detail = JSON.parse(event.data || "{}");
        } catch {
          return;
        }
        if (kind === "resync") {
          if (initialHandshakePending) {
            initialHandshakePending = false;
            if (typeof performance === "undefined" || performance.now() < INITIAL_HANDSHAKE_FRESH_MS) {
              emit("connected", {});
              return;
            }
          }
          resyncSoon();
        } else {
          initialHandshakePending = false;
          emit(kind, detail);
        }
      });
    }
    source.addEventListener("busy", startFallback);
    source.addEventListener("error", () => {
      // A refusal (401, 403) or transient non-200 (503 during rollout) closes
      // the source; fall back to resync and retry SSE on cooldown.
      failures += 1;
      if (source?.readyState === EventSource.CLOSED || failures >= MAX_FAILURES) startFallback();
    });
  };

  document.body.addEventListener("codewire:live:ensure", () => {
    if (document.visibilityState !== "visible") return;
    if (fallback) {
      const remaining = ENSURE_COOLDOWN_MS - (Date.now() - fallbackAt);
      if (remaining <= 0) recover();
      else if (ensureTimer === null) {
        ensureTimer = window.setTimeout(() => {
          ensureTimer = null;
          if (fallback && document.visibilityState === "visible") recover();
        }, remaining);
      }
      return;
    }
    if (source?.readyState === EventSource.CLOSED) close();
    if (!source) open();
  });

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      if (fallback) {
        if (Date.now() - fallbackAt >= RECOVER_COOLDOWN_MS) recover();
        else emit("resync", {});
      } else open();
    } else {
      close();
    }
  });
  window.addEventListener("focus", () => {
    if (fallback) {
      if (Date.now() - fallbackAt >= RECOVER_COOLDOWN_MS) recover();
      else emit("resync", {});
    }
  });
  // A page restored from the back-forward cache reopens its stream, and the
  // stream's first resync brings it up to date.
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
      initialHandshakePending = false;
      if (fallback && Date.now() - fallbackAt >= RECOVER_COOLDOWN_MS) recover();
      else open();
    }
  });
  window.addEventListener("pagehide", close);
  open();
})();
