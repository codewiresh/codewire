(() => {
  "use strict";

  // The Desktop panel (docs/dev/SANDBOX-DESKTOP.md, "The dashboard viewer"):
  // Start, Stop and the vendored noVNC viewer on orchestration's desktop
  // stream. It reads the desktop's state when the page loads, after its own
  // Start and Stop, and after a stream closes; it polls nothing. The
  // clipboard moves only on the two buttons.
  const protocol = "codewire.desktop-stream.v1";
  const drainRetryMs = 2000;
  // The extended clipboard's Notify and Provide actions (noVNC core/rfb.js).
  const clipboardNotify = 1 << 27;
  const clipboardProvide = 1 << 28;
  const messages = {
    loading: "Checking the desktop…",
    unavailable: "This Sandbox's image has no desktop. Create the Sandbox again to use one.",
    stopped: "The desktop is not running.",
    starting: "Starting the desktop…",
    stopping: "Stopping the desktop…",
    connecting: "Connecting to the desktop…",
    connected: "",
    lost: "The connection to the desktop was lost.",
    ended: "The desktop ended.",
    refused: "The desktop could not start. Check that the Sandbox is running.",
    unknown: "The desktop's state is unknown. Reload this page to check it.",
    sandbox: "Start the Sandbox to use its desktop.",
    noClipboard: "This browser did not allow the clipboard.",
    copied: "Copied from the desktop.",
    pasted: "Pasted to the desktop.",
  };

  const mountedDesktop = new WeakMap();

  function boot(panel) {
    if (mountedDesktop.has(panel)) return mountedDesktop.get(panel);
    const disposeController = new AbortController();
    const { signal: mountSignal } = disposeController;
    const document = panel.ownerDocument;
    const body = document.body;
    const workspace = panel.closest(".cw-workspace") || document;
    const slug = panel.dataset.desktopOrgSlug;
    const orgId = panel.dataset.desktopOrgId;
    const environmentId = panel.dataset.desktopEnvironmentId;
    const csrf = workspace.querySelector('input[name="_csrf"]')?.value || "";
    const status = panel.querySelector("[data-desktop-status]");
    const note = panel.querySelector("[data-desktop-note]");
    const screen = panel.querySelector("[data-desktop-screen]");
    const buttons = {
      start: panel.querySelector("[data-desktop-start]"),
      stop: panel.querySelector("[data-desktop-stop]"),
      reconnect: panel.querySelector("[data-desktop-reconnect]"),
      resize: panel.querySelector("[data-desktop-resize]"),
      fullscreen: panel.querySelector("[data-desktop-fullscreen]"),
      paste: panel.querySelector("[data-desktop-paste]"),
      copy: panel.querySelector("[data-desktop-copy]"),
      release: panel.querySelector("[data-desktop-release]"),
    };
    let accountId = "";
    let password = "";
    let rfb = null;
    let desktopText = "";
    let resizeSession = false;
    let busy = false;
    let retry = null;

    const base = `/${encodeURIComponent(slug)}/${encodeURIComponent(environmentId)}`;
    const visible = () => !panel.hidden && document.visibilityState === "visible";
    // As the page rendered it, then as the Sandbox's readiness reports it.
    // A suspended Sandbox counts as not running for the viewer so it never
    // calls the daemon and wakes the VM (#6945).
    let sandboxRunning = panel.dataset.desktopSandboxRunning === "true"
      && panel.dataset.desktopSandboxSuspended !== "true";

    function enable() {
      for (const button of [buttons.start, buttons.stop, buttons.reconnect]) button.disabled = busy;
      buttons.copy.disabled = busy || desktopText === "";
    }

    let currentState = "loading";
    function show(state, text = messages[state] ?? "") {
      currentState = state;
      panel.dataset.desktopState = state;
      status.textContent = text;
      status.hidden = text === "";
      const connected = state === "connected";
      buttons.start.hidden = !["stopped", "ended"].includes(state);
      buttons.stop.hidden = !["connecting", "connected", "lost"].includes(state);
      buttons.reconnect.hidden = state !== "lost";
      buttons.paste.hidden = !connected;
      buttons.copy.hidden = !connected;
      buttons.release.hidden = !connected;
      if (buttons.resize) buttons.resize.hidden = !connected;
      if (buttons.fullscreen) buttons.fullscreen.hidden = !connected || typeof panel.requestFullscreen !== "function";
      screen.hidden = !["connecting", "connected"].includes(state);
      enable();
      document.dispatchEvent(new CustomEvent("codewire:desktop-state", { detail: { environmentId, state } }));
    }

    function say(text) {
      note.textContent = text;
      note.hidden = text === "";
    }

    async function call(path, method) {
      const init = { method, credentials: "same-origin", headers: { Accept: "application/json" } };
      if (method === "POST") {
        init.headers["Content-Type"] = "application/x-www-form-urlencoded";
        init.body = new URLSearchParams({ _csrf: csrf, account_id: accountId }).toString();
      }
      const response = await fetch(`${base}${path}`, init);
      const value = await response.json().catch(() => ({}));
      if (!response.ok) throw Object.assign(new Error(value.error || "desktop-unavailable"), { code: value.error });
      if (typeof value.accountId !== "string" || typeof value.state !== "string") throw new Error("desktop-unavailable");
      return value;
    }

    // What an answer from the desktop service means for the panel.
    function apply(value) {
      accountId = value.accountId;
      // An answer that arrives after the Sandbox stopped is not shown over it.
      if (!sandboxRunning) {
        password = "";
        return show("sandbox");
      }
      password = value.state === "running" && typeof value.password === "string" ? value.password : "";
      if (value.state === "running") {
        if (visible()) connect();
        else show("connecting", "");
      } else {
        disconnect();
        show(value.state);
      }
    }

    async function read() {
      if (!sandboxRunning) return show("sandbox");
      try {
        apply(await call("/_fragments/desktop", "GET"));
      } catch {
        show("unknown");
      }
    }

    async function act(path, pending) {
      busy = true;
      show(pending);
      try {
        apply(await call(path, "POST"));
      } catch (error) {
        show(error.code === "desktop-refused" ? "refused" : "unknown");
      } finally {
        busy = false;
        enable();
      }
    }

    const NOVNC_ASSET_RE = /^\/assets\/codewire\/novnc-[0-9a-zA-Z._-]+\.js(?:\?h=[0-9a-f]{16})?$/;
    let novncPromise = null;

    function viewerReady() {
      if (globalThis.CodewireNoVNC?.RFB) return Promise.resolve(globalThis.CodewireNoVNC.RFB);
      if (novncPromise) return novncPromise;
      novncPromise = new Promise((resolve, reject) => {
        const onReady = () => resolve(globalThis.CodewireNoVNC.RFB);
        globalThis.addEventListener("codewire:novnc-ready", onReady, { once: true });
        const src = (panel.dataset.desktopNovncSrc || "").trim();
        if (src && NOVNC_ASSET_RE.test(src) && !document.querySelector("script[data-codewire-novnc]")) {
          const script = document.createElement("script");
          script.type = "module";
          script.src = src;
          const integrity = (panel.dataset.desktopNovncIntegrity || "").trim();
          if (integrity) script.integrity = integrity;
          const nonce = (panel.dataset.desktopNovncNonce || "").trim();
          if (nonce) script.nonce = nonce;
          script.dataset.codewireNovnc = "true";
          script.addEventListener("error", () => {
            globalThis.removeEventListener("codewire:novnc-ready", onReady);
            script.remove();
            novncPromise = null;
            reject(new Error("novnc-load-failed"));
          }, { once: true });
          document.head.appendChild(script);
        }
      });
      return novncPromise;
    }

    function streamUrl() {
      const origin = new URL(body.dataset.terminalWebsocketOrigin || location.origin.replace(/^http/, "ws"));
      if (!["ws:", "wss:"].includes(origin.protocol) || origin.hostname !== location.hostname
          || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) {
        throw new Error("invalid desktop stream origin");
      }
      const url = new URL(
        `/api/v1/organizations/${encodeURIComponent(orgId)}/environments/${encodeURIComponent(environmentId)}/desktop-stream`,
        origin);
      url.searchParams.set("account_id", accountId);
      return url.toString();
    }

    async function connect() {
      if (rfb || !password) return;
      clearTimeout(retry);
      show("connecting");
      let RFB;
      try {
        RFB = await viewerReady();
      } catch {
        return show("unknown");
      }
      // The Sandbox may have stopped, or Stop been pressed, while the viewer loaded.
      if (rfb || !password || !sandboxRunning || !visible()) return;
      let socket;
      try {
        socket = new WebSocket(streamUrl(), protocol);
      } catch {
        return show("unknown");
      }
      socket.binaryType = "arraybuffer";
      let closed = null;
      socket.addEventListener("close", (event) => { closed = event; });
      let viewer;
      try {
        viewer = new RFB(screen, socket, { credentials: { password } });
      } catch {
        // A viewer that refuses its socket would leave it open and the panel
        // connecting; close it and say the state is unknown.
        socket.close();
        return show("unknown");
      }
      viewer.scaleViewport = true;
      viewer.resizeSession = resizeSession;
      viewer.focusOnClick = true;
      viewer.addEventListener("connect", () => {
        if (rfb === viewer) show("connected");
      });
      viewer.addEventListener("clipboard", (event) => {
        desktopText = typeof event.detail?.text === "string" ? event.detail.text : "";
        enable();
      });
      viewer.addEventListener("disconnect", () => {
        if (rfb !== viewer) return;
        rfb = null;
        ended(closed);
      });
      rfb = viewer;
    }

    // noVNC only announces a paste and sends the text when the desktop asks
    // for it, a round trip after the keys typed next, which then land first.
    // Sending the text with the announcement, as the same message noVNC
    // answers that request with, lets TigerVNC hand it to the desktop's paste
    // at once (docs/dev/SANDBOX-DESKTOP.md, #6065).
    function paste(text) {
      const viewer = rfb;
      if (!viewer) return;
      viewer.clipboardPasteFrom(text);
      // A noVNC without these fields falls back to announcing only.
      const actions = viewer._clipboardServerCapabilitiesActions;
      if (viewer._clipboardText === text && actions?.[clipboardNotify] && actions?.[clipboardProvide]) {
        globalThis.CodewireNoVNC.RFB.messages.extendedClipboardProvide(viewer._sock, [1], [text]);
      }
    }

    function disconnect() {
      const viewer = rfb;
      rfb = null;
      viewer?.disconnect();
    }

    // A stream that closed: the server's reason, then the desktop's state.
    async function ended(event) {
      if (event?.code === 1012) {
        show("connecting");
        retry = setTimeout(() => read(), drainRetryMs);
        return;
      }
      const reason = event?.reason || "";
      try {
        const value = await call("/_fragments/desktop", "GET");
        accountId = value.accountId;
        password = value.state === "running" ? value.password || "" : "";
        if (value.state === "running") show("lost", reason ? `${reason[0].toUpperCase()}${reason.slice(1)}.` : messages.lost);
        else show(value.state === "stopped" ? "ended" : value.state);
      } catch {
        // A Sandbox that stopped under the stream is refused here; its status
        // may already have said so.
        show(sandboxRunning ? "unknown" : "sandbox");
      }
    }

    buttons.start.addEventListener("click", () => act("/_actions/desktop/start", "starting"));
    buttons.stop.addEventListener("click", () => {
      disconnect();
      act("/_actions/desktop/stop", "stopping");
    });
    buttons.reconnect.addEventListener("click", () => read());
    buttons.release.addEventListener("click", () => {
      rfb?.blur();
      buttons.release.focus();
    });
    buttons.copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(desktopText);
        say(messages.copied);
      } catch {
        say(messages.noClipboard);
      }
    });
    buttons.paste.addEventListener("click", async () => {
      try {
        paste(await navigator.clipboard.readText());
        say(messages.pasted);
      } catch {
        say(messages.noClipboard);
      }
    });
    if (buttons.resize) {
      buttons.resize.addEventListener("click", () => {
        resizeSession = !resizeSession;
        buttons.resize.setAttribute("aria-pressed", String(resizeSession));
        if (rfb) rfb.resizeSession = resizeSession;
      });
    }
    if (buttons.fullscreen) {
      const syncFullscreen = () => {
        const active = document.fullscreenElement === panel;
        buttons.fullscreen.textContent = active ? "Exit fullscreen" : "Fullscreen";
      };
      buttons.fullscreen.addEventListener("click", async () => {
        try {
          if (document.fullscreenElement === panel) await document.exitFullscreen();
          else await panel.requestFullscreen();
        } catch {
          // Browsers reject fullscreen when policy or user gesture disallows it.
        }
        syncFullscreen();
      });
      document.addEventListener("fullscreenchange", syncFullscreen, { signal: mountSignal });
    }
    // Readiness pauses the viewer as it pauses the terminals: a Sandbox that
    // stops ends the stream, and one that runs again reads its desktop. An
    // unknown status changes nothing.
    document.addEventListener("codewire:sandbox-status", (event) => {
      const status = event.detail;
      if (!status || status.environmentId !== environmentId || status.available !== true
        || typeof status.running !== "boolean") return;
      const active = status.running && status.suspended !== true;
      if (active === sandboxRunning) return;
      sandboxRunning = active;
      if (sandboxRunning) return read();
      clearTimeout(retry);
      password = "";
      disconnect();
      show("sandbox");
    }, { signal: mountSignal });
    // A tab shown again connects to a desktop that runs: a Start or a retry
    // answered while the tab was hidden left no stream.
    document.addEventListener("visibilitychange", () => {
      if (visible() && password && !rfb) connect();
    }, { signal: mountSignal });
    // Shown again: connect to a desktop that runs. Hidden: let the stream go,
    // so a hidden panel holds none of the desktop's viewer places.
    const shown = new MutationObserver(() => {
      if (panel.hidden) {
        disconnect();
        if (password) show("connecting", "");
      } else if (password && !rfb) {
        connect();
      }
    });
    shown.observe(panel, { attributes: true, attributeFilter: ["hidden"] });

    document.addEventListener("codewire:desktop-stop", (event) => {
      if (event.detail?.environmentId !== environmentId) return;
      disconnect();
      void act("/_actions/desktop/stop", "stopping");
    }, { signal: mountSignal });
    document.addEventListener("codewire:desktop-state-request", (event) => {
      if (event.detail?.environmentId !== environmentId) return;
      document.dispatchEvent(new CustomEvent("codewire:desktop-state", { detail: { environmentId, state: currentState } }));
    }, { signal: mountSignal });
    const handle = {
      dispose() {
        clearTimeout(retry);
        password = "";
        disconnect();
        shown.disconnect();
        disposeController.abort();
        mountedDesktop.delete(panel);
      },
    };
    mountedDesktop.set(panel, handle);
    show("loading");
    // Readiness may have reported before this script arrived. A report that
    // the Sandbox runs after all reads the desktop itself.
    const rendered = sandboxRunning;
    document.dispatchEvent(new CustomEvent("codewire:sandbox-status-request", { detail: { environmentId } }));
    if (sandboxRunning === rendered) read();
    return handle;
  }

  globalThis.CodewireDesktopViewer = { mount: boot };

  for (const panel of document.querySelectorAll("[data-desktop-panel]")) boot(panel);
})();
