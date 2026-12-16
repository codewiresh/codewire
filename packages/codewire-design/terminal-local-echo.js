(() => {
  "use strict";

  const STORAGE_KEY = "codewire.terminal.localEcho";
  const VALID_MODES = new Set(["auto", "always", "off"]);
  const ENGAGE_RTT_MS = 50;
  const DISENGAGE_RTT_MS = 25;
  const UNDERLINE_AGE_MS = 100;
  const STALE_MIN_MS = 500;
  const STALE_RTT_MULT = 2.5;
  const MAX_PENDING_OPS = 128;
  const SRTT_ALPHA = 0.25;

  function readStoredMode(storage) {
    try {
      const value = storage?.getItem?.(STORAGE_KEY);
      return VALID_MODES.has(value) ? value : "auto";
    } catch {
      return "auto";
    }
  }

  function writeStoredMode(storage, mode) {
    try {
      if (mode === "auto") storage?.removeItem?.(STORAGE_KEY);
      else storage?.setItem?.(STORAGE_KEY, mode);
    } catch {
      // Storage may be unavailable in private browsing or locked-down contexts.
    }
  }

  function isPrintableAscii(data) {
    if (typeof data !== "string" || data.length !== 1) return false;
    const code = data.charCodeAt(0);
    return code >= 0x20 && code <= 0x7e;
  }

  function isBackspace(data) {
    return data === "\x7f" || data === "\x08";
  }

  function replayOps(ops) {
    const chars = [];
    for (const op of ops) {
      if (op.type === "char") chars.push(op.char);
      else if (op.type === "bs" && chars.length > 0) chars.pop();
    }
    return chars.join("");
  }

  function readCellMetrics(terminal) {
    const cssCell = terminal?._core?._renderService?.dimensions?.css?.cell;
    if (cssCell && Number.isFinite(cssCell.width) && cssCell.width > 0
      && Number.isFinite(cssCell.height) && cssCell.height > 0) {
      return { width: cssCell.width, height: cssCell.height };
    }
    return null;
  }

  function readCursor(terminal) {
    const active = terminal?.buffer?.active;
    if (!active) return null;
    return {
      x: active.cursorX,
      y: active.cursorY,
      baseY: active.baseY,
      type: active.type,
    };
  }

  function readRenderedText(terminal, rowOffset, startCol, endCol) {
    const active = terminal?.buffer?.active;
    if (!active || endCol <= startCol) return "";
    const line = active.getLine(rowOffset);
    if (!line) return "";
    let text = "";
    for (let col = startCol; col < endCol; col += 1) {
      const cell = line.getCell(col);
      if (!cell) return null;
      const chars = cell.getChars();
      if (chars.length === 0) return null;
      text += chars;
    }
    return text;
  }

  function attach(terminal, root, options = {}) {
    if (!terminal) throw new TypeError("Terminal instance is required");
    const now = options.now ?? (() => performance.now());
    const schedule = options.setTimeout ?? ((fn, ms) => globalThis.setTimeout(fn, ms));
    const cancel = options.clearTimeout ?? ((id) => globalThis.clearTimeout(id));
    const storage = options.storage !== undefined ? options.storage : globalThis.localStorage;
    const doc = root?.ownerDocument ?? null;

    let mode = VALID_MODES.has(options.mode) ? options.mode : readStoredMode(storage);
    let srttMs = null;
    let engaged = false;
    let predictionEpoch = 0;
    let confirmedEpoch = -1;
    let osc133Zone = "unknown";
    let cursorHidden = false;
    let composing = false;
    let disposed = false;

    // Silent probe tracks the first unconfirmed keystroke of an epoch so we can
    // both measure true keystroke-to-echo SRTT and confirm the epoch without
    // displaying anything on password prompts.
    let probe = null;
    let pendingOps = [];
    let anchor = null;
    let underlineTimer = null;
    let staleTimer = null;

    let overlay = null;
    let textNode = null;
    let caretNode = null;
    let hostElement = null;

    function ensureOverlay() {
      if (overlay || !doc || !root) return overlay;
      hostElement = root.querySelector?.(".xterm-screen") ?? root;
      if (!hostElement || typeof doc.createElement !== "function") return null;
      overlay = doc.createElement("div");
      overlay.className = "cw-local-echo-overlay";
      overlay.setAttribute("aria-hidden", "true");
      overlay.hidden = true;
      textNode = doc.createElement("span");
      textNode.className = "cw-local-echo-text";
      caretNode = doc.createElement("span");
      caretNode.className = "cw-local-echo-caret";
      overlay.append(textNode, caretNode);
      hostElement.append(overlay);
      return overlay;
    }

    function clearTimers() {
      if (underlineTimer !== null) { cancel(underlineTimer); underlineTimer = null; }
      if (staleTimer !== null) { cancel(staleTimer); staleTimer = null; }
    }

    function hideOverlay() {
      clearTimers();
      if (overlay) {
        overlay.hidden = true;
        delete overlay.dataset.underlined;
        if (textNode) textNode.textContent = "";
      }
    }

    function clearPredictions({ bumpEpoch = false } = {}) {
      pendingOps = [];
      anchor = null;
      hideOverlay();
      if (bumpEpoch) {
        probe = null;
        predictionEpoch += 1;
      }
    }

    function isEngaged() {
      if (mode === "off") return false;
      if (mode === "always") return true;
      return engaged;
    }

    function updateRtt(sampleMs) {
      if (!Number.isFinite(sampleMs) || sampleMs < 0) return;
      srttMs = srttMs === null ? sampleMs : srttMs * (1 - SRTT_ALPHA) + sampleMs * SRTT_ALPHA;
      if (!engaged && srttMs >= ENGAGE_RTT_MS) engaged = true;
      else if (engaged && srttMs <= DISENGAGE_RTT_MS) engaged = false;
    }

    function canPredictBase() {
      if (disposed || mode === "off" || composing || cursorHidden) return false;
      const cursor = readCursor(terminal);
      if (!cursor || cursor.type !== "normal") return false;
      const modes = terminal.modes;
      if (modes) {
        if (modes.mouseTrackingMode && modes.mouseTrackingMode !== "none") return false;
        if (modes.applicationCursorKeysMode || modes.insertMode) return false;
      }
      return true;
    }

    function scheduleOverlayTimers() {
      clearTimers();
      if (!pendingOps.length) return;
      const currentTime = now();
      const oldest = pendingOps[0].sentAt;
      const age = Math.max(0, currentTime - oldest);
      const needsUnderlineNow = (srttMs !== null && srttMs >= UNDERLINE_AGE_MS) || age >= UNDERLINE_AGE_MS;
      if (overlay) {
        if (needsUnderlineNow) overlay.dataset.underlined = "true";
        else delete overlay.dataset.underlined;
      }
      if (!needsUnderlineNow) {
        underlineTimer = schedule(() => {
          underlineTimer = null;
          if (!disposed && pendingOps.length && overlay && !overlay.hidden) {
            overlay.dataset.underlined = "true";
          }
        }, Math.max(1, UNDERLINE_AGE_MS - age));
      }
      const staleLimit = Math.max(STALE_MIN_MS, Math.round((srttMs ?? ENGAGE_RTT_MS) * STALE_RTT_MULT));
      const remainingStale = Math.max(1, staleLimit - age);
      staleTimer = schedule(() => {
        staleTimer = null;
        if (!disposed && pendingOps.length) {
          clearPredictions({ bumpEpoch: true });
        }
      }, remainingStale);
    }

    function syncOverlay() {
      const visible = replayOps(pendingOps);
      if (!visible.length || !anchor) {
        hideOverlay();
        return;
      }
      const el = ensureOverlay();
      if (!el || !textNode) {
        scheduleOverlayTimers();
        return;
      }
      const metrics = readCellMetrics(terminal);
      if (!metrics) {
        hideOverlay();
        return;
      }
      const leftPx = Math.round(anchor.x * metrics.width * 100) / 100;
      const topPx = Math.round(anchor.y * metrics.height * 100) / 100;
      textNode.textContent = visible;
      // CSSOM property assignments (never setAttribute("style") or cssText)
      // keep strict page CSP intact.
      el.style.transform = `translate(${leftPx}px, ${topPx}px)`;
      el.style.height = `${metrics.height}px`;
      el.style.lineHeight = `${metrics.height}px`;
      if (terminal.options?.fontFamily) el.style.fontFamily = terminal.options.fontFamily;
      if (terminal.options?.fontSize) el.style.fontSize = `${terminal.options.fontSize}px`;
      if (caretNode) {
        caretNode.style.width = `${metrics.width}px`;
        caretNode.style.height = `${metrics.height}px`;
      }
      el.hidden = false;
      scheduleOverlayTimers();
    }

    function onInput(data) {
      if (disposed || typeof data !== "string" || !data.length) return;
      if (mode === "off") return;

      if (isBackspace(data)) {
        if (pendingOps.length > 0 && replayOps(pendingOps).length > 0 && pendingOps.length < MAX_PENDING_OPS) {
          pendingOps.push({ type: "bs", sentAt: now() });
          syncOverlay();
        } else {
          clearPredictions({ bumpEpoch: true });
        }
        return;
      }

      if (!isPrintableAscii(data)) {
        clearPredictions({ bumpEpoch: true });
        return;
      }

      if (!canPredictBase()) {
        clearPredictions({ bumpEpoch: true });
        return;
      }

      const cursor = readCursor(terminal);
      const visibleLen = replayOps(pendingOps).length;
      const cols = typeof terminal.cols === "number" ? terminal.cols : 80;
      const currentX = anchor ? anchor.x + visibleLen : cursor.x;
      if (currentX >= cols || pendingOps.length >= MAX_PENDING_OPS) {
        clearPredictions({ bumpEpoch: true });
        return;
      }

      const timestamp = now();
      if (confirmedEpoch !== predictionEpoch) {
        // First printable keystroke of a new epoch: send unpredicted so
        // password prompts never reveal characters, and record a probe to
        // measure SRTT and confirm the epoch once the server echoes it.
        if (!probe) {
          probe = { char: data, sentAt: timestamp, epoch: predictionEpoch };
        }
        return;
      }

      if (!isEngaged()) {
        if (!probe) {
          probe = { char: data, sentAt: timestamp, epoch: predictionEpoch };
        }
        return;
      }

      if (!anchor) {
        anchor = { x: cursor.x, y: cursor.y, baseY: cursor.baseY };
      }
      pendingOps.push({ type: "char", char: data, sentAt: timestamp });
      syncOverlay();
    }

    function beforeServerWrite() {
      if (disposed) return null;
      return readCursor(terminal);
    }

    function afterServerWrite(before) {
      if (disposed) return;
      const after = readCursor(terminal);
      if (!before || !after) {
        clearPredictions({ bumpEpoch: true });
        return;
      }
      if (after.type !== "normal" || after.y !== before.y || after.baseY !== before.baseY) {
        clearPredictions({ bumpEpoch: true });
        return;
      }

      const currentTime = now();

      // Server moved cursor right: compare rendered cells against probe / pending ops.
      if (after.x > before.x) {
        const rendered = readRenderedText(terminal, after.baseY + after.y, before.x, after.x);
        if (rendered === null || rendered.length === 0) {
          clearPredictions({ bumpEpoch: true });
          return;
        }
        let idx = 0;
        if (probe && probe.epoch === predictionEpoch && rendered[idx] === probe.char) {
          updateRtt(currentTime - probe.sentAt);
          confirmedEpoch = predictionEpoch;
          probe = null;
          idx += 1;
        } else if (probe && pendingOps.length === 0) {
          // Server echoed something other than our probe (e.g., async output).
          probe = null;
          predictionEpoch += 1;
          return;
        }

        while (idx < rendered.length && pendingOps.length > 0) {
          const head = pendingOps[0];
          if (head.type === "char" && head.char === rendered[idx]) {
            updateRtt(currentTime - head.sentAt);
            pendingOps.shift();
            if (anchor) anchor.x += 1;
            idx += 1;
          } else {
            clearPredictions({ bumpEpoch: true });
            return;
          }
        }

        if (idx < rendered.length && pendingOps.length === 0) {
          // Extra unexpected output after consuming predictions: stay safe.
          hideOverlay();
          anchor = null;
        } else if (pendingOps.length > 0) {
          syncOverlay();
        } else {
          anchor = null;
          hideOverlay();
        }
        return;
      }

      // Server moved cursor left: match pending backspace op if present.
      if (after.x < before.x) {
        let steps = before.x - after.x;
        while (steps > 0 && pendingOps.length > 0 && pendingOps[0].type === "bs") {
          updateRtt(currentTime - pendingOps[0].sentAt);
          pendingOps.shift();
          if (anchor) anchor.x = Math.max(0, anchor.x - 1);
          steps -= 1;
        }
        if (steps > 0) {
          clearPredictions({ bumpEpoch: true });
          return;
        }
        if (pendingOps.length > 0) syncOverlay();
        else {
          anchor = null;
          hideOverlay();
        }
        return;
      }

      // Cursor stayed at same cell while output arrived (e.g. attribute redraw,
      // prompt refresh, or no-op escape). If we have active predictions and
      // the cell under anchor changed unexpectedly, clear to avoid drift.
      if (pendingOps.length > 0) {
        syncOverlay();
      }
    }

    function onLatencySample(ms) {
      if (disposed || !Number.isFinite(ms) || ms < 0) return;
      // Seed SRTT from relay ping/pong until real keystroke-echo samples arrive.
      if (srttMs === null) {
        srttMs = ms;
        if (srttMs >= ENGAGE_RTT_MS) engaged = true;
      }
    }

    function onResize() {
      if (!disposed) clearPredictions({ bumpEpoch: true });
    }

    function reset() {
      if (disposed) return;
      clearPredictions({ bumpEpoch: true });
      osc133Zone = "unknown";
      cursorHidden = false;
    }

    function setMode(nextMode) {
      if (!VALID_MODES.has(nextMode)) return false;
      mode = nextMode;
      writeStoredMode(storage, mode);
      if (mode === "off") clearPredictions({ bumpEpoch: false });
      return true;
    }

    function getMode() {
      return mode;
    }

    function getState() {
      return {
        mode,
        engaged: isEngaged(),
        srttMs,
        predictionEpoch,
        confirmedEpoch,
        pendingText: replayOps(pendingOps),
        pendingOpsCount: pendingOps.length,
        osc133Zone,
        cursorHidden,
        composing,
      };
    }

    const disposables = [];
    if (terminal.parser?.registerOscHandler) {
      disposables.push(terminal.parser.registerOscHandler(133, (payload) => {
        if (disposed || typeof payload !== "string") return false;
        const marker = payload[0];
        if (marker === "A") {
          osc133Zone = "prompt";
          clearPredictions({ bumpEpoch: true });
        } else if (marker === "B") {
          osc133Zone = "input";
        } else if (marker === "C") {
          osc133Zone = "output";
          clearPredictions({ bumpEpoch: true });
        } else if (marker === "D") {
          osc133Zone = "idle";
          clearPredictions({ bumpEpoch: true });
        }
        return false;
      }));
    }
    if (terminal.parser?.registerCsiHandler) {
      disposables.push(terminal.parser.registerCsiHandler({ prefix: "?", final: "l" }, (params) => {
        if (!disposed && Array.isArray(params) && params.includes(25)) {
          cursorHidden = true;
          clearPredictions({ bumpEpoch: true });
        }
        return false;
      }));
      disposables.push(terminal.parser.registerCsiHandler({ prefix: "?", final: "h" }, (params) => {
        if (!disposed && Array.isArray(params) && params.includes(25)) {
          cursorHidden = false;
        }
        return false;
      }));
    }

    const onCompositionStart = () => {
      composing = true;
      clearPredictions({ bumpEpoch: true });
    };
    const onCompositionEnd = () => {
      composing = false;
    };
    root?.addEventListener?.("compositionstart", onCompositionStart, true);
    root?.addEventListener?.("compositionend", onCompositionEnd, true);

    function dispose() {
      if (disposed) return;
      disposed = true;
      clearTimers();
      root?.removeEventListener?.("compositionstart", onCompositionStart, true);
      root?.removeEventListener?.("compositionend", onCompositionEnd, true);
      for (const item of disposables) item?.dispose?.();
      overlay?.remove?.();
      overlay = null;
      textNode = null;
      caretNode = null;
      hostElement = null;
    }

    return Object.freeze({
      onInput,
      beforeServerWrite,
      afterServerWrite,
      onLatencySample,
      onResize,
      reset,
      setMode,
      getMode,
      getState,
      dispose,
    });
  }

  globalThis.CodewireTerminalLocalEcho = Object.freeze({
    STORAGE_KEY,
    ENGAGE_RTT_MS,
    DISENGAGE_RTT_MS,
    UNDERLINE_AGE_MS,
    attach,
  });
})();
