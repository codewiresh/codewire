import { beforeAll, describe, expect, test } from "bun:test";

let LocalEcho;

beforeAll(async () => {
  await import("./terminal-local-echo.js");
  LocalEcho = globalThis.CodewireTerminalLocalEcho;
});

function createFakeClock(start = 1000) {
  let time = start;
  let nextId = 1;
  const timers = new Map();
  return {
    now: () => time,
    setTimeout: (fn, ms) => {
      const id = nextId++;
      timers.set(id, { fn, at: time + ms });
      return id;
    },
    clearTimeout: (id) => {
      timers.delete(id);
    },
    advance(ms) {
      time += ms;
      for (;;) {
        let dueId = null;
        let dueAt = Infinity;
        for (const [id, entry] of timers.entries()) {
          if (entry.at <= time && entry.at < dueAt) {
            dueId = id;
            dueAt = entry.at;
          }
        }
        if (dueId === null) break;
        const entry = timers.get(dueId);
        timers.delete(dueId);
        entry.fn();
      }
    },
  };
}

function createFakeElement(tag) {
  const attrs = new Map();
  const listeners = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    className: "",
    hidden: false,
    textContent: "",
    dataset: {},
    style: {},
    children: [],
    parentNode: null,
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    append(...nodes) {
      for (const n of nodes) {
        n.parentNode = el;
        el.children.push(n);
      }
    },
    remove() {
      if (el.parentNode) {
        el.parentNode.children = el.parentNode.children.filter((c) => c !== el);
        el.parentNode = null;
      }
    },
    querySelector(sel) {
      if (sel === ".xterm-screen") {
        return el.children.find((c) => c.className === "xterm-screen") ?? null;
      }
      return null;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatch(type) {
      for (const fn of listeners.get(type) ?? []) fn({ type });
    },
  };
  return el;
}

function createFakeTerminal({ cols = 80, rows = 24 } = {}) {
  const lines = Array.from({ length: rows }, () => Array.from({ length: cols }, () => " "));
  const oscHandlers = new Map();
  const csiHandlers = [];
  const doc = { createElement: (tag) => createFakeElement(tag) };
  const root = createFakeElement("div");
  root.ownerDocument = doc;
  const screen = createFakeElement("div");
  screen.className = "xterm-screen";
  root.append(screen);

  const active = {
    type: "normal",
    cursorX: 2,
    cursorY: 0,
    baseY: 0,
    getLine(row) {
      const cells = lines[row];
      if (!cells) return null;
      return {
        getCell(col) {
          if (col < 0 || col >= cells.length) return null;
          return { getChars: () => cells[col] };
        },
      };
    },
  };

  const terminal = {
    cols,
    rows,
    options: { fontFamily: "Geist Mono", fontSize: 13 },
    buffer: { active },
    modes: {
      mouseTrackingMode: "none",
      applicationCursorKeysMode: false,
      insertMode: false,
      bracketedPasteMode: true,
    },
    _core: {
      _renderService: {
        dimensions: { css: { cell: { width: 8, height: 18 } } },
      },
    },
    parser: {
      registerOscHandler(id, cb) {
        oscHandlers.set(id, cb);
        return { dispose: () => oscHandlers.delete(id) };
      },
      registerCsiHandler(spec, cb) {
        const entry = { spec, cb };
        csiHandlers.push(entry);
        return {
          dispose: () => {
            const idx = csiHandlers.indexOf(entry);
            if (idx !== -1) csiHandlers.splice(idx, 1);
          },
        };
      },
    },
    emitOsc(id, payload) {
      return oscHandlers.get(id)?.(payload);
    },
    emitCsi(prefix, final, params) {
      for (const h of csiHandlers) {
        if (h.spec.prefix === prefix && h.spec.final === final) h.cb(params);
      }
    },
    serverEcho(text, controller) {
      const before = controller.beforeServerWrite();
      for (const ch of text) {
        if (ch === "\b") {
          active.cursorX = Math.max(0, active.cursorX - 1);
          lines[active.baseY + active.cursorY][active.cursorX] = " ";
        } else if (ch === "\n") {
          active.cursorY += 1;
          active.cursorX = 0;
        } else {
          lines[active.baseY + active.cursorY][active.cursorX] = ch;
          active.cursorX += 1;
        }
      }
      controller.afterServerWrite(before);
    },
    overlay() {
      return screen.children.find((c) => c.className === "cw-local-echo-overlay") ?? null;
    },
  };

  return { terminal, root, active };
}

describe("CodewireTerminalLocalEcho", () => {
  test("never reveals characters on a password prompt (unconfirmed epoch)", () => {
    const clock = createFakeClock();
    const { terminal, root } = createFakeTerminal();
    const ctrl = LocalEcho.attach(terminal, root, {
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
      storage: null,
    });
    ctrl.onLatencySample(120);

    // User types a password after Enter; server does not echo.
    ctrl.onInput("\r");
    for (const ch of "s3cr3t") {
      ctrl.onInput(ch);
      expect(ctrl.getState().pendingText).toBe("");
      expect(terminal.overlay()).toBeNull();
    }
    ctrl.dispose();
  });

  test("confirms epoch on first server echo, predicts under >=50ms RTT, and reconciles", () => {
    const clock = createFakeClock();
    const { terminal, root } = createFakeTerminal();
    const ctrl = LocalEcho.attach(terminal, root, {
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
      storage: null,
    });

    // First char is sent unpredicted as a probe.
    ctrl.onInput("l");
    expect(ctrl.getState().pendingText).toBe("");
    clock.advance(80);
    terminal.serverEcho("l", ctrl);

    expect(ctrl.getState().confirmedEpoch).toBe(ctrl.getState().predictionEpoch);
    expect(ctrl.getState().engaged).toBe(true);
    expect(ctrl.getState().srttMs).toBe(80);

    // Subsequent chars on the same line appear immediately in the overlay.
    ctrl.onInput("s");
    ctrl.onInput(" ");
    ctrl.onInput("-");
    ctrl.onInput("l");
    expect(ctrl.getState().pendingText).toBe("s -l");
    const overlay = terminal.overlay();
    expect(overlay).not.toBeNull();
    expect(overlay.hidden).toBe(false);
    expect(overlay.children[0].textContent).toBe("s -l");
    expect(overlay.style.transform).toBe("translate(24px, 0px)");
    expect(overlay.dataset.underlined).toBeUndefined();

    // After 100ms unconfirmed, Mosh-style underline engages.
    clock.advance(100);
    expect(overlay.dataset.underlined).toBe("true");

    // Server echoes partial prefix "s "; overlay shifts right and trims.
    terminal.serverEcho("s ", ctrl);
    expect(ctrl.getState().pendingText).toBe("-l");
    expect(overlay.style.transform).toBe("translate(40px, 0px)");

    // Server echoes remaining "-l"; overlay hides cleanly.
    terminal.serverEcho("-l", ctrl);
    expect(ctrl.getState().pendingText).toBe("");
    expect(overlay.hidden).toBe(true);
    ctrl.dispose();
  });

  test("RTT hysteresis keeps prediction off at low RTT and disengages below 25ms", () => {
    const clock = createFakeClock();
    const { terminal, root } = createFakeTerminal();
    const ctrl = LocalEcho.attach(terminal, root, {
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
      storage: null,
    });

    // Low RTT (15ms): confirms epoch, does NOT engage prediction.
    ctrl.onInput("a");
    clock.advance(15);
    terminal.serverEcho("a", ctrl);
    expect(ctrl.getState().engaged).toBe(false);
    ctrl.onInput("b");
    expect(ctrl.getState().pendingText).toBe("");

    // Spike RTT above 50ms: engages prediction.
    clock.advance(200);
    terminal.serverEcho("b", ctrl);
    expect(ctrl.getState().srttMs).toBeGreaterThanOrEqual(50);
    expect(ctrl.getState().engaged).toBe(true);

    // Sustained fast echoes bring SRTT below 25ms -> disengages.
    for (let i = 0; i < 12; i += 1) {
      ctrl.onInput("x");
      clock.advance(5);
      terminal.serverEcho("x", ctrl);
    }
    expect(ctrl.getState().srttMs).toBeLessThanOrEqual(25);
    expect(ctrl.getState().engaged).toBe(false);
    ctrl.dispose();
  });

  test("handles in-flight backspace cleanly without flicker", () => {
    const clock = createFakeClock();
    const { terminal, root } = createFakeTerminal();
    const ctrl = LocalEcho.attach(terminal, root, {
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
      storage: null,
      mode: "always",
    });

    ctrl.onInput("a");
    clock.advance(80);
    terminal.serverEcho("a", ctrl);

    ctrl.onInput("b");
    ctrl.onInput("c");
    ctrl.onInput("\x7f");
    expect(ctrl.getState().pendingText).toBe("b");

    // Server echoes b, c, then backspace.
    terminal.serverEcho("b", ctrl);
    expect(ctrl.getState().pendingText).toBe("");
    terminal.serverEcho("c", ctrl);
    terminal.serverEcho("\b", ctrl);
    expect(ctrl.getState().pendingText).toBe("");
    expect(ctrl.getState().pendingOpsCount).toBe(0);
    ctrl.dispose();
  });

  test("rolls back overlay immediately on server mismatch or stale timeout", () => {
    const clock = createFakeClock();
    const { terminal, root } = createFakeTerminal();
    const ctrl = LocalEcho.attach(terminal, root, {
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
      storage: null,
      mode: "always",
    });

    ctrl.onInput("e");
    clock.advance(80);
    terminal.serverEcho("e", ctrl);

    ctrl.onInput("c");
    ctrl.onInput("h");
    expect(ctrl.getState().pendingText).toBe("ch");

    // Server echoes unexpected character -> immediate rollback + epoch bump.
    const epochBefore = ctrl.getState().predictionEpoch;
    terminal.serverEcho("Z", ctrl);
    expect(ctrl.getState().pendingText).toBe("");
    expect(terminal.overlay().hidden).toBe(true);
    expect(ctrl.getState().predictionEpoch).toBeGreaterThan(epochBefore);

    // Re-confirm, predict, then let stale timeout expire.
    ctrl.onInput("o");
    clock.advance(60);
    terminal.serverEcho("o", ctrl);
    ctrl.onInput("k");
    expect(ctrl.getState().pendingText).toBe("k");
    clock.advance(600);
    expect(ctrl.getState().pendingText).toBe("");
    expect(terminal.overlay().hidden).toBe(true);
    ctrl.dispose();
  });

  test("suppresses prediction in alt-screen, mouse mode, hidden cursor, OSC 133;C, IME, paste, and wrap", () => {
    const clock = createFakeClock();
    const { terminal, root, active } = createFakeTerminal({ cols: 6 });
    const ctrl = LocalEcho.attach(terminal, root, {
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
      storage: null,
      mode: "always",
    });

    // Confirm epoch at col 2.
    ctrl.onInput("a");
    terminal.serverEcho("a", ctrl);

    // Alt-screen suppresses.
    active.type = "alternate";
    ctrl.onInput("b");
    expect(ctrl.getState().pendingText).toBe("");
    active.type = "normal";

    // Re-confirm, then mouse tracking suppresses.
    ctrl.onInput("b");
    terminal.serverEcho("b", ctrl);
    terminal.modes.mouseTrackingMode = "vt200";
    ctrl.onInput("c");
    expect(ctrl.getState().pendingText).toBe("");
    terminal.modes.mouseTrackingMode = "none";

    // Re-confirm, then hidden cursor (CSI ? 25 l) suppresses.
    ctrl.onInput("c");
    terminal.serverEcho("c", ctrl);
    terminal.emitCsi("?", "l", [25]);
    ctrl.onInput("d");
    expect(ctrl.getState().pendingText).toBe("");
    terminal.emitCsi("?", "h", [25]);

    // OSC 133;C clears active predictions and bumps epoch.
    active.cursorX = 1;
    ctrl.onInput("x");
    terminal.serverEcho("x", ctrl);
    ctrl.onInput("y");
    expect(ctrl.getState().pendingText).toBe("y");
    terminal.emitOsc(133, "C");
    expect(ctrl.getState().pendingText).toBe("");
    expect(ctrl.getState().osc133Zone).toBe("output");

    // IME composition suppresses.
    ctrl.onInput("m");
    terminal.serverEcho("m", ctrl);
    root.dispatch("compositionstart");
    ctrl.onInput("n");
    expect(ctrl.getState().pendingText).toBe("");
    root.dispatch("compositionend");

    // Bracketed paste suppresses.
    ctrl.onInput("p");
    terminal.serverEcho("p", ctrl);
    ctrl.onInput("\x1b[200~hello\x1b[201~");
    expect(ctrl.getState().pendingText).toBe("");

    // Right-margin boundary (cols = 6, cursorX = 5) stops predicting.
    active.cursorX = 5;
    ctrl.onInput("z");
    terminal.serverEcho("z", ctrl);
    expect(active.cursorX).toBe(6);
    ctrl.onInput("!");
    expect(ctrl.getState().pendingText).toBe("");
    ctrl.dispose();
  });
});
