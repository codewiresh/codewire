import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const design = new URL("../../../../packages/codewire-design/", import.meta.url);
const source = readFileSync(new URL("suspend-screen.js", design), "utf8");

type Rect = { left: number; top: number; right: number; bottom: number; width: number; height: number };

function makeRect(left: number, top: number, width: number, height: number): Rect {
  return { left, top, width, height, right: left + width, bottom: top + height };
}

function createHarness(options: {
  dpr?: number;
  maxTextureSize?: number;
  maxViewportDims?: [number, number];
  paneRect?: Rect;
  spans?: Array<{ text: string; rect: Rect; letterSpacing?: string; charAdvance?: number }>;
} = {}) {
  let dpr = options.dpr ?? 2;
  const maxTextureSize = options.maxTextureSize ?? 8192;
  const maxViewportDims = options.maxViewportDims ?? [8192, 8192];
  let paneRect = options.paneRect ?? makeRect(260, 140, 1200, 720);

  const resizeListeners = new Set<() => void>();
  let resizeObserverCallback: (() => void) | null = null;

  class MockElement {
    hidden = false;
    inert = false;
    dataset: Record<string, string> = {};
    nodeType = 1;
    childNodes: Array<MockElement | MockText> = [];
    style: Record<string, string> = {};
    private attrs = new Map<string, string>();
    private rectFn: () => Rect;

    constructor(rectFn: () => Rect) {
      this.rectFn = rectFn;
    }

    hasAttribute(name: string) {
      return this.attrs.has(name);
    }

    setAttr(name: string, value = "") {
      this.attrs.set(name, value);
      return this;
    }

    getBoundingClientRect() {
      return this.hidden ? makeRect(0, 0, 0, 0) : this.rectFn();
    }
  }

  class MockText {
    nodeType = 3;
    nodeValue: string;
    parentElement: MockElement;
    rect: Rect;
    charAdvance: number;

    constructor(text: string, parent: MockElement, rect: Rect, charAdvance: number) {
      this.nodeValue = text;
      this.parentElement = parent;
      this.rect = rect;
      this.charAdvance = charAdvance;
    }
  }

  const drawnFillTexts: Array<{ text: string; x: number; y: number; letterSpacing: string; fontKerning: string }> = [];
  const offscreenCanvases: Array<{ width: number; height: number }> = [];
  const glUploads: Array<{ width: number; height: number }> = [];
  const glViewports: Array<[number, number, number, number]> = [];
  const glResUniforms: Array<[number, number]> = [];

  class MockCanvas extends MockElement {
    width = 300;
    height = 150;
    private listeners = new Map<string, Array<(ev: unknown) => void>>();

    addEventListener(type: string, cb: (ev: unknown) => void) {
      const list = this.listeners.get(type) ?? [];
      list.push(cb);
      this.listeners.set(type, list);
    }

    getContext(kind: string) {
      if (kind !== "webgl") return null;
      const canvas = this;
      const uResObj = { name: "u_res" };
      return {
        VERTEX_SHADER: 1,
        FRAGMENT_SHADER: 2,
        COMPILE_STATUS: 3,
        LINK_STATUS: 4,
        ARRAY_BUFFER: 5,
        STATIC_DRAW: 6,
        TEXTURE0: 7,
        TEXTURE_2D: 8,
        TEXTURE_WRAP_S: 9,
        TEXTURE_WRAP_T: 10,
        TEXTURE_MIN_FILTER: 11,
        TEXTURE_MAG_FILTER: 12,
        CLAMP_TO_EDGE: 13,
        LINEAR: 14,
        RGBA: 15,
        UNSIGNED_BYTE: 16,
        FLOAT: 17,
        TRIANGLE_STRIP: 18,
        MAX_TEXTURE_SIZE: 19,
        MAX_VIEWPORT_DIMS: 20,
        SCISSOR_TEST: 21,
        DEPTH_TEST: 22,
        CULL_FACE: 23,
        get drawingBufferWidth() {
          return canvas.width;
        },
        get drawingBufferHeight() {
          return canvas.height;
        },
        isContextLost: () => false,
        createShader: () => ({}),
        shaderSource: () => {},
        compileShader: () => {},
        getShaderParameter: () => true,
        deleteShader: () => {},
        createProgram: () => ({}),
        attachShader: () => {},
        linkProgram: () => {},
        getProgramParameter: () => true,
        deleteProgram: () => {},
        createBuffer: () => ({}),
        bindBuffer: () => {},
        bufferData: () => {},
        getAttribLocation: () => 0,
        createTexture: () => ({}),
        activeTexture: () => {},
        bindTexture: () => {},
        texParameteri: () => {},
        getUniformLocation: (_p: unknown, name: string) => (name === "u_res" ? uResObj : {}),
        getParameter: (param: number) => {
          if (param === 19) return maxTextureSize;
          if (param === 20) return maxViewportDims;
          return null;
        },
        disable: () => {},
        viewport: (x: number, y: number, w: number, h: number) => {
          glViewports.push([x, y, w, h]);
        },
        texImage2D: (_t: number, _l: number, _if: number, _f: number, _ty: number, src: { width: number; height: number }) => {
          if (src.width > maxTextureSize || src.height > maxTextureSize) {
            throw new Error(`GL_INVALID_VALUE: texture ${src.width}x${src.height} exceeds MAX_TEXTURE_SIZE ${maxTextureSize}`);
          }
          glUploads.push({ width: src.width, height: src.height });
        },
        useProgram: () => {},
        uniform1i: () => {},
        enableVertexAttribArray: () => {},
        vertexAttribPointer: () => {},
        uniform1f: () => {},
        uniform3f: () => {},
        uniform2f: (loc: unknown, x: number, y: number) => {
          if (loc === uResObj) glResUniforms.push([x, y]);
        },
        drawArrays: () => {},
      };
    }
  }

  const panels = new MockElement(() => paneRect);
  for (const spec of options.spans ?? []) {
    const span = new MockElement(() => spec.rect);
    span.style = {
      display: "inline-block",
      visibility: "visible",
      opacity: "1",
      backgroundColor: "transparent",
      borderTopWidth: "0px",
      borderBottomWidth: "0px",
      borderLeftWidth: "0px",
      borderRightWidth: "0px",
      borderTopStyle: "none",
      borderTopLeftRadius: "0px",
      overflow: "visible",
      overflowX: "visible",
      overflowY: "visible",
      fontStyle: "normal",
      fontWeight: "400",
      fontSize: "13px",
      fontFamily: "monospace",
      fontKerning: "none",
      letterSpacing: spec.letterSpacing ?? "0px",
      color: "rgb(230, 230, 230)",
      whiteSpace: "pre",
    };
    const charAdvance = spec.charAdvance ?? 8;
    const textNode = new MockText(spec.text, span, spec.rect, charAdvance);
    span.childNodes.push(textNode);
    panels.childNodes.push(span);
  }
  panels.style = {
    display: "block",
    visibility: "visible",
    opacity: "1",
    backgroundColor: "rgb(20, 20, 20)",
    borderTopWidth: "0px",
    borderBottomWidth: "0px",
    borderLeftWidth: "0px",
    borderRightWidth: "0px",
    borderTopStyle: "none",
    borderTopLeftRadius: "0px",
    overflow: "hidden",
    overflowX: "hidden",
    overflowY: "hidden",
  };

  const fxLayer = new MockElement(() => paneRect).setAttr("data-suspend-fx");
  fxLayer.hidden = true;
  const fxCanvas = new MockCanvas(() => (fxLayer.hidden ? makeRect(0, 0, 0, 0) : paneRect)).setAttr("data-suspend-fx-canvas");
  const overlay = new MockElement(() => paneRect).setAttr("data-suspend-overlay");
  overlay.hidden = true;

  const root = {
    dataset: {} as Record<string, string>,
    querySelector(sel: string) {
      if (sel === "[data-suspend-fx]") return fxLayer;
      if (sel === "[data-suspend-fx-canvas]") return fxCanvas;
      if (sel === "[data-suspend-overlay]") return overlay;
      if (sel === "[data-terminal-panels]") return panels;
      return null;
    },
  };

  const documentMock = {
    documentElement: { style: {} },
    createElement(tag: string) {
      if (tag === "canvas") {
        const off = {
          width: 300,
          height: 150,
          getContext(kind: string) {
            if (kind !== "2d") return null;
            offscreenCanvases.push(off);
            const ctx = {
              font: "10px sans-serif",
              fillStyle: "#000",
              strokeStyle: "#000",
              lineWidth: 1,
              textBaseline: "alphabetic",
              letterSpacing: "0px",
              fontKerning: "auto",
              scale: () => {},
              save: () => {},
              restore: () => {},
              beginPath: () => {},
              rect: () => {},
              clip: () => {},
              fill: () => {},
              stroke: () => {},
              fillRect: () => {},
              strokeRect: () => {},
              measureText: (sample: string) => {
                const ls = parseFloat(ctx.letterSpacing) || 0;
                // Simulate a base glyph advance of 6px + CSS letterSpacing per character.
                const chars = [...sample];
                return {
                  width: chars.length * (6 + ls),
                  fontBoundingBoxAscent: 10,
                  fontBoundingBoxDescent: 3,
                };
              },
              fillText: (text: string, x: number, y: number) => {
                drawnFillTexts.push({
                  text,
                  x,
                  y,
                  letterSpacing: ctx.letterSpacing,
                  fontKerning: ctx.fontKerning,
                });
              },
            };
            return ctx;
          },
        };
        return off;
      }
      return {};
    },
    createRange() {
      let selected: MockText | null = null;
      let startOffset = 0;
      let endOffset = 0;
      return {
        selectNodeContents(node: MockText) {
          selected = node;
          startOffset = 0;
          endOffset = node.nodeValue.length;
        },
        setStart(node: MockText, offset: number) {
          selected = node;
          startOffset = offset;
        },
        setEnd(node: MockText, offset: number) {
          selected = node;
          endOffset = offset;
        },
        getClientRects() {
          if (!selected) return [];
          return [selected.rect];
        },
        getBoundingClientRect() {
          if (!selected) return makeRect(0, 0, 0, 0);
          const cellW = selected.rect.width / Math.max([...selected.nodeValue].length, 1);
          return makeRect(
            selected.rect.left + startOffset * cellW,
            selected.rect.top,
            Math.max(1, endOffset - startOffset) * cellW,
            selected.rect.height,
          );
        },
      };
    },
  };

  const windowMock = {
    get devicePixelRatio() {
      return dpr;
    },
    matchMedia: (q: string) => ({ matches: q.includes("reduce") }),
    addEventListener: (type: string, cb: () => void) => {
      if (type === "resize") resizeListeners.add(cb);
    },
    removeEventListener: (type: string, cb: () => void) => {
      if (type === "resize") resizeListeners.delete(cb);
    },
  };

  const scope: Record<string, unknown> = {
    window: windowMock,
    document: documentMock,
    Element: MockElement,
    HTMLCanvasElement: class {},
    HTMLTextAreaElement: class {},
    HTMLInputElement: class {},
    Node: { TEXT_NODE: 3, ELEMENT_NODE: 1 },
    ResizeObserver: class {
      constructor(cb: () => void) {
        resizeObserverCallback = cb;
      }
      observe() {}
      disconnect() {
        resizeObserverCallback = null;
      }
    },
    getComputedStyle: (el: { style?: Record<string, string> }) => ({
      getPropertyValue: (prop: string) => (prop === "--bg-base" ? "#191919" : prop === "--accent" ? "#dbd1ad" : ""),
      ...(el.style ?? {}),
    }),
    requestAnimationFrame: (cb: (now: number) => void) => {
      cb(1000);
      return 1;
    },
    cancelAnimationFrame: () => {},
    performance: { now: () => 0 },
  };
  scope.globalThis = scope;

  runInNewContext(source, scope);
  const api = (scope.CodewireSuspendScreen as { mount(r: unknown): { freeze(): void; clear(): void } }).mount(root);

  return {
    api,
    fxCanvas,
    fxLayer,
    drawnFillTexts,
    offscreenCanvases,
    glUploads,
    glViewports,
    glResUniforms,
    resizeListeners,
    setViewport(nextRect: Rect, nextDpr = dpr) {
      paneRect = nextRect;
      dpr = nextDpr;
    },
    fireWindowResize() {
      for (const cb of [...resizeListeners]) cb();
    },
    fireResizeObserver() {
      resizeObserverCallback?.();
    },
  };
}

test("suspend frost canvas matches full container dimensions at 3x DPR and re-syncs when DPR changes without layout resize", () => {
  const h = createHarness({
    dpr: 3,
    maxTextureSize: 8192,
    maxViewportDims: [8192, 8192],
    paneRect: makeRect(260, 140, 1200, 720),
  });

  h.api.freeze();
  assert.equal(h.fxCanvas.width, 3600);
  assert.equal(h.fxCanvas.height, 2160);
  assert.deepEqual(h.glViewports.at(-1), [0, 0, 3600, 2160]);
  assert.deepEqual(h.glResUniforms.at(-1), [3600, 2160]);

  // Moving the window to a 2x display (same CSS box, different DPR) fires window resize, not ResizeObserver.
  h.setViewport(makeRect(260, 140, 1200, 720), 2);
  h.fireWindowResize();
  assert.equal(h.fxCanvas.width, 2400);
  assert.equal(h.fxCanvas.height, 1440);
  assert.deepEqual(h.glViewports.at(-1), [0, 0, 2400, 1440]);
  assert.deepEqual(h.glResUniforms.at(-1), [2400, 1440]);

  h.api.clear();
  assert.equal(h.resizeListeners.size, 0);
});

test("first suspend queries WebGL MAX_TEXTURE_SIZE before capturing offscreen snapshot so upload never overflows GPU limits", () => {
  const h = createHarness({
    dpr: 2,
    maxTextureSize: 2048,
    maxViewportDims: [2048, 2048],
    paneRect: makeRect(0, 0, 1400, 900),
  });

  assert.doesNotThrow(() => h.api.freeze());
  assert.equal(h.glUploads.length, 1);
  assert.equal(h.glUploads[0].width, 2048);
  assert.equal(h.fxCanvas.width, 2048);
  assert.deepEqual(h.glViewports.at(-1), [0, 0, 2048, Math.round(900 * (2048 / 1400))]);
});

test("terminal snapshot capture preserves xterm cell letterSpacing and fontKerning across dense rows", () => {
  const fullLine = "█".repeat(120);
  // Base glyph advance in mock 2d context is 6px; xterm sets letter-spacing: 2px so 120 cols = 960px across the pane.
  const h = createHarness({
    dpr: 2,
    paneRect: makeRect(260, 140, 1000, 640),
    spans: [
      {
        text: fullLine,
        rect: makeRect(276, 152, 960, 18),
        letterSpacing: "2px",
        charAdvance: 8,
      },
    ],
  });

  h.api.freeze();
  assert.equal(h.drawnFillTexts.length, 1);
  assert.equal(h.drawnFillTexts[0].letterSpacing, "2px");
  assert.equal(h.drawnFillTexts[0].fontKerning, "none");
});
