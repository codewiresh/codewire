(() => {
  "use strict";

  // Cryo-Frost suspend/resume canvas transition for the Sandbox workspace (#6945).
  // Strict-CSP safe: never writes inline style attributes or element.style;
  // visibility and transitions are controlled solely through hidden/data-* hooks.
  const VERT_SRC = `
    attribute vec2 a_pos;
    varying vec2 v_uv;
    void main() {
      v_uv = vec2(a_pos.x * 0.5 + 0.5, 0.5 - a_pos.y * 0.5);
      gl_Position = vec4(a_pos, 0.0, 1.0);
    }
  `;

  const FRAG_SRC = `
    precision mediump float;
    varying vec2 v_uv;
    uniform sampler2D u_tex;
    uniform float u_progress;
    uniform vec3 u_bg;
    uniform vec3 u_accent;
    uniform vec2 u_res;

    float hash(vec2 p) {
      p = fract(p * vec2(123.34, 456.21));
      p += dot(p, p + 45.32);
      return fract(p.x * p.y);
    }

    float noise(vec2 p) {
      vec2 i = floor(p);
      vec2 f = fract(p);
      vec2 u = f * f * (3.0 - 2.0 * f);
      return mix(
        mix(hash(i + vec2(0.0, 0.0)), hash(i + vec2(1.0, 0.0)), u.x),
        mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), u.x),
        u.y
      );
    }

    float fbm(vec2 p) {
      float v = 0.0;
      float a = 0.5;
      for (int i = 0; i < 4; i++) {
        v += a * noise(p);
        p *= 2.04;
        a *= 0.5;
      }
      return v;
    }

    void main() {
      vec2 uv = v_uv;
      float p = clamp(u_progress, 0.0, 1.0);
      float aspect = u_res.x / max(u_res.y, 1.0);

      float crystal = fbm(vec2(uv.x * aspect, uv.y) * 14.0);
      vec2 frostOffset = (vec2(crystal, fbm(uv * 18.0 + 3.1)) - 0.5) * 0.014 * p;

      vec3 blurCol = vec3(0.0);
      float r = 0.0045 * p;
      blurCol += texture2D(u_tex, clamp(uv + frostOffset + vec2(-r, -r), 0.0, 1.0)).rgb;
      blurCol += texture2D(u_tex, clamp(uv + frostOffset + vec2( r, -r), 0.0, 1.0)).rgb;
      blurCol += texture2D(u_tex, clamp(uv + frostOffset + vec2(-r,  r), 0.0, 1.0)).rgb;
      blurCol += texture2D(u_tex, clamp(uv + frostOffset + vec2( r,  r), 0.0, 1.0)).rgb;
      blurCol += texture2D(u_tex, clamp(uv + frostOffset, 0.0, 1.0)).rgb * 2.0;
      blurCol /= 6.0;

      float lum = dot(blurCol, vec3(0.299, 0.587, 0.114));
      vec3 cooled = mix(blurCol, vec3(lum) * 0.72 + u_bg * 0.28, 0.68 * p);
      float vignette = smoothstep(0.15, 0.95, length((uv - 0.5) * vec2(aspect, 1.0)));
      float dither = (hash(uv * u_res) - 0.5) / 255.0;
      vec3 col = mix(cooled, u_bg, 0.48 * p + 0.18 * p * vignette) + vec3(dither);

      float sweep = exp(-pow((uv.y - p * 1.15) * 10.0, 2.0)) * sin(p * 3.14159);
      col += u_accent * sweep * 0.18;
      gl_FragColor = vec4(col, 1.0);
    }
  `;

  function cssVar(name, fallback) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
  }

  function parseCssColor(value, fallback) {
    const raw = (value || fallback || "#191919").trim();
    const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(raw);
    if (hex) {
      const h = hex[1];
      if (h.length === 3) {
        return [
          parseInt(h[0] + h[0], 16) / 255,
          parseInt(h[1] + h[1], 16) / 255,
          parseInt(h[2] + h[2], 16) / 255,
        ];
      }
      return [
        parseInt(h.slice(0, 2), 16) / 255,
        parseInt(h.slice(2, 4), 16) / 255,
        parseInt(h.slice(4, 6), 16) / 255,
      ];
    }
    const rgb = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)/i.exec(raw);
    if (rgb) {
      return [Number(rgb[1]) / 255, Number(rgb[2]) / 255, Number(rgb[3]) / 255];
    }
    return [0.098, 0.098, 0.098];
  }

  function reducedMotion() {
    return typeof window.matchMedia === "function"
      && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function drawTextNodeExact(ctx, textNode, originRect) {
    const raw = textNode.nodeValue;
    if (!raw || !raw.trim()) return;
    const parent = textNode.parentElement;
    if (!parent) return;
    const cs = getComputedStyle(parent);
    if (cs.visibility === "hidden" || cs.opacity === "0") return;

    const range = document.createRange();
    range.selectNodeContents(textNode);
    const rects = range.getClientRects();
    if (!rects.length) return;

    ctx.save();
    try {
      ctx.font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
      if ("letterSpacing" in ctx) {
        ctx.letterSpacing = cs.letterSpacing && cs.letterSpacing !== "normal" ? cs.letterSpacing : "0px";
      }
      if ("fontKerning" in ctx) {
        ctx.fontKerning = cs.fontKerning || "auto";
      }
      ctx.fillStyle = cs.color;
      ctx.textBaseline = "alphabetic";
      const metrics = ctx.measureText("Hg");
      const fontSizePx = parseFloat(cs.fontSize) || 14;
      const ascent = metrics.fontBoundingBoxAscent ?? fontSizePx * 0.8;
      const descent = metrics.fontBoundingBoxDescent ?? fontSizePx * 0.2;
      const boxH = ascent + descent;
      const isPre = cs.whiteSpace.startsWith("pre");

      const drawPreChars = (startIdx, endIdx, fallbackY) => {
        const charRange = document.createRange();
        for (let idx = startIdx; idx < endIdx;) {
          const cp = raw.codePointAt(idx);
          const step = cp !== undefined && cp > 0xffff ? 2 : 1;
          const ch = raw.slice(idx, idx + step);
          if (ch.trim()) {
            charRange.setStart(textNode, idx);
            charRange.setEnd(textNode, idx + step);
            const cr = charRange.getBoundingClientRect();
            if (cr.width > 0 || cr.height > 0) {
              const y = cr.height > 0 ? (cr.top - originRect.top) + (cr.height - boxH) / 2 + ascent : fallbackY;
              ctx.fillText(ch, cr.left - originRect.left, y);
            }
          }
          idx += step;
        }
      };

      if (rects.length === 1) {
        const r = rects[0];
        if (r.width === 0 || r.height === 0) return;
        const x = r.left - originRect.left;
        const y = (r.top - originRect.top) + (r.height - boxH) / 2 + ascent;
        const text = isPre ? raw : raw.replace(/\s+/g, " ");
        if (isPre && !raw.includes("\n") && Math.abs(ctx.measureText(text).width - r.width) > 2) {
          if ("letterSpacing" in ctx) ctx.letterSpacing = "0px";
          drawPreChars(0, raw.length, y);
        } else {
          ctx.fillText(text, x, y);
        }
        return;
      }

      let lineStart = 0;
      let currentRect = null;
      let lineRight = 0;
      const flushLine = (endIdx, rect, rightEdge) => {
        if (!rect || endIdx <= lineStart) return;
        let segment = raw.slice(lineStart, endIdx);
        if (!isPre) segment = segment.replace(/\s+/g, " ").trim();
        if (!segment) return;
        const x = rect.left - originRect.left;
        const y = (rect.top - originRect.top) + (rect.height - boxH) / 2 + ascent;
        const spanWidth = Math.max(0, rightEdge - rect.left);
        if (isPre && spanWidth > 0 && Math.abs(ctx.measureText(segment).width - spanWidth) > 2) {
          const prevSpacing = "letterSpacing" in ctx ? ctx.letterSpacing : "0px";
          if ("letterSpacing" in ctx) ctx.letterSpacing = "0px";
          drawPreChars(lineStart, endIdx, y);
          if ("letterSpacing" in ctx) ctx.letterSpacing = prevSpacing;
        } else {
          ctx.fillText(segment, x, y);
        }
      };

      const charRange = document.createRange();
      for (let i = 0; i < raw.length;) {
        const cp = raw.codePointAt(i);
        const step = cp !== undefined && cp > 0xffff ? 2 : 1;
        const ch = raw.slice(i, i + step);
        if (ch === "\n") {
          flushLine(i, currentRect, lineRight);
          lineStart = i + step;
          currentRect = null;
          lineRight = 0;
          i += step;
          continue;
        }
        charRange.setStart(textNode, i);
        charRange.setEnd(textNode, i + step);
        const cr = charRange.getBoundingClientRect();
        if (cr.width === 0 && cr.height === 0) {
          i += step;
          continue;
        }
        if (!currentRect) {
          if (!isPre && /\s/.test(ch)) {
            lineStart = i + step;
            i += step;
            continue;
          }
          currentRect = cr;
          lineRight = cr.right;
        } else if (Math.abs(cr.top - currentRect.top) > Math.max(4, currentRect.height * 0.5)) {
          flushLine(i, currentRect, lineRight);
          const skipWs = !isPre && /\s/.test(ch);
          lineStart = skipWs ? i + step : i;
          currentRect = skipWs ? null : cr;
          lineRight = skipWs ? 0 : cr.right;
        } else {
          lineRight = Math.max(lineRight, cr.right);
        }
        i += step;
      }
      flushLine(raw.length, currentRect, lineRight);
    } finally {
      ctx.restore();
    }
  }

  function paintSubtree(ctx, rootEl, originRect) {
    const paintElement = (el) => {
      if (!(el instanceof Element) || el.hidden) return;
      if (el.hasAttribute("data-suspend-fx") || el.hasAttribute("data-suspend-overlay")) return;
      const cs = getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity) === 0) return;

      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) return;
      if (r.bottom < originRect.top || r.top > originRect.bottom || r.right < originRect.left || r.left > originRect.right) return;

      const x = r.left - originRect.left;
      const y = r.top - originRect.top;
      const w = r.width;
      const h = r.height;
      const radius = Math.min(parseFloat(cs.borderTopLeftRadius) || 0, w / 2, h / 2);

      const bg = cs.backgroundColor;
      if (bg && bg !== "rgba(0, 0, 0, 0)" && bg !== "transparent") {
        ctx.fillStyle = bg;
        if (radius > 0.5 && typeof ctx.roundRect === "function") {
          ctx.beginPath();
          ctx.roundRect(x, y, w, h, radius);
          ctx.fill();
        } else {
          ctx.fillRect(x, y, w, h);
        }
      }

      const bt = parseFloat(cs.borderTopWidth) || 0;
      const bb = parseFloat(cs.borderBottomWidth) || 0;
      const bl = parseFloat(cs.borderLeftWidth) || 0;
      const br = parseFloat(cs.borderRightWidth) || 0;
      if (bt > 0 && bt === bb && bt === bl && bt === br && cs.borderTopStyle !== "none") {
        ctx.strokeStyle = cs.borderTopColor;
        ctx.lineWidth = bt;
        if (radius > 0.5 && typeof ctx.roundRect === "function") {
          ctx.beginPath();
          ctx.roundRect(x + bt / 2, y + bt / 2, w - bt, h - bt, radius);
          ctx.stroke();
        } else {
          ctx.strokeRect(x + bt / 2, y + bt / 2, w - bt, h - bt);
        }
      } else {
        if (bt > 0 && cs.borderTopStyle !== "none") { ctx.fillStyle = cs.borderTopColor; ctx.fillRect(x, y, w, bt); }
        if (bb > 0 && cs.borderBottomStyle !== "none") { ctx.fillStyle = cs.borderBottomColor; ctx.fillRect(x, y + h - bb, w, bb); }
        if (bl > 0 && cs.borderLeftStyle !== "none") { ctx.fillStyle = cs.borderLeftColor; ctx.fillRect(x, y, bl, h); }
        if (br > 0 && cs.borderRightStyle !== "none") { ctx.fillStyle = cs.borderRightColor; ctx.fillRect(x + w - br, y, br, h); }
      }

      if (el instanceof HTMLCanvasElement && el.width > 0 && el.height > 0) {
        try {
          const scale = Math.min(w / el.width, h / el.height);
          const dw = el.width * scale;
          const dh = el.height * scale;
          ctx.drawImage(el, x + (w - dw) / 2, y + (h - dh) / 2, dw, dh);
        } catch { /* Tainted or unavailable canvas; skip cleanly. */ }
        return;
      }

      if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) {
        const txt = el.value || el.placeholder || "";
        if (txt) {
          ctx.font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
          ctx.fillStyle = el.value ? cs.color : cssVar("--fg-tertiary", "#ada99c");
          ctx.textBaseline = "top";
          ctx.fillText(txt, x + (parseFloat(cs.paddingLeft) || 0), y + (parseFloat(cs.paddingTop) || 0) + 2);
        }
        return;
      }

      const clipsOverflow = (val) => val === "hidden" || val === "clip" || val === "auto" || val === "scroll";
      const clips = clipsOverflow(cs.overflow) || clipsOverflow(cs.overflowX) || clipsOverflow(cs.overflowY);
      if (clips) {
        ctx.save();
        ctx.beginPath();
        ctx.rect(x, y, w, h);
        ctx.clip();
      }

      for (const child of el.childNodes) {
        if (child.nodeType === Node.TEXT_NODE) drawTextNodeExact(ctx, child, originRect);
        else if (child.nodeType === Node.ELEMENT_NODE) paintElement(child);
      }

      if (clips) ctx.restore();
    };

    paintElement(rootEl);
  }

  function backingSize(width, height, maxDim) {
    const rawDpr = Number(window.devicePixelRatio);
    const dpr = Number.isFinite(rawDpr) && rawDpr > 0 ? rawDpr : 1;
    const limit = maxDim > 0 ? maxDim : 4096;
    const scale = Math.min(dpr, limit / Math.max(width, 1), limit / Math.max(height, 1));
    return {
      scale,
      width: Math.max(1, Math.round(width * scale)),
      height: Math.max(1, Math.round(height * scale)),
    };
  }

  function createGlRenderer(canvas) {
    let gl;
    try {
      gl = canvas.getContext("webgl", { alpha: false, antialias: false, preserveDrawingBuffer: true });
    } catch {
      return null;
    }
    if (!gl) return null;

    const compile = (type, src) => {
      const shader = gl.createShader(type);
      if (!shader) return null;
      gl.shaderSource(shader, src);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
        gl.deleteShader(shader);
        return null;
      }
      return shader;
    };

    const vs = compile(gl.VERTEX_SHADER, VERT_SRC);
    const fs = compile(gl.FRAGMENT_SHADER, FRAG_SRC);
    if (!vs || !fs) return null;

    const prog = gl.createProgram();
    if (!prog) return null;
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
      gl.deleteProgram(prog);
      return null;
    }

    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    const posLoc = gl.getAttribLocation(prog, "a_pos");
    const tex = gl.createTexture();
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);

    const uTex = gl.getUniformLocation(prog, "u_tex");
    const uProgress = gl.getUniformLocation(prog, "u_progress");
    const uBg = gl.getUniformLocation(prog, "u_bg");
    const uAccent = gl.getUniformLocation(prog, "u_accent");
    const uRes = gl.getUniformLocation(prog, "u_res");

    const maxTex = gl.getParameter(gl.MAX_TEXTURE_SIZE) || 4096;
    const maxVp = gl.getParameter(gl.MAX_VIEWPORT_DIMS);
    const maxDim = Math.max(1, Math.min(maxTex, maxVp ? maxVp[0] : maxTex, maxVp ? maxVp[1] : maxTex));
    if (typeof gl.disable === "function") {
      gl.disable(gl.SCISSOR_TEST);
      gl.disable(gl.DEPTH_TEST);
      gl.disable(gl.CULL_FACE);
    }

    // Keep the drawing buffer matched to the visible CSS box at current DPR
    // so WebGL never clips to a stale or default 300x150 sub-rectangle.
    const syncBuffer = (fallbackWidth, fallbackHeight) => {
      const rect = canvas.getBoundingClientRect();
      let targetW;
      let targetH;
      if (rect.width >= 2 && rect.height >= 2) {
        const sized = backingSize(rect.width, rect.height, maxDim);
        targetW = sized.width;
        targetH = sized.height;
      } else {
        targetW = Math.min(maxDim, Math.max(1, fallbackWidth || canvas.width || 1));
        targetH = Math.min(maxDim, Math.max(1, fallbackHeight || canvas.height || 1));
      }
      if (canvas.width !== targetW || canvas.height !== targetH) {
        canvas.width = targetW;
        canvas.height = targetH;
      }
    };

    return {
      maxDimension: () => maxDim,
      isLost: () => typeof gl.isContextLost === "function" && gl.isContextLost(),
      upload(sourceCanvas) {
        syncBuffer(sourceCanvas.width, sourceCanvas.height);
        if (typeof gl.disable === "function") gl.disable(gl.SCISSOR_TEST);
        gl.viewport(0, 0, gl.drawingBufferWidth, gl.drawingBufferHeight);
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, sourceCanvas);
      },
      draw(progress) {
        if (typeof gl.isContextLost === "function" && gl.isContextLost()) return;
        syncBuffer(canvas.width, canvas.height);
        const w = gl.drawingBufferWidth;
        const h = gl.drawingBufferHeight;
        if (w < 1 || h < 1) return;
        if (typeof gl.disable === "function") gl.disable(gl.SCISSOR_TEST);
        gl.viewport(0, 0, w, h);
        const bg = parseCssColor(cssVar("--bg-base", "#191919"), "#191919");
        const accent = parseCssColor(cssVar("--accent", "#dbd1ad"), "#dbd1ad");
        gl.useProgram(prog);
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.uniform1i(uTex, 0);
        gl.bindBuffer(gl.ARRAY_BUFFER, buf);
        gl.enableVertexAttribArray(posLoc);
        gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);
        gl.uniform1f(uProgress, progress);
        gl.uniform3f(uBg, bg[0], bg[1], bg[2]);
        gl.uniform3f(uAccent, accent[0], accent[1], accent[2]);
        gl.uniform2f(uRes, w, h);
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
      },
    };
  }

  function mount(root) {
    const fxLayer = root.querySelector("[data-suspend-fx]");
    const fxCanvas = root.querySelector("[data-suspend-fx-canvas]");
    const overlay = root.querySelector("[data-suspend-overlay]");
    if (!fxLayer || !fxCanvas || !overlay) return null;

    let glRenderer = null;
    let hasSnapshot = false;
    let rafId = null;
    let progress = 0;
    let pendingOnSettled = null;
    let resizeObserver = null;
    let listeningWindowResize = false;

    function onViewportChange() {
      if (hasSnapshot && glRenderer && !fxLayer.hidden) {
        glRenderer.draw(progress);
      }
    }

    function stopAnimation() {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
    }

    function stopResizeObserver() {
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
      if (listeningWindowResize && typeof window.removeEventListener === "function") {
        window.removeEventListener("resize", onViewportChange);
        listeningWindowResize = false;
      }
    }

    function startResizeObserver() {
      stopResizeObserver();
      if (typeof ResizeObserver === "function") {
        resizeObserver = new ResizeObserver(onViewportChange);
        resizeObserver.observe(fxLayer);
      }
      if (typeof window.addEventListener === "function") {
        window.addEventListener("resize", onViewportChange);
        listeningWindowResize = true;
      }
    }

    fxCanvas.addEventListener("webglcontextlost", (event) => {
      event.preventDefault();
      glRenderer = null;
      hasSnapshot = false;
      fxLayer.hidden = true;
      stopResizeObserver();
    });

    function activePane() {
      const desktop = root.querySelector("[data-desktop-panel]");
      if (desktop && !desktop.hidden) return desktop;
      const panels = root.querySelector("[data-terminal-panels]");
      if (panels && !panels.hidden) return panels;
      return root.querySelector("[data-terminal-empty-state]") || panels || root;
    }

    function capturePane(maxDim) {
      const target = activePane();
      const rect = target.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return null;
      const sized = backingSize(rect.width, rect.height, maxDim);
      const off = document.createElement("canvas");
      off.width = sized.width;
      off.height = sized.height;
      const ctx = off.getContext("2d");
      if (!ctx) return null;
      ctx.scale(sized.scale, sized.scale);
      ctx.fillStyle = cssVar("--bg-base", "#191919");
      ctx.fillRect(0, 0, rect.width, rect.height);
      paintSubtree(ctx, target, rect);
      return off;
    }

    function animate(from, to, durationMs, onDone) {
      stopAnimation();
      if (!glRenderer || !hasSnapshot || reducedMotion() || durationMs <= 0) {
        progress = to;
        if (glRenderer && hasSnapshot) glRenderer.draw(to);
        if (onDone) onDone();
        return;
      }
      const start = performance.now();
      const tick = (now) => {
        const raw = Math.min(1, (now - start) / durationMs);
        const eased = raw < 0.5 ? 4 * raw * raw * raw : 1 - Math.pow(-2 * raw + 2, 3) / 2;
        progress = from + (to - from) * eased;
        glRenderer.draw(progress);
        if (raw < 1) {
          rafId = requestAnimationFrame(tick);
        } else {
          rafId = null;
          if (onDone) onDone();
        }
      };
      rafId = requestAnimationFrame(tick);
    }

    function setPaneInert(locked) {
      const panels = root.querySelector("[data-terminal-panels]");
      const desktop = root.querySelector("[data-desktop-panel]");
      const empty = root.querySelector("[data-terminal-empty-state]");
      if (panels) panels.inert = locked;
      if (desktop) desktop.inert = locked;
      if (empty) empty.inert = locked;
    }

    function freeze(onSettled) {
      // Already frozen (for example suspended -> hibernating): keep the current
      // frosted canvas and overlay visible with zero un-frost jump (#7010).
      if (root.dataset.suspendStage === "suspended") {
        overlay.hidden = false;
        overlay.dataset.visible = "true";
        if (onSettled) onSettled();
        return;
      }
      if (root.dataset.suspendStage === "frosting") {
        if (onSettled) {
          const prev = pendingOnSettled;
          pendingOnSettled = () => { if (prev) prev(); onSettled(); };
        }
        return;
      }
      stopAnimation();
      pendingOnSettled = onSettled || null;
      // Reveal the layer and resolve WebGL's real MAX_TEXTURE_SIZE /
      // MAX_VIEWPORT_DIMS before capturing the active pane so the canvas has a
      // non-zero layout box and the offscreen snapshot matches GPU limits and
      // current devicePixelRatio from the first suspend.
      const target = activePane();
      const targetRect = target.getBoundingClientRect();
      if (targetRect.width >= 2 && targetRect.height >= 2) {
        fxLayer.hidden = false;
        if (!glRenderer || glRenderer.isLost()) {
          const initialSize = backingSize(targetRect.width, targetRect.height, 4096);
          fxCanvas.width = initialSize.width;
          fxCanvas.height = initialSize.height;
          glRenderer = createGlRenderer(fxCanvas);
        }
        const snap = glRenderer ? capturePane(glRenderer.maxDimension()) : null;
        if (glRenderer && snap) {
          glRenderer.upload(snap);
          hasSnapshot = true;
          glRenderer.draw(0);
          startResizeObserver();
        } else {
          fxLayer.hidden = true;
        }
      }
      root.dataset.suspendStage = "frosting";
      setPaneInert(true);
      animate(0, 1, 680, () => {
        root.dataset.suspendStage = "suspended";
        overlay.hidden = false;
        overlay.dataset.visible = "true";
        const cb = pendingOnSettled;
        pendingOnSettled = null;
        if (cb) cb();
      });
    }

    function showColdSuspended() {
      stopAnimation();
      stopResizeObserver();
      pendingOnSettled = null;
      hasSnapshot = false;
      progress = 1;
      fxLayer.hidden = true;
      root.dataset.suspendStage = "suspended";
      setPaneInert(true);
      overlay.hidden = false;
      overlay.dataset.visible = "true";
    }

    function thaw(onDone) {
      // A live update arriving mid-thaw must not restart the animation or drop
      // the pending focus callback (#7075).
      if (root.dataset.suspendStage === "resuming") {
        if (onDone) {
          const prev = pendingOnSettled;
          pendingOnSettled = () => { if (prev) prev(); onDone(); };
        }
        return;
      }
      stopAnimation();
      pendingOnSettled = onDone || null;
      overlay.dataset.visible = "false";
      // Cold-loaded suspended Sandboxes have no pre-suspend canvas; clear
      // directly instead of capturing placeholder empty-state copy (#7010).
      if (!hasSnapshot || !glRenderer || reducedMotion()) {
        const cb = pendingOnSettled;
        clear();
        if (cb) cb();
        return;
      }
      root.dataset.suspendStage = "resuming";
      animate(progress > 0.01 ? progress : 1, 0, 520, () => {
        const cb = pendingOnSettled;
        clear();
        if (cb) cb();
      });
    }

    function clear() {
      stopAnimation();
      stopResizeObserver();
      pendingOnSettled = null;
      hasSnapshot = false;
      progress = 0;
      fxLayer.hidden = true;
      overlay.hidden = true;
      overlay.dataset.visible = "false";
      delete root.dataset.suspendStage;
      setPaneInert(false);
    }

    return Object.freeze({
      freeze,
      thaw,
      showColdSuspended,
      clear,
      isFrozen: () => root.dataset.suspendStage === "frosting" || root.dataset.suspendStage === "suspended" || root.dataset.suspendStage === "resuming",
    });
  }

  globalThis.CodewireSuspendScreen = Object.freeze({ mount });
})();
