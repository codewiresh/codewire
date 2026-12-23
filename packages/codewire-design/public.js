// The public homepage: theme, the steel wire behind the page (WebGL), and one live diagram per section.
// The wire's fragment shader:
const WIRE_SHADER = `
#ifdef GL_FRAGMENT_PRECISION_HIGH
precision highp float;
#else
precision mediump float;
#endif
uniform vec2  uRes;
uniform float uTime, uTan, uRoll, uSpread, uTwist, uFade, uPulse, uWS;   // uWS: spacing of the wires inside a strand (1 = laid tight)
uniform vec3  uCam, uTgt, uBg, uSteel, uSig, uRim, uRainC, uRainH;
uniform float uSoft, uRain, uRainT, uPx;   // uRainT: rain clock, advanced by the speed setting each frame
uniform vec4  uRainG;    // grid in device pixels: left edge, column width, column pitch, glyphs per column
uniform vec2  uRainR;    // row height, page scroll (device pixels)
uniform float uRainN;    // how many grid columns there are
uniform vec3  uHov;      // the unlay under the pointer: where along the rope, how strong (0..1), how wide
uniform vec4  uTrail[24]; // the pointer's recent path: x, page y (device pixels), age in seconds, live
uniform sampler2D uGlyphs;
#define TAU 6.2831853
#define NS 6.0
const float SN = 0.5;
const float RS0 = 1.0 / (1.0 + SN);
const float RSTR = RS0 * SN;
const float RWW = RSTR / 5.0;
const float OMW = 0.16 / RWW;
const float RF = RWW / 3.0;
float h1(float n) { return fract(sin(n * 127.1) * 43758.5453); }
mat2 rot(float a) { float c = cos(a), s = sin(a); return mat2(c, -s, s, c); }
float hash(vec2 p) { return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); }
// digital rain, as in the rope film: glyphs never move; brightness falls down each glyph column as an uneven
// sawtooth with a bright cursor at each drop's head. The glyph cells are laid on the page grid: a whole number of
// glyphs fills each of the twelve columns, the gutters stay clear, and rows sit on the baseline and scroll with the page.
// Returns (trail, head, ripple).
vec3 rainLayer(vec2 p, float t) {
  float x = p.x - uRainG.x, ci = floor(x / uRainG.z), xin = x - ci * uRainG.z;
  if (ci < 0.0 || ci > uRainN - 1.0 || xin >= uRainG.y) return vec3(0.0);
  vec2  cell = vec2(uRainG.y / uRainG.w, uRainR.x);
  vec2  g  = vec2(ci * uRainG.w + xin / cell.x, (p.y + uRainR.y) / cell.y);
  vec2  id = floor(g), f = fract(g);
  float c  = id.x;
  float spd = 5.0 + 10.0 * h1(c * 3.7);
  float P   = 16.0 + 44.0 * h1(c * 5.3);
  float q   = t * spd - id.y + h1(c * 9.1) * 300.0;
  float seg = floor(q / P), lc = q - seg * P;
  float len = P * mix(0.2, 0.95, h1(seg * 1.7 + c * 0.37));
  float on  = step(h1(seg * 4.3 + c * 1.1), 0.78);
  float b   = on * step(lc, len) * (1.0 - lc / len);
  float cur = on * step(lc, 1.0);
  // the pointer's trail: glyphs light up under it, whole cells at a time, and fade out behind it
  vec2  cc = vec2(uRainG.x + ci * uRainG.z + (id.x - ci * uRainG.w + 0.5) * cell.x, (id.y + 0.5) * cell.y);
  float rp = 0.0;
  for (int i = 0; i < 24; i++) {
    vec4 R = uTrail[i];
    if (R.w > 0.0) { float e = length(cc - R.xy) / (cell.y * 1.1), k = 1.0 - R.z / 0.6; rp = max(rp, exp(-e * e) * k * k); }
  }
  float rate = mix(0.25, 2.2, hash(id)) * (1.0 + 6.0 * max(cur, rp));
  float gi   = floor(hash(id * 1.31 + floor(t * rate + hash(id * 7.7)) * 0.173) * 64.0);
  // flush to the column: the first glyph in a column is moved so its ink starts on the column's left line, the last so
  // its ink ends on the right line; the glyphs between stay centred. The atlas carries each glyph's ink edges in G and B.
  vec2  base = vec2(mod(gi, 8.0), floor(gi / 8.0));
  vec2  lr   = texture2D(uGlyphs, (base + 0.5) / 8.0).gb;
  float k = uRainG.w, ix = mod(id.x, k);
  float sx = ix < 0.5 ? lr.x : (ix > k - 1.5 ? lr.y - 1.0 : 0.0);
  float u  = f.x + sx;
  vec2  mg   = 1.0 / cell;
  float edge = step(0.0, u) * step(u, 1.0) * step(mg.y, f.y) * step(f.y, 1.0 - mg.y);
  vec2  guv  = (base + vec2(clamp(u, 0.02, 0.98), clamp(f.y, 0.03, 0.97))) / 8.0;
  float mask = texture2D(uGlyphs, guv).r * edge;
  return vec3(pow(b, 1.7) * mask, cur * mask, rp * mask);
}
float gWire = 0.5, gFil = 1.0;
float ring(vec2 lo, float n, float R, float b, out float id) {
  float a = atan(lo.y, lo.x), m = floor((a - b) * n / TAU + 0.5), bw = 1e9; id = m;
  for (int dm = -1; dm <= 1; dm++) {
    float ph = b + (m + float(dm)) * TAU / n, l = length(lo - R * vec2(cos(ph), sin(ph)));
    if (l < bw) { bw = l; id = m + float(dm); }
  }
  return bw;
}
// the same 6x19 rope as before: six strands laid around the axis, nineteen wires in each, filaments up close
float rope(vec3 p, float lod, float pixT, out vec4 info) {
  // under the pointer the rope unlays: the strands ease outward and the wires in them part, then lay back as it moves on
  float hx = (p.x - uHov.x) / uHov.z, hb = max(uHov.y, 0.0) * exp(-hx * hx), sp = uSpread + hb * 0.36, ws = uWS + hb * 0.18;
  vec2 cs = p.yz; float r = length(cs), rS = RS0 * sp, rB = RSTR * ws, outer = rS + rB, d;
  info = vec4(p.x, 1.0, 0.0, 1.0);
  if (r > outer + 0.3) return r - outer;
  float base = p.x * 0.42 * uTwist / RS0, ang = atan(cs.y, cs.x), k = floor((ang - base) * NS / TAU + 0.5);
  float best = 1e9, sid = 0.0; vec2 off = vec2(0.0);
  for (int dk = -1; dk <= 1; dk++) {
    float kk = k + float(dk), phi = base + kk * TAU / NS; vec2 o = cs - rS * vec2(cos(phi), sin(phi)); float dd = length(o);
    if (dd < best) { best = dd; sid = kk; off = o; }
  }
  float dStrand = best - rB, dWire = dStrand;
  if (lod < 0.999 && dStrand < RWW * 2.5) {
    vec2 lo = rot(base + sid * TAU / NS) * off;
    float bw = -p.x * OMW + mod(sid, NS) * 1.7, rl = length(lo), io, ii;
    float dOut = ring(lo, 12.0, 4.0 * RWW * ws, bw, io) - RWW;
    float dIn = ring(lo, 6.0, 2.0 * RWW * ws, bw + 0.26, ii) - RWW;
    dWire = min(dOut, min(dIn, rl - RWW));
    float wid = dWire == dOut ? mod(io, 12.0) : dWire == dIn ? 12.0 + mod(ii, 6.0) : 19.0;
    gWire = h1(mod(sid, NS) * 31.7 + wid * 3.13 + 0.5);
    float lodF = smoothstep(0.25, 0.6, pixT / RF); gFil = 1.0;
    if (lodF < 0.999 && dWire < RWW * 0.5) {
      vec2 wc = dWire == dOut ? 4.0 * RWW * ws * vec2(cos(bw + io * TAU / 12.0), sin(bw + io * TAU / 12.0))
              : dWire == dIn ? 2.0 * RWW * ws * vec2(cos(bw + 0.26 + ii * TAU / 6.0), sin(bw + 0.26 + ii * TAU / 6.0)) : vec2(0.0);
      vec2 lf = lo - wc; float fid;
      float dF = min(ring(lf, 6.0, 2.0 * RF, p.x * 0.16 / RF * 1.6 + wid * 0.9, fid) - RF, length(lf) - RF);
      gFil = mix(smoothstep(2.15 * RF, 2.9 * RF, length(lf)), 1.0, lodF);
      dWire = mix(dF, dWire, lodF);
    }
    info.w = mix(clamp((rl - 3.0 * RWW) / (2.0 * RWW), 0.0, 1.0), 1.0, smoothstep(1.0, 1.6, ws));
  }
  d = mix(dWire, dStrand, lod) * (0.8 - 0.25 * hb);   // shorter steps where the lay changes along the rope
  float c1 = clamp((r - (rS - RSTR * 0.1)) / (RSTR * 1.1), 0.0, 1.0);
  info.yz = vec2(mix(c1, 1.0, smoothstep(1.3, 2.2, sp)), mod(sid, NS));
  return d;
}
void main() {
  vec2 uv = (gl_FragCoord.xy - 0.5 * uRes) / uRes.y * 2.0;
  vec3 fw = normalize(uTgt - uCam), rt = normalize(cross(fw, vec3(0.0, 1.0, 0.0))), up = cross(rt, fw);
  vec3 rd = normalize(fw + (uv.x * rt + uv.y * up) * uTan), ro = uCam;
  mat2 R = rot(uRoll); ro.xy = R * ro.xy; rd.xy = R * rd.xy;      // the rope lies at an angle across the page
  float pix = 2.0 * uTan / uRes.y;
  vec3 rainCol = vec3(0.0);
  float rainA = 0.0;
  if (uRain > 0.0) {
    vec3 r = rainLayer(vec2(gl_FragCoord.x, uRes.y - gl_FragCoord.y), uRainT);
    float a1 = clamp(r.x, 0.0, 1.0) * uRain;
    float a2 = clamp(r.y, 0.0, 1.0) * uRain;
    float a3 = clamp(r.z, 0.0, 1.0) * clamp(uRain * 1.5 + 0.1, 0.0, 0.55);
    rainA = clamp(max(max(a1, a2), a3), 0.0, 1.0);
    rainCol = mix(uRainC, uRainH, clamp((a2 + a3) / max(rainA, 0.001), 0.0, 1.0));
  }
  vec3 outRgb = rainCol * rainA;
  float outA = rainA;
  float Rb = RS0 * uSpread + RSTR * uWS + 0.35 + max(uHov.y, 0.0) * (RS0 * 0.36 + RSTR * 0.18);
  float a = dot(rd.yz, rd.yz), b = dot(ro.yz, rd.yz), c = dot(ro.yz, ro.yz) - Rb * Rb, disc = b * b - a * c;
  if (disc > 0.0 && uFade < 0.995) {
    float sq = sqrt(disc), t = max(0.0, (-b - sq) / a), tOut = (-b + sq) / a; bool hit = false; vec4 info = vec4(0.0);
    for (int i = 0; i < 170; i++) {
      vec3 p = ro + rd * t;
      float lod = smoothstep(0.3, 0.7, pix * t / RWW), d = rope(p, lod, pix * t, info);
      if (d < 0.0006 * t + 0.0004) { hit = true; break; }
      t += d; if (t > tOut || t > 80.0) break;
    }
    if (hit) {
      vec3 p = ro + rd * t; float lod = smoothstep(0.3, 0.7, pix * t / RWW), e = 0.0007 + 0.0004 * t; vec4 dm;
      // the normal from four samples round a tetrahedron, in a loop: the driver keeps one copy of rope() rather than
      // four inlined ones, which is most of this shader's compile time on a first visit
      const vec2 k = vec2(1.0, -1.0); vec3 n = vec3(0.0);
      for (int j = 0; j < 4; j++) { vec3 kj = j == 0 ? k.xyy : j == 1 ? k.yyx : j == 2 ? k.yxy : k.xxx; n += kj * rope(p + kj * e, lod, pix * t, dm); }
      n = normalize(n);
      // the same lighting and texture as the rope film: key from the upper left, a coloured rim from behind,
      // every wire a slightly different steel, grime down in the grooves
      vec3 L1 = normalize(vec3(-0.45, 0.85, 0.55)), L2 = normalize(vec3(0.75, 0.1, -0.65)), hv = normalize(L1 - rd), rf = reflect(rd, n);
      float ao = mix(mix(0.2, 0.42, uSoft), 1.0, info.y) * mix(mix(0.28, 0.6, uSoft), 1.0, info.w) * mix(0.45, 1.0, gFil);
      float dif = clamp(dot(n, L1) * 0.6 + 0.4, 0.0, 1.0);
      float sp = pow(max(dot(n, hv), 0.0), mix(110.0, 30.0, uSoft)) * mix(1.6, 0.75, uSoft) + pow(max(dot(n, hv), 0.0), 8.0) * mix(0.1, 0.16, uSoft);
      float rim = pow(clamp(dot(n, L2), 0.0, 1.0), 1.4), fre = pow(1.0 - abs(dot(n, rd)), 3.0);
      vec3 env = mix(vec3(0.016, 0.032, 0.032), uRim * 0.3, smoothstep(-0.2, 0.9, rf.y));
      float wv = gWire;
      vec3 steel = uSteel * (0.8 + 0.34 * wv) * mix(vec3(1.0), vec3(1.06, 1.0, 0.9), step(0.78, fract(wv * 7.3)));
      steel *= 0.9 + 0.1 * sin(p.x * (2.0 + 3.0 * wv) + wv * 40.0);
      sp *= 0.6 + 0.8 * fract(wv * 13.7);
      vec3 cc = steel * (0.03 + 0.78 * dif) * ao * ao + vec3(1.0, 0.98, 0.94) * sp * ao + uRim * rim * 0.45 * ao + env * fre * 0.8 * ao;
      cc *= mix(vec3(0.52, 0.48, 0.42), vec3(1.0), smoothstep(0.02, 0.45, info.y) * 0.85 + 0.15);
      // a live signal now and then, running along one strand
      float ph = fract(p.x * 0.05 - uTime * 0.09 + h1(info.z) * 3.0);
      cc = mix(cc, uSig * (0.6 + 0.6 * dif), uPulse * step(info.z, 0.5) * smoothstep(0.975, 0.99, ph) * (1.0 - smoothstep(0.995, 1.0, ph)) * info.w);
      cc = 1.0 - exp(-cc * 1.35);
      float fog = 1.0 - exp(-max(t - 4.0, 0.0) * 0.035);
      // the rain is the back layer: the wire covers it, and only lets it through as the wire itself fades out
      float fd = clamp(fog + uFade, 0.0, 1.0);
      float wireA = 1.0 - fd;
      float bgRainA = rainA * (fd * fd * fd);
      outRgb = cc * wireA + rainCol * bgRainA * (1.0 - wireA);
      outA = wireA + bgRainA * (1.0 - wireA);
    }
  }
  gl_FragColor = vec4(outRgb, outA);
}
`;

(async () => {
  document.documentElement.classList.add('js');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const lastEntry = (es) => es[es.length - 1];
  const webgl = (canvas, opts) => { const c = canvas.getContext('webgl', opts); c?.getExtension('KHR_parallel_shader_compile'); return c; };
  const linked = async (c, pr) => {
    const par = c.getExtension('KHR_parallel_shader_compile');
    if (par) while (!c.isContextLost() && !c.getProgramParameter(pr, par.COMPLETION_STATUS_KHR)) await new Promise(requestAnimationFrame);
    return !c.isContextLost() && Boolean(c.getProgramParameter(pr, c.LINK_STATUS));
  };
  const NS_SVG = 'http://www.w3.org/2000/svg';
  const el = (tag, attrs, parent) => {
    const e = document.createElementNS(NS_SVG, tag);
    for (const k in attrs) {
      const v = attrs[k];
      if ((k === 'fill' || k === 'stroke') && String(v).startsWith('var(')) e.style[k] = v;
      else e.setAttribute(k, v);
    }
    if (parent) parent.appendChild(e);
    return e;
  };
  const appendTokens = (parent, tokens) => {
    for (const tok of tokens) {
      if (typeof tok === 'string') parent.appendChild(document.createTextNode(tok));
      else {
        const node = document.createElement(tok[0]);
        if (tok[1]) node.className = tok[1];
        node.textContent = tok[2];
        parent.appendChild(node);
      }
    }
  };

  /* ---------- theme & rain ---------- */
  const root = document.documentElement, mqDark = matchMedia('(prefers-color-scheme: dark)');
  const RKEY = 'codewire-rain';
  const choice = () => root.getAttribute('data-theme') || 'system';
  const resolved = () => (choice() === 'system' ? (mqDark.matches ? 'dark' : 'light') : choice());
  const PALETTE = { paper: '--paper', ink: '--ink', signal: '--signal', rain: '--wire-rain', steel: '--wire-steel', rim: '--wire-rim' };
  const palette = () => {
    const cs = getComputedStyle(document.body);
    return Object.fromEntries(Object.entries(PALETTE).map(([k, name]) => [k, cs.getPropertyValue(name).trim()]));
  };
  const a01 = (h) => (String(h).length > 7 ? parseInt(String(h).slice(7, 9), 16) / 255 : 1);
  const LOOK = { fx: { rain: 1, rainSize: 23, rainSpeed: 0.7, ripple: 1 }, soft: 0.65 };
  try { const r = localStorage.getItem(RKEY); if (r != null) LOOK.fx.rain = +r ? 1 : 0; } catch (e) {}
  const onLook = [];
  const applyLook = () => {
    const rb = $('#rainBtn');
    if (rb) {
      rb.setAttribute('aria-pressed', String(!!LOOK.fx.rain));
      rb.setAttribute('aria-label', 'Matrix rain: ' + (LOOK.fx.rain ? 'on' : 'off'));
    }
    const c = palette();
    onLook.forEach((f) => f(c));
  };
  document.addEventListener('codewire:themechange', () => applyLook());
  mqDark.addEventListener('change', () => { if (choice() === 'system') applyLook(); });
  $('#rainBtn')?.addEventListener('click', () => {
    LOOK.fx.rain = LOOK.fx.rain ? 0 : 1;
    try { localStorage.setItem(RKEY, LOOK.fx.rain); } catch (e) {}
    applyLook();
  });
  applyLook();

  /* ---------- pointer-reactive liquid-chrome button sheen (disabled on flat-button public pages) ---------- */
  if (!reduce && document.body.dataset.route !== 'home' && document.body.dataset.route !== 'pricing' && document.body.dataset.route !== 'clusters') {
    const CHROME_SEL = '.pill, .float-nav .nav-cta, .hero-install-bar .mini-copy, .cw-hero-arrow';
    const tracked = new Map();
    let raf = 0;
    const ensure = (el) => {
      let s = tracked.get(el);
      if (!s) {
        s = { x: 26, y: 18, tx: 26, ty: 18 };
        tracked.set(el, s);
      }
      return s;
    };
    const tick = () => {
      raf = 0;
      let moving = false;
      tracked.forEach((s, el) => {
        s.x += (s.tx - s.x) * 0.26;
        s.y += (s.ty - s.y) * 0.26;
        el.style.setProperty('--mx', `${s.x.toFixed(1)}%`);
        el.style.setProperty('--my', `${s.y.toFixed(1)}%`);
        if (Math.abs(s.tx - s.x) > 0.15 || Math.abs(s.ty - s.y) > 0.15) moving = true;
      });
      if (moving) raf = requestAnimationFrame(tick);
    };
    const kick = () => { if (!raf) raf = requestAnimationFrame(tick); };
    document.addEventListener('pointermove', (e) => {
      if (e.pointerType === 'touch') return;
      const btn = e.target instanceof Element ? e.target.closest(CHROME_SEL) : null;
      if (btn) {
        const r = btn.getBoundingClientRect();
        if (r.width > 0 && r.height > 0) {
          const s = ensure(btn);
          s.tx = Math.max(0, Math.min(100, ((e.clientX - r.left) / r.width) * 100));
          s.ty = Math.max(0, Math.min(100, ((e.clientY - r.top) / r.height) * 100));
          kick();
        }
      }
      tracked.forEach((s, el) => {
        if (el !== btn) {
          const r = el.getBoundingClientRect();
          const pad = 110;
          if (e.clientX >= r.left - pad && e.clientX <= r.right + pad && e.clientY >= r.top - pad && e.clientY <= r.bottom + pad && r.width > 0 && r.height > 0) {
            s.tx = Math.max(-20, Math.min(120, ((e.clientX - r.left) / r.width) * 100));
            s.ty = Math.max(-20, Math.min(120, ((e.clientY - r.top) / r.height) * 100));
          } else {
            s.tx = 26;
            s.ty = 18;
          }
          kick();
        }
      });
    }, { passive: true });
    document.addEventListener('pointerleave', () => {
      tracked.forEach((s) => { s.tx = 26; s.ty = 18; });
      kick();
    });
  }

  /* ---------- floating nav scroll state, mobile menu & monumental footer wordmark ---------- */
  const floatNav = $('#floatNav');
  if (floatNav) {
    const syncNav = () => floatNav.classList.toggle('scrolled', scrollY > 220);
    addEventListener('scroll', syncNav, { passive: true });
    syncNav();
  }
  const menu = $('#menu'), menuBtn = $('#menuBtn');
  if (menu && menuBtn && !menuBtn.dataset.cwBound) {
    menuBtn.dataset.cwBound = '1';
    menuBtn.addEventListener('click', () => {
      const open = !menu.classList.contains('open');
      menu.classList.toggle('open', open);
      menuBtn.setAttribute('aria-expanded', String(open));
    });
    $$('#menu a').forEach((a) => a.addEventListener('click', () => {
      menu.classList.remove('open');
      menuBtn.setAttribute('aria-expanded', 'false');
    }));
  }
  const footMark = $('.footer-wordmark');
  if (footMark) {
    if (reduce) {
      footMark.classList.add('in');
    } else {
      new IntersectionObserver((es) => {
        const entry = lastEntry(es);
        if (entry.isIntersecting) footMark.classList.add('in');
        else if (entry.boundingClientRect.top > innerHeight) footMark.classList.remove('in');
      }, { threshold: 0.05 }).observe(footMark);
    }
  }

  /* ---------- printer's marks on any element carrying .reg ---------- */
  const TARGET = '<svg viewBox="0 0 15 15" fill="none" stroke="currentColor" stroke-width="1"><circle cx="7.5" cy="7.5" r="4.5"/><circle cx="7.5" cy="7.5" r="1.6" fill="currentColor" stroke="none"/><path d="M7.5 0v15M0 7.5h15"/></svg>';
  $$('.reg').forEach((box) => {
    ['tl', 'tr', 'bl', 'br'].forEach((c) => { const m = document.createElement('i'); m.className = 'cm ' + c; m.setAttribute('aria-hidden', 'true'); box.appendChild(m); });
    const t = document.createElement('i'); t.className = 'tg'; t.setAttribute('aria-hidden', 'true'); t.innerHTML = TARGET; box.appendChild(t);
    if (box.dataset.plate) { const pl = document.createElement('i'); pl.className = 'pl'; pl.setAttribute('aria-hidden', 'true'); pl.textContent = box.dataset.plate.toUpperCase(); box.appendChild(pl); }
  });

  /* ---------- copy buttons ---------- */
  const toast = $('#toast');
  const say = (t) => {
    if (!toast) return;
    toast.textContent = t;
    toast.classList.add('on');
    clearTimeout(say.t);
    say.t = setTimeout(() => toast.classList.remove('on'), 1800);
  };
  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return; } catch (_) {}
    const focus = document.activeElement;
    const field = document.createElement('textarea');
    field.value = text;
    field.readOnly = true;
    field.hidden = false;
    field.className = 'cw-copy-fallback';
    document.body.append(field);
    field.select();
    let copied = false;
    try { copied = document.execCommand('copy'); }
    finally { field.remove(); focus?.focus({ preventScroll: true }); }
    if (!copied) throw new Error('Copy failed');
  }
  $$('.cw-site-copy, [data-copy-text]').forEach((button) => {
    if (button.dataset.cwBound) return;
    button.dataset.cwBound = '1';
    button.addEventListener('click', async () => {
      const isPrompt = button.hasAttribute('data-copy-text');
      const payload = button.dataset.copyTarget ? document.getElementById(button.dataset.copyTarget) : button.previousElementSibling;
      const text = isPrompt ? button.dataset.copyText : payload.textContent;
      const label = button.querySelector('[data-copy-label]');
      const idle = button.dataset.copyIdle || (label ? label.textContent : isPrompt ? button.textContent : button.getAttribute('aria-label'));
      const idleAria = button.dataset.copyAria || button.getAttribute('aria-label') || idle;
      button.dataset.copyIdle = idle;
      button.dataset.copyAria = idleAria;
      clearTimeout(button.t);
      try {
        await copyText(text.trim());
        button.classList.add('done');
        button.setAttribute('aria-label', 'Copied');
        if (label) label.textContent = 'Copied';
        else if (isPrompt) button.textContent = 'Copied';
        say('Copied to clipboard');
      } catch (_) {
        button.classList.remove('done');
        button.setAttribute('aria-label', 'Copy failed. Try again');
        if (label) label.textContent = 'Try copying again';
        else if (isPrompt) button.textContent = 'Try copying again';
        say('Could not copy. Please try again.');
      }
      button.t = setTimeout(() => {
        button.classList.remove('done');
        button.setAttribute('aria-label', idleAria);
        if (label) label.textContent = idle;
        else if (isPrompt) button.textContent = idle;
      }, 1600);
    });
  });

  /* ---------- hero live-typing terminal session ---------- */
  {
    const out = $('#heroTermOut');
    const replayBtn = $('#heroTermReplay');
    const heroWin = $('.hero-window');
    if (out && heroWin) {
      const SCRIPT = [
        { type: 'cmd', text: 'cw create --name api --repo github.com/acme/api', pauseAfter: 320 },
        { type: 'out', tokens: [['span', 'ok', '✓'], ' Environment ', ['strong', '', 'api'], ' created · cloud VM (2 vCPU · 8 GiB · 120 GiB)'], delay: 240 },
        { type: 'out', tokens: [['span', 'dim', '  SSH verified · egress policy armed · ready in 440 ms'], '\n'], delay: 220 },
        { type: 'cmd', text: 'cw run claude --in api -- "add idempotency keys & run docker tests"', pauseAfter: 380 },
        { type: 'out', tokens: [['span', 'ok', '✓'], ' Attached to ', ['strong', '', 'api/claude'], ' · credential proxy active'], delay: 220 },
        { type: 'out', tokens: [['span', 'dim', '  ● Read(src/payments/charge.ts) · 214 lines']], delay: 420 },
        { type: 'out', tokens: [['span', 'dim', '  ● Edit(src/payments/charge.ts) · '], ['span', 'add', '+38'], ' ', ['span', 'del', '−6']], delay: 480 },
        { type: 'out', tokens: [['span', 'dim', '  ● Bash(docker compose up -d postgres && pytest -q)']], delay: 520 },
        { type: 'out', tokens: ['    ', ['span', 'ok', '✓ 18 passed in 1.42s'], '\n'], delay: 360 },
        { type: 'cmd', text: 'cw ports api --publish 3000 --label web', pauseAfter: 280 },
        { type: 'out', tokens: [['span', 'ok', '✓'], ' Port 3000 published · ', ['span', 'sig', 'https://web-28b97-acme.cwpreview.sh']], delay: 260 },
      ];
      let runId = 0, heroVis = true, timers = [];
      const clearTimers = () => { timers.forEach(clearTimeout); timers = []; };
      const wait = (ms, id) => new Promise((res) => {
        const t = setTimeout(() => res(id === runId), ms);
        timers.push(t);
      });
      const makeCursor = (typing) => {
        const c = document.createElement('span');
        c.className = typing ? 'win-cur typing' : 'win-cur';
        return c;
      };
      const renderFull = () => {
        const frag = document.createDocumentFragment();
        SCRIPT.forEach((step, idx) => {
          if (idx > 0) frag.appendChild(document.createTextNode('\n'));
          if (step.type === 'cmd') appendTokens(frag, [['span', 'p', '$ '], step.text]);
          else appendTokens(frag, step.tokens);
        });
        frag.appendChild(document.createTextNode('\n'));
        appendTokens(frag, [['span', 'p', '$ ']]);
        frag.appendChild(makeCursor(false));
        out.replaceChildren(frag);
      };
      const pane = out.parentElement;
      const keepBottom = () => { if (pane) pane.scrollTop = pane.scrollHeight; };
      const play = async () => {
        if (reduce) { renderFull(); return; }
        clearTimers();
        const id = ++runId;
        out.replaceChildren();
        if (pane) pane.scrollTop = 0;
        const cursor = makeCursor(false);
        const promptSpan = document.createElement('span');
        promptSpan.className = 'p';
        promptSpan.textContent = '$ ';
        out.append(promptSpan, cursor);
        if (!(await wait(550, id))) return;

        for (const step of SCRIPT) {
          while ((!heroVis || document.hidden) && id === runId) { if (!(await wait(200, id))) return; }
          if (id !== runId) return;
          if (step.type === 'cmd') {
            if (!cursor.previousSibling || cursor.previousSibling.textContent !== '$ ') {
              const p = document.createElement('span'); p.className = 'p'; p.textContent = '$ ';
              cursor.before(p);
            }
            const cmdNode = document.createTextNode('');
            cursor.before(cmdNode);
            const t0 = performance.now();
            const charMs = 24;
            cursor.className = 'win-cur typing';
            while (true) {
              const n = Math.min(step.text.length, Math.floor((performance.now() - t0) / charMs) + 1);
              cmdNode.textContent = step.text.slice(0, n);
              keepBottom();
              if (n >= step.text.length) break;
              if (!(await wait(22, id))) return;
            }
            cursor.className = 'win-cur';
            if (!(await wait(step.pauseAfter || 240, id))) return;
            cursor.before(document.createTextNode('\n'));
            keepBottom();
          } else {
            if (!(await wait(step.delay || 240, id))) return;
            const frag = document.createDocumentFragment();
            appendTokens(frag, step.tokens);
            frag.appendChild(document.createTextNode('\n'));
            cursor.before(frag);
            keepBottom();
          }
        }
        const endPrompt = document.createElement('span'); endPrompt.className = 'p'; endPrompt.textContent = '$ ';
        cursor.before(endPrompt);
        keepBottom();
        if (!(await wait(5200, id))) return;
        while ((!heroVis || document.hidden) && id === runId) { if (!(await wait(200, id))) return; }
        if (id === runId) play();
      };
      new IntersectionObserver((es) => { heroVis = lastEntry(es).isIntersecting; }).observe(heroWin);
      replayBtn?.addEventListener('click', play);
      play();
    }
  }

  /* ---------- 1080p desktop demo video controls (replay + fullscreen + visibility autoplay) ---------- */
  {
    const heroVideo = $('#heroDesktopVideo');
    const videoReplayBtn = $('#heroVideoReplay');
    const fsBtn = $('#heroVideoFullscreen');
    if (heroVideo) {
      let videoVis = false;
      const syncVideo = () => {
        if (reduce) {
          heroVideo.removeAttribute('autoplay');
          heroVideo.pause();
          return;
        }
        if (videoVis && !document.hidden) heroVideo.play().catch(() => {});
        else heroVideo.pause();
      };
      videoReplayBtn?.addEventListener('click', () => {
        heroVideo.currentTime = 0;
        heroVideo.play().catch(() => {});
      });
      fsBtn?.addEventListener('click', () => {
        if (heroVideo.requestFullscreen) heroVideo.requestFullscreen().catch(() => {});
        else if (heroVideo.webkitEnterFullscreen) heroVideo.webkitEnterFullscreen();
      });
      new IntersectionObserver((es) => {
        videoVis = lastEntry(es).isIntersecting;
        syncVideo();
      }, { threshold: 0.1 }).observe(heroVideo);
      document.addEventListener('visibilitychange', syncVideo);
    }
  }

  /* ---------- local / cloud mini terminal fade ---------- */
  {
    const miniTerm = $('.mini-term[data-where]');
    if (miniTerm && !reduce) {
      const flag = $('.where-flag', miniTerm);
      const locals = $$('.where-local', miniTerm);
      const clouds = $$('.where-cloud', miniTerm);
      let isCloud = false;
      let visible = false;
      let raf = 0;
      let lastFlip = 0;
      const sync = () => {
        miniTerm.dataset.where = isCloud ? 'cloud' : 'local';
        if (flag) flag.setAttribute('aria-hidden', String(isCloud));
        for (const el of locals) el.setAttribute('aria-hidden', String(isCloud));
        for (const el of clouds) el.setAttribute('aria-hidden', String(!isCloud));
      };
      const loop = (now) => {
        if (!visible || document.hidden) { raf = 0; return; }
        if (!lastFlip) lastFlip = now;
        if (now - lastFlip >= 3000) {
          lastFlip = now;
          isCloud = !isCloud;
          sync();
        }
        raf = requestAnimationFrame(loop);
      };
      const syncMiniTerm = () => {
        if (visible && !document.hidden) {
          if (!raf) { lastFlip = 0; raf = requestAnimationFrame(loop); }
        } else if (raf) {
          cancelAnimationFrame(raf);
          raf = 0;
        }
      };
      new IntersectionObserver((es) => {
        visible = lastEntry(es).isIntersecting;
        syncMiniTerm();
      }, { threshold: 0 }).observe(miniTerm);
      document.addEventListener('visibilitychange', syncMiniTerm);
      addEventListener('pageshow', syncMiniTerm);
    }
  }

  /* ---------- interactive workbench (CLI, previews, forks & SDKs) ---------- */
  {
    const wbSec = $('#workbench');
    if (wbSec) {
      const WB_TITLES = {
        create: 'Terminal · cw create & run',
        preview: 'Live preview · cw ports --publish',
        fork: 'Live forks · cw checkpoint & fork',
        sdk: 'Programmatic sandboxes · SDKs',
      };
      const wbSlides = $$('.wb-slide', wbSec);
      const wbDots = $$('.cw-wb-dot', wbSec);
      const wbViews = $$('.wb-view', wbSec);
      const WB_DURATION = 5200;
      let wbIndex = 0, wbElapsed = 0, wbLast = 0, wbVis = false, wbHover = false, wbManualUntil = 0, wbRaf = 0;

      const setWorkbench = (index, manual) => {
        wbIndex = (index + wbSlides.length) % wbSlides.length;
        wbElapsed = 0;
        if (manual) wbManualUntil = performance.now() + 18000;
        const activeSlide = wbSlides[wbIndex];
        const k = activeSlide.dataset.wb;
        wbSlides.forEach((sl, i) => {
          const on = i === wbIndex;
          sl.classList.toggle('active', on);
          if (sl.getAttribute('role') === 'tab') sl.setAttribute('aria-selected', String(on));
          const barFill = $('.ca-wb-bar-fill', sl);
          if (barFill) barFill.style.height = (on && (reduce || manual)) ? '100%' : '0%';
        });
        wbDots.forEach((dot, i) => {
          const on = i === wbIndex;
          dot.classList.toggle('active', on);
          dot.setAttribute('aria-selected', String(on));
          const fill = $('.wb-dot-fill', dot);
          if (fill) fill.style.width = (on && reduce) ? '100%' : '0%';
        });
        wbViews.forEach((v) => v.classList.toggle('active', v.dataset.wbView === k));
        const titleEl = $('#wbStageTitle');
        if (titleEl) titleEl.textContent = WB_TITLES[k] || 'Codewire';
        const tabsEl = $('#sdkTabs');
        if (tabsEl) tabsEl.hidden = k !== 'sdk';
        const stageEl = $('.wb-stage', wbSec);
        if (stageEl) stageEl.dataset.wbActive = k;
      };

      const wbTick = (now) => {
        wbRaf = 0;
        if (!wbVis || document.hidden) { wbLast = 0; return; }
        const dt = wbLast ? Math.max(0, Math.min(100, now - wbLast)) : 0;
        wbLast = now;
        const activeFill = wbDots[wbIndex] ? $('.wb-dot-fill', wbDots[wbIndex]) : null;
        const activeBar = wbSlides[wbIndex] ? $('.ca-wb-bar-fill', wbSlides[wbIndex]) : null;
        if (!wbHover && now > wbManualUntil) {
          wbElapsed += dt;
          const pct = Math.min(100, (wbElapsed / WB_DURATION) * 100).toFixed(1) + '%';
          if (activeFill) activeFill.style.width = pct;
          if (activeBar) activeBar.style.height = pct;
          if (wbElapsed >= WB_DURATION) setWorkbench(wbIndex + 1, false);
        } else if (now <= wbManualUntil) {
          if (activeFill) activeFill.style.width = '100%';
          if (activeBar) activeBar.style.height = '100%';
        }
        wbRaf = requestAnimationFrame(wbTick);
      };
      const syncWb = () => {
        if (wbRaf) { cancelAnimationFrame(wbRaf); wbRaf = 0; }
        wbLast = 0;
        if (!reduce && wbVis && !document.hidden) wbRaf = requestAnimationFrame(wbTick);
      };

      wbSlides.forEach((sl, idx) => {
        if (sl.matches('button, [role="tab"]')) {
          sl.addEventListener('click', () => { setWorkbench(idx, true); syncWb(); });
        }
      });
      wbDots.forEach((dot, idx) => {
        dot.addEventListener('click', () => { setWorkbench(idx, true); syncWb(); });
      });
      wbSec.addEventListener('pointerenter', (e) => { if (e.pointerType === 'mouse') wbHover = true; });
      wbSec.addEventListener('pointerleave', (e) => { if (e.pointerType === 'mouse') { wbHover = false; wbLast = 0; syncWb(); } });
      new IntersectionObserver((es) => { wbVis = lastEntry(es).isIntersecting; syncWb(); }, { threshold: 0 }).observe(wbSec);
      document.addEventListener('visibilitychange', syncWb);
      addEventListener('pageshow', syncWb);

      if (reduce) {
        const fill = wbDots[wbIndex] ? $('.wb-dot-fill', wbDots[wbIndex]) : null;
        if (fill) fill.style.width = '100%';
        const bar = wbSlides[wbIndex] ? $('.ca-wb-bar-fill', wbSlides[wbIndex]) : null;
        if (bar) bar.style.height = '100%';
      }

      let previewCount = 3;
      $('#previewCounter')?.addEventListener('click', (e) => {
        previewCount++;
        wbManualUntil = performance.now() + 18000;
        e.currentTarget.textContent = 'Count is ' + previewCount;
      });

      const SDK_TOKENS = {
        py: [
          ['span', 'kw', 'from'], ' codewire ', ['span', 'kw', 'import'], ' ', ['span', 'ty', 'Codewire'], '\n\n',
          'cw = ', ['span', 'ty', 'Codewire'], '()\n',
          'env = cw.environments.', ['span', 'fn', 'create'], '(\n',
          '    name=', ['span', 'str', '"api"'], ',\n',
          '    repo_url=', ['span', 'str', '"https://github.com/acme/api"'], ',\n',
          '    image=', ['span', 'str', '"workspace"'], ',\n',
          '    wait=', ['span', 'num', 'True'], ',\n',
          ')\n',
          'result = env.', ['span', 'fn', 'exec'], '(command=[', ['span', 'str', '"pytest"'], ', ', ['span', 'str', '"-q"'], '])\n',
          'port = env.', ['span', 'fn', 'create_port'], '(port=', ['span', 'num', '3000'], ', label=', ['span', 'str', '"app"'], ')  ', ['span', 'com', '# example.py'],
        ],
        ts: [
          ['span', 'kw', 'import'], ' { ', ['span', 'ty', 'Codewire'], ' } ', ['span', 'kw', 'from'], ' ', ['span', 'str', '"@codewire/sdk"'], ';\n\n',
          ['span', 'kw', 'const'], ' cw = ', ['span', 'kw', 'new'], ' ', ['span', 'ty', 'Codewire'], '();\n',
          ['span', 'kw', 'const'], ' env = ', ['span', 'kw', 'await'], ' cw.environments.', ['span', 'fn', 'create'], '({\n',
          '  name: ', ['span', 'str', '"api"'], ',\n',
          '  repoUrl: ', ['span', 'str', '"https://github.com/acme/api"'], ',\n',
          '  image: ', ['span', 'str', '"workspace"'], ',\n',
          '  wait: ', ['span', 'num', 'true'], ',\n',
          '});\n',
          ['span', 'kw', 'const'], ' result = ', ['span', 'kw', 'await'], ' env.', ['span', 'fn', 'exec'], '([', ['span', 'str', '"npm"'], ', ', ['span', 'str', '"test"'], ']);\n',
          ['span', 'kw', 'const'], ' port = ', ['span', 'kw', 'await'], ' env.', ['span', 'fn', 'createPort'], '({ port: ', ['span', 'num', '3000'], ', label: ', ['span', 'str', '"app"'], ' });  ', ['span', 'com', '// example.ts'],
        ],
        go: [
          'cw, _ := codewire.', ['span', 'fn', 'NewClient'], '()\n',
          'env, _ := cw.Environments.', ['span', 'fn', 'Create'], '(ctx, &codewire.', ['span', 'ty', 'CreateParams'], '{\n',
          '    Name:    ', ['span', 'str', '"api"'], ',\n',
          '    RepoURL: ', ['span', 'str', '"https://github.com/acme/api"'], ',\n',
          '    Image:   ', ['span', 'str', '"workspace"'], ',\n',
          '    Wait:    ', ['span', 'num', 'true'], ',\n',
          '})\n',
          'res, _ := env.', ['span', 'fn', 'Exec'], '(ctx, []', ['span', 'ty', 'string'], '{', ['span', 'str', '"go"'], ', ', ['span', 'str', '"test"'], ', ', ['span', 'str', '"./..."'], '})\n',
          'port, _ := env.', ['span', 'fn', 'CreatePort'], '(ctx, ', ['span', 'num', '3000'], ', ', ['span', 'str', '"app"'], ')  ', ['span', 'com', '// example.go'],
        ],
        rs: [
          ['span', 'kw', 'use'], ' codewire::{', ['span', 'ty', 'Codewire'], ', ', ['span', 'ty', 'CreateEnvironmentRequest'], ', ', ['span', 'ty', 'ExecRequest'], '};\n\n',
          ['span', 'kw', 'let'], ' cw = ', ['span', 'ty', 'Codewire'], '::', ['span', 'fn', 'from_env'], '()?;\n',
          ['span', 'kw', 'let mut'], ' env = cw.', ['span', 'fn', 'create_environment'], '(', ['span', 'ty', 'CreateEnvironmentRequest'], '::default()).', ['span', 'kw', 'await'], '?;\n',
          'env.', ['span', 'fn', 'wait_ready'], '().', ['span', 'kw', 'await'], '?;\n',
          ['span', 'kw', 'let'], ' out = env.', ['span', 'fn', 'exec'], '(', ['span', 'ty', 'ExecRequest'], ' {\n',
          '    command: vec![', ['span', 'str', '"cargo"'], '.into(), ', ['span', 'str', '"test"'], '.into()],\n',
          '    ..Default::default()\n',
          '}).', ['span', 'kw', 'await'], '?;  ', ['span', 'com', '// main.rs'],
        ],
      };
      $$('[data-sdk]', wbSec).forEach((btn) => btn.addEventListener('click', () => {
        wbManualUntil = performance.now() + 18000;
        $$('[data-sdk]', wbSec).forEach((b) => b.classList.toggle('active', b === btn));
        const codeEl = $('#sdkCode');
        const tokens = SDK_TOKENS[btn.dataset.sdk];
        if (codeEl && tokens) {
          const frag = document.createDocumentFragment();
          appendTokens(frag, tokens);
          codeEl.replaceChildren(frag);
        }
      }));
    }
  }

  /* ---------- safety: requests crossing the VM boundary, and the egress check one step at a time ---------- */
  $$('[data-proxy-pair]').forEach((sec) => {
    const figure = $('.cw-proxy-figure', sec), list = $('.cw-proxy-events', sec), cross = $('.cw-cross', sec), halves = $$('.cw-cross-half', sec);
    if (!figure || !list || !cross || halves.length !== 2 || halves.some((half) => !$('.cw-cross-req', half))) return;
    const motion = matchMedia('(prefers-reduced-motion: reduce)');
    const clamp = (n) => Math.max(0, Math.min(1, n)), seg = (t, a, b) => clamp((t - a) / (b - a)), mod = (n, m) => ((n % m) + m) % m;
    const ALLOWED_RUN = 12000, REFUSED_RUN = 9000, TOTAL = ALLOWED_RUN + REFUSED_RUN, STILL = ALLOWED_RUN - 200;
    const TIMES = [[300, 2400], [2600, 4500], [5500, 8000], [8200, 10700]];
    const REQUEST_EVERY = 3000, AGENT_EVERY = 3000;
    const REQUESTS = ['POST /v1/responses', 'GET /v1/models', 'POST /v1/embeddings', 'POST /v1/files'];
    let elapsed = 0, flow = 0, last = 0, frame = 0, visible = false, focused = -1, agent = 0, agentTime = 0, geo = null;

    const events = $$('.cw-proxy-event', list).map((li, index) => {
      const wire = document.createElement('div'); wire.className = 'cw-proxy-wire'; wire.setAttribute('aria-hidden', 'true');
      const svg = el('svg', {}, wire), kind = li.dataset.kind;
      const guide = el('path', { class: 'cw-proxy-guide' }, svg), guideHead = el('path', { class: 'cw-proxy-guide' }, svg);
      const path = el('path', { class: 'cw-proxy-active' }, svg), head = el('path', { class: 'cw-proxy-arrow' }, svg);
      const stop = kind === 'check' ? el('path', { class: 'cw-proxy-stop' }, svg) : null;
      const dot = el('rect', { class: 'cw-proxy-packet', x: -5, y: -3, width: 10, height: 6, rx: 2 }, svg);
      li.appendChild(wire);
      return { li, index, kind, wire, svg, guide, guideHead, path, head, stop, dot, length: 0 };
    });

    const stack = [{ line: 0, copies: halves.map((half) => $('.cw-cross-req', half)) }], blank = stack[0].copies.map((copy) => copy.cloneNode(true));
    const addRequest = () => stack.push({ line: 0, copies: blank.map((copy, i) => halves[i].appendChild(copy.cloneNode(true))) });
    const measure = () => {
      const h = cross.clientHeight, mid = Math.round(h / 2), probe = stack[0].copies[0], height = probe.offsetHeight, token = $('b', probe);
      if (!h || !height || !token) return;
      const rest = mid - probe.clientTop - token.offsetTop + Math.round((parseFloat(getComputedStyle(probe).lineHeight) - token.offsetHeight) / 2);
      const gap = Math.max(height + 32, Math.min(height + 110, rest - 8, h - 20 - height - rest));
      cross.style.setProperty('--proxy-mid', mid + 'px');
      while (stack.length < Math.ceil((h + height) / gap) + 1) addRequest();
      geo = { h, mid, height, rest, gap };
    };
    const stream = () => {
      if (!geo) return;
      const turn = flow / REQUEST_EVERY, part = turn % 1;
      const pos = turn - 0.8 * Math.sin(2 * Math.PI * part) / (2 * Math.PI), used = new Set();
      for (let j = Math.floor(pos - (geo.h - geo.rest) / geo.gap) + 1; ; j++) {
        const y = geo.rest + (pos - j) * geo.gap;
        if (y <= -geo.height) break;
        const item = stack[mod(j, stack.length)], line = mod(j, REQUESTS.length);
        const opacity = String(Math.min(seg(y, -geo.height * 0.6, -geo.height * 0.1), 1 - seg(y, geo.h - geo.height - 10, geo.h - geo.height + 26)));
        used.add(item);
        if (item.line !== line) { item.line = line; item.copies.forEach((copy) => { copy.firstElementChild.textContent = REQUESTS[line]; }); }
        item.copies.forEach((copy, i) => { copy.style.transform = `translate(-50%, ${y - i * geo.mid}px)`; copy.style.opacity = opacity; });
      }
      stack.forEach((item) => { if (!used.has(item)) item.copies.forEach((copy) => { copy.style.opacity = '0'; }); });
    };

    const hostBtns = $$('.cw-egress-host', sec);
    let activeAllowBtn = hostBtns.find((b) => b.dataset.egressAllow === 'true') || null;
    let activeDenyBtn = hostBtns.find((b) => b.dataset.egressAllow === 'false') || null;
    const setHostLabel = (node, host, port) => {
      if (!node) return;
      const pEl = document.createElement('i');
      pEl.textContent = ':' + port;
      node.replaceChildren(document.createTextNode(host), pEl);
    };
    const applyHost = (btn, jump) => {
      const host = btn.dataset.egressHost || '';
      const port = btn.dataset.egressPort || '443';
      const allow = btn.dataset.egressAllow === 'true';
      const hp = host + ':' + port;
      if (allow) {
        activeAllowBtn = btn;
        setHostLabel($('[data-egress-allow-label]', sec), host, port);
        $$('[data-egress-allow-hp]', sec).forEach((n) => { n.textContent = hp; });
        if (jump) elapsed = 0;
      } else {
        activeDenyBtn = btn;
        setHostLabel($('[data-egress-deny-label]', sec), host, port);
        $$('[data-egress-deny-hp]', sec).forEach((n) => { n.textContent = hp; });
        const msg = $('[data-egress-deny-msg]', sec);
        if (msg) msg.textContent = 'Refused: ' + hp + ' (name not allowed)';
        if (jump) elapsed = ALLOWED_RUN;
      }
      if (jump) { last = 0; paint(); }
    };
    hostBtns.forEach((btn) => btn.addEventListener('click', () => applyHost(btn, true)));

    const paint = () => {
      const second = elapsed >= ALLOWED_RUN, at = second ? elapsed - ALLOWED_RUN : elapsed, judged = at >= TIMES[1][1];
      const tone = judged ? (second ? 'no' : 'ok') : '';
      const step = Math.max(0, Math.min(second ? 1 : events.length - 1, TIMES.filter(([start]) => at >= start).length - 1));
      figure.dataset.proxyPhase = (second ? 'b' : 'a') + (judged ? 1 : 0);
      figure.dataset.proxyTone = tone;
      if (hostBtns.length) {
        const curBtn = second ? activeDenyBtn : activeAllowBtn;
        hostBtns.forEach((b) => b.classList.toggle('is-active', b === curBtn));
      }
      if (step !== focused) {
        focused = step;
        list.style.setProperty('--proxy-focus-y', events[step].li.offsetTop + 'px');
        list.style.setProperty('--proxy-focus-h', events[step].li.offsetHeight + 'px');
      }
      events.forEach((e) => {
        const [start, end] = TIMES[e.index], p = second && e.index > 1 ? 0 : seg(at, start, end), halted = second && e.index === 1;
        e.li.dataset.state = e.index < step ? 'done' : e.index === step ? 'current' : 'pending';
        e.li.dataset.tone = e.index && e.index <= step ? tone : '';
        e.path.style.opacity = p > 0 ? '1' : '0';
        e.path.style.strokeDasharray = p === 1 ? 'none' : String(e.length);
        e.path.style.strokeDashoffset = String(e.length * (1 - p));
        e.head.style.opacity = p === 1 && !halted ? '1' : '0';
        if (e.stop) e.stop.style.opacity = p === 1 && halted ? '1' : '0';
        e.dot.style.opacity = p > 0 && p < 1 ? '1' : '0';
        if (p > 0 && p < 1) { const pt = e.path.getPointAtLength(e.length * p); e.dot.setAttribute('transform', `translate(${pt.x} ${pt.y})`); }
      });
      stream();
    };
    const layout = () => {
      events.forEach((e) => {
        const w = e.wire.clientWidth, h = e.wire.clientHeight, self = e.kind === 'check';
        if (!w || !h) return;
        const from = e.kind === 'relay' ? w * 5 / 6 : e.kind === 'ask' ? w / 6 : w / 2, to = e.kind === 'open' ? w * 5 / 6 : e.kind === 'relay' ? w / 6 : w / 2;
        const d = self ? `M${w / 2} 5H${w / 2 + 34}Q${w / 2 + 42} 5 ${w / 2 + 42} 13V${h - 13}Q${w / 2 + 42} ${h - 5} ${w / 2 + 34} ${h - 5}H${w / 2}` : `M${from} ${h / 2}H${to}`;
        const x = self ? w / 2 : to, y = self ? h - 5 : h / 2, arrow = self || to < from ? `M${x + 7} ${y - 4}l-7 4 7 4` : `M${x - 7} ${y - 4}l7 4-7 4`;
        e.svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
        e.guide.setAttribute('d', d); e.path.setAttribute('d', d); e.guideHead.setAttribute('d', arrow); e.head.setAttribute('d', arrow);
        if (e.stop) e.stop.setAttribute('d', `M${x + 12} ${y - 4.5}l9 9m0-9-9 9`);
        e.length = e.path.getTotalLength();
      });
      focused = -1; measure(); paint();
    };

    const slots = $$('.cw-proxy-agent-mark', sec), marks = $$('.cw-handoff-marks svg');
    const rotates = marks.length > 1;
    const showAgent = (index) => {
      agent = mod(index, marks.length); agentTime = 0;
      slots.forEach((slot) => { const mark = marks[agent].cloneNode(true); $('title', mark)?.remove(); slot.replaceChildren(mark); });
    };

    const tick = (now) => {
      const dt = last ? Math.max(0, Math.min(100, now - last)) : 0; last = now;
      elapsed = (elapsed + dt) % TOTAL; flow += dt; agentTime += dt;
      if (rotates && agentTime > AGENT_EVERY) showAgent(agent + 1);
      paint();
      frame = requestAnimationFrame(tick);
    };
    const sync = () => {
      cancelAnimationFrame(frame); frame = 0; last = 0;
      if (motion.matches) { elapsed = STILL; flow = 0; paint(); }
      else if (visible && !document.hidden) frame = requestAnimationFrame(tick);
    };
    sec.dataset.proxyLive = '';
    new ResizeObserver(layout).observe(sec);
    new IntersectionObserver((entries) => { visible = lastEntry(entries).isIntersecting; sync(); }).observe(sec);
    document.addEventListener('visibilitychange', sync);
    addEventListener('pageshow', sync);
    motion.addEventListener('change', sync);
    document.fonts.ready.then(layout);
    layout(); sync();
  });

  /* ---------- speed: warm wake clock, 1:1 real-time 550 ms create sweep, and two drawings revealed in time ---------- */
  $$('[data-speed-trio]').forEach((sec) => {
    const motion = matchMedia('(prefers-reduced-motion: reduce)');
    const clock = $('[data-start-clock]', sec), startFigure = clock && clock.closest('figure'), rungs = startFigure ? $$('[data-at]', startFigure) : [];
    const what = startFigure && $('.cw-start-what', startFigure), restLabel = what ? what.textContent : '';
    const drawings = $$('[data-reveal-clip]', sec).map((rect) => {
      const svg = rect.closest('svg'), figure = svg.closest('figure'), box = svg.getAttribute('viewBox').split(/\s+/).map(Number);
      const clipGroup = $('[clip-path]', svg);
      return { rect, clipGroup, figure, width: box[2], run: parseInt(svg.dataset.revealMs, 10) || 6000, cursor: $('[data-reveal-cursor]', svg), events: $$('[data-at]', figure), elapsed: 0, visible: false, started: false };
    });
    if (!clock || !what || !rungs.length || !drawings.length) return;
    const PER_STAGE = 800, READY = 600, HOLD = 2600, ats = rungs.map((rung) => parseFloat(rung.dataset.at)), RUN = rungs.length * PER_STAGE, LOOP = READY + RUN + HOLD;
    const show = (ms) => (ms >= 100 ? String(Math.round(ms)) : ms.toFixed(1));
    let startElapsed = 0, startVisible = false, startStarted = false, last = 0, frame = 0;
    const paintStart = (still) => {
      const at = still ? LOOP : startElapsed % LOOP, sweep = Math.min(rungs.length, Math.max(0, (at - READY) / PER_STAGE)), timing = !still && sweep < rungs.length;
      let time = ats[ats.length - 1];
      rungs.forEach((rung, i) => {
        const from = i ? ats[i - 1] : 0, p = still ? 1 : Math.min(1, Math.max(0, sweep - i));
        if (timing && i === Math.floor(sweep)) time = from + p * (ats[i] - from);
        rung.style.setProperty('--start-fill', (p * 100).toFixed(1) + '%');
        rung.dataset.state = p >= 1 ? 'done' : p > 0 || (timing && i === Math.floor(sweep)) ? 'current' : 'pending';
      });
      clock.textContent = show(time);
      startFigure.dataset.startState = timing ? 'running' : 'done';
      what.textContent = timing ? what.dataset.startLive : restLabel;
    };
    const paintDrawing = (d, still) => {
      const p = still ? 1 : Math.min(1, (d.elapsed % (d.run + HOLD)) / d.run), x = (p * d.width).toFixed(2);
      d.rect.setAttribute('width', x);
      if (d.clipGroup) {
        const clip = p >= 1 ? 'none' : `inset(0 ${(100 - p * 100).toFixed(2)}% 0 0)`;
        d.clipGroup.style.clipPath = clip;
        d.clipGroup.style.webkitClipPath = clip;
      }
      if (d.cursor) { d.cursor.setAttribute('x1', x); d.cursor.setAttribute('x2', x); }
      if (p < 1) d.figure.dataset.revealLive = ''; else delete d.figure.dataset.revealLive;
      d.events.forEach((li) => { li.dataset.state = p * d.width >= parseFloat(li.dataset.at) ? 'done' : 'pending'; });
    };
    const anyVisible = () => startVisible || drawings.some((d) => d.visible);
    const tick = (now) => {
      const dt = last ? Math.max(0, Math.min(100, now - last)) : 0;
      last = now;
      if (startVisible) { startElapsed += dt; paintStart(false); }
      drawings.forEach((d) => { if (d.visible) { d.elapsed += dt; paintDrawing(d, false); } });
      if (anyVisible() && !document.hidden && !motion.matches) frame = requestAnimationFrame(tick);
      else { frame = 0; last = 0; }
    };
    const sync = () => {
      cancelAnimationFrame(frame); frame = 0; last = 0;
      if (motion.matches) {
        paintStart(true);
        drawings.forEach((d) => paintDrawing(d, true));
      } else if (anyVisible() && !document.hidden) {
        frame = requestAnimationFrame(tick);
      }
    };
    new IntersectionObserver((entries) => {
      startVisible = lastEntry(entries).isIntersecting;
      if (startVisible && !startStarted) { startStarted = true; startElapsed = 0; paintStart(motion.matches); }
      sync();
    }, { threshold: 0 }).observe(startFigure);
    drawings.forEach((d) => {
      new IntersectionObserver((entries) => {
        d.visible = lastEntry(entries).isIntersecting;
        if (d.visible && !d.started) { d.started = true; d.elapsed = 0; paintDrawing(d, motion.matches); }
        sync();
      }, { threshold: 0 }).observe(d.figure);
    });
    document.addEventListener('visibilitychange', sync);
    addEventListener('pageshow', sync);
    motion.addEventListener('change', sync);
    paintStart(true);
    drawings.forEach((d) => paintDrawing(d, true));
    sync();

    const cb = $('[data-create-live]', sec);
    if (cb) {
      const cClock = $('[data-create-clock]', cb);
      const cFill = $('[data-create-fill]', cb);
      const cSteps = $$('[data-create-at]', cb);
      const cReplay = $('[data-create-replay]', cb);
      const cBar = $('[data-create-bar]', cb);
      const C_READY = 500, C_RUN = 550, C_HOLD = 3400, C_LOOP = C_READY + C_RUN + C_HOLD;
      let cElapsed = 0, cLast = 0, cFrame = 0, cVis = false, cStarted = false;
      const paintCreate = (ms, running) => {
        const p = Math.min(1, Math.max(0, ms / C_RUN));
        cFill.style.width = (p * 100).toFixed(1) + '%';
        cClock.textContent = Math.round(ms) + ' ms';
        cb.dataset.createState = running ? 'running' : 'done';
        let firstPending = -1;
        cSteps.forEach((li, i) => {
          const at = parseFloat(li.dataset.createAt);
          if (ms >= at) li.dataset.state = 'done';
          else if (running && firstPending === -1) { firstPending = i; li.dataset.state = 'current'; }
          else li.dataset.state = 'pending';
        });
      };
      const cTick = (now) => {
        const dt = cLast ? Math.max(0, Math.min(100, now - cLast)) : 0;
        cLast = now;
        cElapsed = (cElapsed + dt) % C_LOOP;
        if (cElapsed < C_READY) paintCreate(0, true);
        else if (cElapsed < C_READY + C_RUN) paintCreate(cElapsed - C_READY, true);
        else paintCreate(C_RUN, false);
        if (cVis && !document.hidden && !motion.matches) cFrame = requestAnimationFrame(cTick);
        else { cFrame = 0; cLast = 0; }
      };
      const cSync = () => {
        cancelAnimationFrame(cFrame); cFrame = 0; cLast = 0;
        if (motion.matches) paintCreate(C_RUN, false);
        else if (cVis && !document.hidden) cFrame = requestAnimationFrame(cTick);
      };
      const triggerReplay = () => {
        if (motion.matches) return;
        cStarted = true;
        cElapsed = C_READY;
        cLast = 0;
        paintCreate(0, true);
        if (!cFrame && cVis && !document.hidden) cFrame = requestAnimationFrame(cTick);
      };
      cReplay?.addEventListener('click', triggerReplay);
      cBar?.addEventListener('click', triggerReplay);
      new IntersectionObserver((es) => {
        cVis = lastEntry(es).isIntersecting;
        if (cVis && !cStarted) { cStarted = true; cElapsed = 0; }
        cSync();
      }, { threshold: 0 }).observe(cb);
      document.addEventListener('visibilitychange', cSync);
      addEventListener('pageshow', cSync);
      motion.addEventListener('change', cSync);
      paintCreate(C_RUN, false);
    }
  });

  /* ---------- holographic beta label (#betaC) ---------- */
  {
    let cv = $('#betaC');
    if (cv) {
      const CW = 272, CH = 84, PADR = 6, OY = 4, VIS = 200, R = 14, U0 = CW - VIS, CS = R + VIS + PADR, HS = CH + 2 * OY, SC = 0.72;   // label units; SC scales the whole label down on the page
      const dpr = Math.min(Math.max(devicePixelRatio || 1, 1), 2) * SC, WL = Math.round(CW * dpr), HL = Math.round(CH * dpr), NL = WL * HL, WS = Math.round(CS * dpr), HSP = Math.round(HS * dpr);
      cv.width = WS; cv.height = HSP; cv.style.width = CS * SC + 'px'; cv.style.height = HS * SC + 'px';
      let gl = null, g = null, img = null, px = null;
      const cs = getComputedStyle(document.documentElement), SANS = cs.getPropertyValue('--f-sans').trim() || 'Helvetica, Arial, sans-serif', MONO = cs.getPropertyValue('--f-mono').trim() || 'monospace';
      // the layers are read back once each, so they stay in CPU memory: a GPU canvas makes each getImageData wait on the GPU
      const layer = () => { const c = document.createElement('canvas'); c.width = WL; c.height = HL; const x = c.getContext('2d', { willReadFrequently: true }); x.scale(dpr, dpr); x.fillStyle = x.strokeStyle = '#000'; return [c, x]; };
      const alpha = (c) => { const d = c.getContext('2d').getImageData(0, 0, WL, HL).data, a = new Float32Array(NL); for (let i = 0; i < NL; i++) a[i] = d[i * 4 + 3] / 255; return a; };
      const rrect = (x, X, Y, w, h, r) => { x.beginPath(); x.moveTo(X + r, Y); x.arcTo(X + w, Y, X + w, Y + h, r); x.arcTo(X + w, Y + h, X, Y + h, r); x.arcTo(X, Y + h, X, Y, r); x.arcTo(X, Y, X + w, Y, r); x.closePath(); };
      const spaced = (x, txt, X, Y, sp, right) => { let w = -sp; for (const ch of txt) w += x.measureText(ch).width + sp; let cx = right ? X - w : X; for (const ch of txt) { x.fillText(ch, cx, Y); cx += x.measureText(ch).width + sp; } };
      const S = { x: CW - 40, y: 42, r: 29 };   // the seal sits at the right end; the left end wraps out of sight
      let shape, ink, micro, scr, gx, gy, zone, fleck, fx, fy, ridge;
      const build = () => {
        const [sc, sx] = layer(); rrect(sx, 0.5, 0.5, CW - 1, CH - 1, 6); sx.fill(); shape = alpha(sc);
        // the print
        const [ic, ix] = layer(); ix.textBaseline = 'alphabetic';
        ix.lineWidth = 0.8; rrect(ix, 3.5, 3.5, CW - 7, CH - 7, 3.5); ix.stroke();
        ix.lineWidth = 0.9; ix.beginPath(); ix.arc(S.x, S.y, S.r, 0, Math.PI * 2); ix.stroke();
        ix.lineWidth = 0.55; ix.beginPath(); ix.arc(S.x, S.y, S.r - 8.6, 0, Math.PI * 2); ix.stroke();
        ix.beginPath(); ix.moveTo(S.x, S.y - 12.5); ix.lineTo(S.x + 13.5, S.y + 10); ix.lineTo(S.x - 13.5, S.y + 10); ix.closePath(); ix.fill();
        ix.globalCompositeOperation = 'destination-out'; ix.fillRect(S.x - 1.5, S.y - 4.5, 3, 8.6); ix.fillRect(S.x - 1.5, S.y + 5.6, 3, 2.7); ix.globalCompositeOperation = 'source-over';
        ix.lineWidth = 0.8; ix.beginPath(); ix.moveTo(CW - 79.5, 11); ix.lineTo(CW - 79.5, CH - 11); ix.stroke();
        ix.font = `800 26px ${SANS}`; spaced(ix, 'BETA', 83, 38, 3.4);
        ix.font = `700 6.9px ${MONO}`; spaced(ix, 'PRE-RELEASE SOFTWARE', 84, 51, 0.95); spaced(ix, 'EXPECT ROUGH EDGES', 84, 61, 0.95);
        ix.font = `500 6.2px ${MONO}`; spaced(ix, 'CW 0.4.1', 84, 74, 0.8); spaced(ix, 'No. 0412', 12, 74, 0.8);
        ink = alpha(ic);
        // microtext, part of the hologram: round the seal, and in rows behind the print
        const [mc, mx] = layer(); mx.textAlign = 'center'; mx.textBaseline = 'middle'; mx.font = `600 3.7px ${MONO}`;
        const ring = [...'BETA · PRE-RELEASE · CODEWIRE · BETA · PRE-RELEASE · CODEWIRE · '], rr2 = S.r - 4.3;
        ring.forEach((ch, k) => { const a = -Math.PI / 2 + (k / ring.length) * Math.PI * 2; mx.save(); mx.translate(S.x + Math.cos(a) * rr2, S.y + Math.sin(a) * rr2); mx.rotate(a + Math.PI / 2); mx.fillText(ch, 0, 0); mx.restore(); });
        mx.textAlign = 'left'; mx.font = `500 3.1px ${MONO}`; for (let k = 0, y = 7.5; y < CH - 4; y += 4.1, k++) mx.fillText('CODEWIRE BETA · '.repeat(14), 4 - (k % 2) * 9, y);
        mx.clearRect(CW - 80, 0, 80, CH);
        micro = alpha(mc);
        // wear on the laminate: hairline scratches and a little dust, seen only where the light glances off
        const [wc, wx] = layer(); let seed = 7; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
        for (let k = 0; k < 46; k++) { const x0 = rnd() * CW, y0 = rnd() * CH, a = -0.5 + rnd() * 0.9 + (rnd() < 0.3 ? 1.6 : 0), l = 4 + rnd() * 26; wx.globalAlpha = 0.25 + rnd() * 0.55; wx.lineWidth = 0.3 + rnd() * 0.35; wx.beginPath(); wx.moveTo(x0, y0); wx.quadraticCurveTo(x0 + Math.cos(a) * l * 0.5 + rnd() * 2, y0 + Math.sin(a) * l * 0.5 + rnd() * 2, x0 + Math.cos(a) * l, y0 + Math.sin(a) * l); wx.stroke(); }
        for (let k = 0; k < 30; k++) { wx.globalAlpha = 0.4 + rnd() * 0.6; wx.beginPath(); wx.arc(rnd() * CW, rnd() * CH, 0.25 + rnd() * 0.55, 0, Math.PI * 2); wx.fill(); }
        scr = alpha(wc);
      };
      const buildField = () => {
        // (CPU path) the grating vector at each pixel (across the lines), the ridge texture, and the glitter flecks
        gx = new Float32Array(NL); gy = new Float32Array(NL); zone = new Uint8Array(NL); ridge = new Float32Array(NL); fleck = new Uint8Array(NL); fx = new Float32Array(NL); fy = new Float32Array(NL);
        for (let y = 0; y < HL; y++) for (let x = 0; x < WL; x++) {
          const i = y * WL + x, X = x / dpr, Y = y / dpr, dx = X - S.x, dy = Y - S.y, r = Math.hypot(dx, dy);
          let a;
          if (r < S.r) { zone[i] = 1; a = Math.atan2(dy, dx); ridge[i] = Math.cos(r * 4.4); }
          else {
            const q1 = (X + Y) / 12, q2 = (X - Y) / 12, f1 = q1 - Math.round(q1), f2 = q2 - Math.round(q2);
            if (f1 * f1 + f2 * f2 < 0.024) { zone[i] = 2; a = Math.PI / 2 + 0.25; } else { zone[i] = 0; a = 0.12 * Math.sin(Y * 0.09 + X * 0.012); }
            ridge[i] = Math.cos((X * Math.cos(a) + Y * Math.sin(a)) * 3.9);
          }
          gx[i] = Math.cos(a); gy[i] = Math.sin(a);
          if (Math.random() < 0.01 && r > S.r) { fleck[i] = 1; const b = Math.random() * Math.PI * 2; fx[i] = Math.cos(b); fy[i] = Math.sin(b); }
        }
      };
      // each screen column: where it lands on the label, and how far the label has turned there (the bend over the edge)
      const UX = new Float32Array(WS), TC = new Float32Array(WS), TSN = new Float32Array(WS);
      // on the flat part each canvas pixel is exactly one label pixel (whole-pixel offsets), so print and edges stay crisp; only the bend resamples
      const XO = Math.round((R - U0) * dpr), YO = Math.round(OY * dpr), XB = Math.round(R * dpr);
      for (let x = 0; x < WS; x++) { if (x >= XB) { UX[x] = x - XO; TC[x] = 1; TSN[x] = 0; } else { const th = Math.asin(Math.min(0.999, (R - (x + 0.5) / dpr) / R)); UX[x] = (U0 - R * th) * dpr; TC[x] = Math.cos(th); TSN[x] = -Math.sin(th); } }
      const bil = (A, u, v) => { const x0 = Math.floor(u), y0 = Math.floor(v); if (x0 < 0 || y0 < 0 || x0 >= WL - 1 || y0 >= HL - 1) return 0; const fu = u - x0, fv = v - y0, i = y0 * WL + x0; return (A[i] * (1 - fu) + A[i + 1] * fu) * (1 - fv) + (A[i + WL] * (1 - fu) + A[i + WL + 1] * fu) * fv; };
      // colour tables: the metal, from shadow to highlight, and the rainbow
      const GOLD = [[0, 34, 36, 40], [0.32, 104, 107, 113], [0.55, 164, 168, 174], [0.78, 212, 215, 220], [1, 244, 246, 249], [1.3, 255, 255, 255]];   // silver: cool greys, mirror bright
      const gold = (t, o) => { let k = 1; while (k < GOLD.length - 1 && t > GOLD[k][0]) k++; const A = GOLD[k - 1], B = GOLD[k], f = Math.max(0, Math.min(1, (t - A[0]) / (B[0] - A[0]))); for (let c = 0; c < 3; c++) o[c] = A[c + 1] + (B[c + 1] - A[c + 1]) * f; };
      const HUE = new Float32Array(256 * 3); for (let k = 0; k < 256; k++) { const h = k / 256 * 6; HUE[k * 3] = Math.min(1, Math.max(0, Math.abs(h - 3) - 1)); HUE[k * 3 + 1] = Math.min(1, Math.max(0, 2 - Math.abs(h - 2))); HUE[k * 3 + 2] = Math.min(1, Math.max(0, 2 - Math.abs(h - 4))); }
      const ss = (a, b, x) => { const t = Math.max(0, Math.min(1, (x - a) / (b - a))); return t * t * (3 - 2 * t); };
      // L: the light, in the canvas's own pixels. The viewer sits above the middle of the label.
      const L = { x: CS / 2, y: -160, tx: CS / 2, ty: -160 }, G3 = [0, 0, 0], ZL = 140, VX = CS / 2, VY = HS / 2, ZV = 420, E = 1.1 * dpr;
      const shade = () => {
        const lx = L.x, ly = L.y;
        for (let y = 0; y < HSP; y++) {
          const Ys = (y + 0.5) / dpr;
          for (let x = 0; x < WS; x++) {
            const o = (y * WS + x) * 4;
            // where this pixel lands on the label
            const lu = UX[x], lv = y - YO;
            const a = bil(shape, lu, lv);
            if (a <= 0.002) { px[o + 3] = 0; continue; }
            const iu = Math.min(WL - 1, Math.max(0, Math.round(lu))), iv = Math.min(HL - 1, Math.max(0, Math.round(lv))), i = iv * WL + iu;
            const tc = TC[x], tsn = TSN[x], Xs = (x + 0.5) / dpr;
            // light and view, turned into the label's local frame where it bends over the edge
            const vx = lx - Xs, vy = ly - Ys, dl = Math.sqrt(vx * vx + vy * vy + ZL * ZL), wx = VX - Xs, wy = VY - Ys, dvv = Math.sqrt(wx * wx + wy * wy + ZV * ZV);
            const hx = (vx * tc - ZL * tsn) / dl + (wx * tc - ZV * tsn) / dvv, hy = vy / dl + wy / dvv, h2 = hx * hx + hy * hy;
            const spec = Math.exp(-h2 / 0.02), broad = Math.exp(-h2 / 0.4), fall = 0.12 + 0.88 * tc * Math.sqrt(tc);
            gold((0.4 + 0.12 * (1 - iv / HL) + 0.3 * broad + 0.05 * Math.sin(Xs * 0.021 + lx * 0.006)) * fall + spec * 0.75 + ridge[i] * 0.012, G3);
            // first-order diffraction: the part of h along the grating picks the wavelength, the part across it must be small
            let cx = gx[i], cy = gy[i]; const m = micro[i]; if (m > 0) { const c = Math.cos(0.4 * m), sn = Math.sin(0.4 * m), t = cx; cx = cx * c - cy * sn; cy = cy * c + t * sn; }
            const al = Math.abs(hx * cx + hy * cy), pe = -hx * cy + hy * cx;
            const k = ss(0.12, 0.24, al) * (1 - ss(0.88, 1.05, al)) * Math.exp(-pe * pe / 0.09) * (zone[i] === 2 ? 0.6 : 0.82) * (0.4 + 0.6 * tc);
            let r = G3[0], gg = G3[1], b = G3[2];
            if (k > 0.004) {
              const hi = ((0.8 * (1 - Math.min(1, Math.max(0, (al - 0.15) / 0.8)))) * 255) | 0, lum = 0.88 + 0.12 * ridge[i];
              r = r * (1 - k) + (HUE[hi * 3] * 235 * lum + G3[0] * 0.25) * k; gg = gg * (1 - k) + (HUE[hi * 3 + 1] * 235 * lum + G3[1] * 0.25) * k; b = b * (1 - k) + (HUE[hi * 3 + 2] * 245 * lum + G3[2] * 0.25) * k;
            }
            if (fleck[i]) { const hl = Math.sqrt(h2) + 1e-6, f = Math.pow(Math.max(0, (hx * fx[i] + hy * fy[i]) / hl), 30) * ss(0.1, 0.4, hl); r += 230 * f; gg += 230 * f; b += 235 * f; }
            // black ink on top
            const n = bil(ink, lu, lv); if (n > 0) { r = r * (1 - n) + 16 * n; gg = gg * (1 - n) + 16 * n; b = b * (1 - n) + 18 * n; }
            // the clear laminate: a glare where the light mirrors back, and the scratches and dust that only show in it
            // where the label rolls over the edge it picks up a thin bright line, then turns dark as it faces away
            const roll = tsn !== 0 ? Math.exp(-Math.pow((Math.abs(tsn) - 0.42) / 0.16, 2)) * 70 * (0.5 + 0.5 * broad) : 0;
            const glare = spec * 30 + (spec * 150 + broad * 10) * scr[i] + roll;
            r += glare; gg += glare; b += glare;
            // the cut edge: the film's thickness catches light along the top, shades along the bottom
            const up = bil(shape, lu, lv - E), dn = bil(shape, lu, lv + E), rt = bil(shape, lu + E, lv), eT = Math.max(0, a - up), eB = Math.max(0, a - dn), eR = Math.max(0, a - rt);
            const lift = eT * 120, sh = 1 - eB * 0.45 - eR * 0.25; r = (r + lift) * sh; gg = (gg + lift) * sh; b = (b + lift) * sh;
            px[o] = r; px[o + 1] = gg; px[o + 2] = b; px[o + 3] = a * 255;
          }
        }
        g.putImageData(img, 0, 0);
      };
      // ---- the shader ----
      const FS = `#ifdef GL_FRAGMENT_PRECISION_HIGH
precision highp float;
#else
precision mediump float;
#endif
uniform vec2 uRes, uMaskPx, uLab;
uniform float uDpr, uT;
uniform vec4 uGeo;            // flat offset x, y (device px), bend radius, label x at the fold (units)
uniform vec2 uTilt;           // how far the label is turned, left/right and up/down, -1..1
uniform vec3 uPtr;            // the pointer as a torch over the label: x, y (canvas units), strength 0..1
uniform float uAct;           // how awake the hologram is: quiet at rest, full while handled
uniform sampler2D uMask;      // r shape, g print, b microtext, a laminate wear
float hash(vec2 p) { return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); }
float noise(vec2 p) { vec2 i = floor(p), f = fract(p); f = f * f * (3.0 - 2.0 * f); return mix(mix(hash(i), hash(i + vec2(1.0, 0.0)), f.x), mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), f.x), f.y); }
vec3 bump3(vec3 x, vec3 y0) { return clamp(1.0 - x * x - y0, 0.0, 1.0); }
// a wavelength in nm as rgb (Zucconi's six-bump fit of the visible spectrum)
vec3 spectrum(float w) {
  float x = clamp((w - 400.0) / 300.0, 0.0, 1.0);
  return bump3(vec3(3.54585104, 2.93225262, 2.41593945) * (x - vec3(0.69549072, 0.49228336, 0.27699880)), vec3(0.02312639, 0.15225084, 0.52607955))
       + bump3(vec3(3.90307140, 3.21182957, 3.96587128) * (x - vec3(0.11748627, 0.86755042, 0.66077860)), vec3(0.84897130, 0.88445281, 0.73949448));
}
// the grating equation: light l reaches the eye v in order m at wavelength d * (l + v) . g / m, if the part across g is near zero
vec3 grating(vec3 l, vec3 v, vec2 g, float d, float spread) {
  vec2 s = l.xy + v.xy;
  float u = abs(dot(s, g)), w = dot(s, vec2(-g.y, g.x));
  vec3 c = vec3(0.0);
  for (int m = 1; m <= 3; m++) {
    float lam = d * u * 1000.0 / float(m);
    c += spectrum(lam) * smoothstep(380.0, 430.0, lam) * (1.0 - smoothstep(660.0, 720.0, lam)) / float(m);
  }
  return c * exp(-w * w / spread);
}
// the room the foil reflects: dim walls brighter toward the ceiling, a softbox up right, a strip light left, a high window, a band of light at eye level
float envf(vec3 r) {
  float e = 0.36 + 0.2 * smoothstep(-0.4, 0.7, -r.y) + 0.06 * sin(r.x * 4.0 + r.y * 2.0);
  e += 0.95 * smoothstep(0.24, 0.1, abs(r.x - 0.3)) * smoothstep(0.24, 0.1, abs(-r.y - 0.36));
  e += 0.8 * smoothstep(0.07, 0.02, abs(r.x + 0.38 + 0.15 * r.y)) * smoothstep(0.8, 0.5, abs(r.y));
  e += 0.4 * smoothstep(0.34, 0.08, length(vec2(r.x + 0.1, -r.y - 0.62)));
  e += 0.32 * smoothstep(0.1, 0.0, abs(r.y + 0.08 - 0.12 * r.x));
  return e;
}
// a thin clear film over the foil: its reflection at three wavelengths, for its thickness t (nm) and the light's angle
vec3 thinFilm(float cosI, float t) {
  float ct = sqrt(max(0.0, 1.0 - (1.0 - cosI * cosI) / 1.9));
  return 0.5 + 0.5 * cos(6.2831853 * 2.0 * 1.38 * t * ct / vec3(650.0, 532.0, 450.0) + 3.14159);
}
void main() {
  vec2 fc = vec2(gl_FragCoord.x, uRes.y - gl_FragCoord.y);
  float xs = fc.x / uDpr, ys = fc.y / uDpr, th = 0.0, ud;
  if (xs < uGeo.z) { th = asin(min(0.999, (uGeo.z - xs) / uGeo.z)); ud = (uGeo.w - uGeo.z * th) * uDpr; } else ud = fc.x - uGeo.x;
  vec2 tuv = vec2(ud, fc.y - uGeo.y) / uMaskPx;
  vec4 M = texture2D(uMask, tuv);
  float a = M.r;
  if (a < 0.003) { gl_FragColor = vec4(0.0); return; }
  vec2 lp = vec2(ud, fc.y - uGeo.y) / uDpr;
  // the frame turns with the bend, then the whole label tilts toward the pointer, the way a sticker turns in the hand
  float st = sin(th), ct = cos(th);
  vec3 n = vec3(-st, 0.0, ct), tx = vec3(ct, 0.0, st), ty = vec3(0.0, 1.0, 0.0);
  float ax = uTilt.x * 0.5, ay = -uTilt.y * 0.4;
  mat3 Rt = mat3(cos(ax), 0.0, -sin(ax), 0.0, 1.0, 0.0, sin(ax), 0.0, cos(ax)) * mat3(1.0, 0.0, 0.0, 0.0, cos(ay), sin(ay), 0.0, -sin(ay), cos(ay));
  n = Rt * n; tx = Rt * tx; ty = Rt * ty;
  // foil is never flat: long soft undulations, and a fine crinkle pressed into the film
  vec2 q1 = lp * 0.035;
  vec2 wob = 0.05 * vec2(noise(q1) - noise(q1 + vec2(3.7, 0.0)), noise(q1 + vec2(0.0, 5.1)) - noise(q1 + vec2(2.3, 1.9)))
           + 0.014 * vec2(sin(dot(lp, vec2(0.37, 0.21)) + 1.3 * sin(dot(lp, vec2(-0.13, 0.41)))), cos(dot(lp, vec2(0.19, -0.33)) + 1.1 * sin(dot(lp, vec2(0.29, 0.17)))))
           + 0.008 * vec2(sin(dot(lp, vec2(0.83, -0.52)) + sin(dot(lp, vec2(0.31, 0.77)))), sin(dot(lp, vec2(-0.61, 0.69)) + sin(dot(lp, vec2(0.71, 0.23)))));
  vec3 nb = normalize(n + tx * wob.x + ty * wob.y);
  vec3 P = vec3(xs, ys, -uGeo.z * (1.0 - ct));
  // a studio: a key light up to the right, a window up to the left; the viewer close enough that the reflection sweeps across the label
  vec3 l1 = normalize(vec3(0.42, -0.55, 0.72)), l2 = normalize(vec3(-0.6, -0.48, 0.64)), v = normalize(vec3(uRes / uDpr * 0.5, 380.0) - P);
  vec3 L1 = vec3(dot(l1, tx), dot(l1, ty), dot(l1, n)), L2 = vec3(dot(l2, tx), dot(l2, ty), dot(l2, n)), V = vec3(dot(v, tx), dot(v, ty), dot(v, n));
  // the gratings: radial rings in the seal (two periods), a dot lattice at right angles, a slow sweep across the field
  vec2 dc = lp - vec2(uLab.x - 40.0, 42.0); float r = length(dc), dots = 0.0, d; vec2 g;
  if (r < 29.0) { g = dc / max(r, 0.001); d = r < 20.4 ? 1.08 : 0.86; }
  else {
    vec2 q = vec2(lp.x + lp.y, lp.x - lp.y) / 12.0, f = q - floor(q + 0.5);
    if (dot(f, f) < 0.024) { g = vec2(cos(1.82), sin(1.82)); d = 0.74; dots = 1.0; }
    else { float an = 0.12 * sin(lp.y * 0.09 + lp.x * 0.012); g = vec2(cos(an), sin(an)); d = 0.88 + 0.22 * (noise(lp * 0.03 + 7.0) - 0.5); }
  }
  float ma = 0.45 * M.b; g = vec2(g.x * cos(ma) - g.y * sin(ma), g.x * sin(ma) + g.y * cos(ma));
  // the pointer is a torch held over the label: a soft glare on the film, its own glints and its own rainbow
  vec3 lP = normalize(vec3(uPtr.xy, 120.0) - P), hP = normalize(lP + v), LP = vec3(dot(lP, tx), dot(lP, ty), dot(lP, n));
  // the hologram wakes as it is handled: quiet at rest, full under the torch
  vec3 dif = ((grating(L1, V, g, d, 0.075) + grating(L2, V, g, d, 0.075) * 0.6) * (0.35 + 0.65 * uAct) + grating(LP, V, g, d, 0.075) * 0.9 * uPtr.z) * (1.0 - 0.35 * dots);
  // the foil is metal flake under the film, between satin and mirror: each tiny flake leans a little its own way,
  // so the reflection breaks into a fine grain that glints as the label turns
  vec2 fcell = floor(lp / 1.1); float fr = hash(fcell + 0.7);
  vec3 nf = normalize(nb + (tx * (hash(fcell) - 0.5) + ty * (hash(fcell + 4.1) - 0.5)) * 0.24);
  vec3 rv = reflect(-v, nb);
  float env = envf(rv) * 0.5 + envf(reflect(-v, nf)) * 0.5;
  vec3 h1 = normalize(l1 + v), h2 = normalize(l2 + v);
  float nh1 = max(dot(nb, h1), 0.0), nh2 = max(dot(nb, h2), 0.0), nhP = max(dot(nb, hP), 0.0);
  float spark = (pow(max(dot(nf, h1), 0.0), 420.0) * 0.9 + pow(max(dot(nf, h2), 0.0), 360.0) * 0.5 + pow(max(dot(nf, hP), 0.0), 300.0) * 1.1 * uPtr.z) * (0.2 + 1.1 * fr * fr * fr);
  vec3 foil = vec3(0.94, 0.95, 0.97) * (env + pow(nh1, 160.0) * 0.9 + pow(nh2, 140.0) * 0.45 + spark);
  foil *= mix(vec3(1.0), thinFilm(max(dot(nb, v), 0.05), 360.0 + 180.0 * noise(lp * 0.02 + 3.0)) * 1.15, 0.05);
  vec3 col = foil * (1.0 - 0.3 * clamp(dot(dif, vec3(0.333)), 0.0, 1.0)) + dif * 0.85;
  // glitter: a few larger tilted mirrors that flash as the label turns or the torch passes
  vec2 cell = floor(lp * 1.4);
  if (r > 29.0 && hash(cell) < 0.014) {
    vec3 ng = normalize(Rt * vec3((hash(cell + 3.1) - 0.5) * 0.9, (hash(cell + 7.7) - 0.5) * 0.9, 1.0));
    float flash = pow(max(dot(ng, h1), 0.0), 900.0) * 2.4 + pow(max(dot(ng, h2), 0.0), 900.0) * 1.1 + pow(max(dot(ng, hP), 0.0), 700.0) * 2.0 * uPtr.z;
    col += smoothstep(0.45, 0.2, length(fract(lp * 1.4) - 0.5)) * flash * mix(vec3(1.0), spectrum(420.0 + 260.0 * hash(cell + 1.3)), 0.5);
  }
  // black print
  col = mix(col, vec3(0.05, 0.05, 0.056) + 0.04 * env, M.g);
  // the clear laminate over everything: its glare, and the scratches and dust that only show in it
  col += pow(nh1, 700.0) * 0.8 + pow(nh2, 500.0) * 0.3 + (pow(nhP, 40.0) * 0.2 + pow(nhP, 420.0) * 0.5) * uPtr.z
       + M.a * (pow(nh1, 45.0) * 0.9 + pow(nh2, 40.0) * 0.3 + pow(nhP, 30.0) * 0.8 * uPtr.z + 0.015);
  // rolling over the edge: a thin bright line, then dark as it faces away
  col = col * mix(0.22, 1.0, pow(ct, 1.3)) + exp(-pow((st - 0.42) / 0.16, 2.0)) * 0.22 * step(0.001, st);
  // the cut edge: the film's thickness lit along the top, shaded along the bottom and the right
  vec2 px1 = 1.15 / uMaskPx;
  float eT = max(0.0, a - texture2D(uMask, tuv - vec2(0.0, px1.y)).r), eB = max(0.0, a - texture2D(uMask, tuv + vec2(0.0, px1.y)).r), eR = max(0.0, a - texture2D(uMask, tuv + vec2(px1.x, 0.0)).r);
  col = (col + eT * 0.45) * (1.0 - eB * 0.45 - eR * 0.25);
  col = col / (1.0 + 0.3 * col) * 1.18;
  gl_FragColor = vec4(clamp(col, 0.0, 1.0) * a, a);
}`;
      let glFailed = false, started = false, vis = false, raf = 0, pX = null, pY = null, act = 0, lastT = 0, show = -1, gyro = null, visObserver = null;
      const T = { x: 0.2, y: -0.2, tx: 0.2, ty: -0.2, vx: 0, vy: 0 }, G = { x: CS * 0.7, y: -160 };
      const cpu = () => { const c2 = cv.cloneNode(); cv.replaceWith(c2); cv = c2; g = cv.getContext('2d'); img = g.createImageData(WS, HSP); px = img.data; };
      const fallbackToCpu = () => {
        if (raf) { cancelAnimationFrame(raf); raf = 0; }
        gl = null;
        glFailed = true;
        if (!started) return;
        if (!g) {
          if (visObserver) visObserver.unobserve(cv);
          cpu();
          if (visObserver) visObserver.observe(cv);
        }
        if (!shape) build();
        if (!gx) buildField();
        target(); L.x = L.tx; L.y = L.ty;
        shade();
      };
      const glSetup = () => {
        const c = webgl(cv, { premultipliedAlpha: true, antialias: false, alpha: true });
        if (!c) return Promise.resolve(null);
        cv.addEventListener('webglcontextlost', (e) => {
          e.preventDefault();
          fallbackToCpu();
        });
        const sh = (type, src) => { const s = c.createShader(type); c.shaderSource(s, src); c.compileShader(s); return s; };
        const vs = sh(c.VERTEX_SHADER, 'attribute vec2 p; void main(){ gl_Position = vec4(p, 0.0, 1.0); }'), fs = sh(c.FRAGMENT_SHADER, FS);
        const pr = c.createProgram(); c.attachShader(pr, vs); c.attachShader(pr, fs); c.linkProgram(pr);
        return linked(c, pr).then((ok) => {
          if (!ok || glFailed || c.isContextLost()) { if (!c.isContextLost()) [vs, fs].forEach((s) => c.getShaderParameter(s, c.COMPILE_STATUS) || console.warn(c.getShaderInfoLog(s))); return null; }
          c.useProgram(pr);
          const b = c.createBuffer(); c.bindBuffer(c.ARRAY_BUFFER, b); c.bufferData(c.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), c.STATIC_DRAW);
          const loc = c.getAttribLocation(pr, 'p'); c.enableVertexAttribArray(loc); c.vertexAttribPointer(loc, 2, c.FLOAT, false, 0, 0);
          const tex = c.createTexture(); c.activeTexture(c.TEXTURE0); c.bindTexture(c.TEXTURE_2D, tex);
          [c.TEXTURE_WRAP_S, c.TEXTURE_WRAP_T].forEach((k) => c.texParameteri(c.TEXTURE_2D, k, c.CLAMP_TO_EDGE));
          c.texParameteri(c.TEXTURE_2D, c.TEXTURE_MIN_FILTER, c.LINEAR); c.texParameteri(c.TEXTURE_2D, c.TEXTURE_MAG_FILTER, c.LINEAR);
          const U = {}; ['uRes', 'uMaskPx', 'uLab', 'uDpr', 'uT', 'uGeo', 'uTilt', 'uPtr', 'uAct', 'uMask'].forEach((k) => (U[k] = c.getUniformLocation(pr, k)));
          c.uniform1i(U.uMask, 0); c.viewport(0, 0, WS, HSP);
          c.uniform2f(U.uRes, WS, HSP); c.uniform2f(U.uMaskPx, WL, HL); c.uniform2f(U.uLab, CW, CH); c.uniform1f(U.uDpr, dpr);
          c.uniform4f(U.uGeo, XO, YO, R, U0);
          return { c, U };
        });
      };
      const upload = () => {
        if (!gl || gl.c.isContextLost()) { fallbackToCpu(); return; }
        const d = new Uint8Array(NL * 4); for (let i = 0; i < NL; i++) { d[i * 4] = shape[i] * 255; d[i * 4 + 1] = ink[i] * 255; d[i * 4 + 2] = micro[i] * 255; d[i * 4 + 3] = scr[i] * 255; }
        gl.c.pixelStorei(gl.c.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false); gl.c.texImage2D(gl.c.TEXTURE_2D, 0, gl.c.RGBA, WL, HL, 0, gl.c.RGBA, gl.c.UNSIGNED_BYTE, d);
      };
      const drawGL = (t) => {
        if (!gl || gl.c.isContextLost()) { fallbackToCpu(); return; }
        const { c, U } = gl, prox = pX == null ? 0 : Math.exp(-((G.x - CS / 2) ** 2 + (G.y - HS / 2) ** 2) / (2 * 300 * 300));
        c.uniform1f(U.uT, t); c.uniform2f(U.uTilt, T.x, T.y); c.uniform3f(U.uPtr, G.x, G.y, prox); c.uniform1f(U.uAct, Math.min(1, Math.max(act, prox * 0.5))); c.clearColor(0, 0, 0, 0); c.clear(c.COLOR_BUFFER_BIT); c.drawArrays(c.TRIANGLES, 0, 3); };
      // the shader compiles from the start, with the wire's, so any wait for it falls before the first frame rather than in the animation
      const glReady = glSetup();
      const cl1 = (q) => Math.max(-1, Math.min(1, q));
      const target = () => {
        const r = cv.getBoundingClientRect(), sy = Math.sin(scrollY / 260), cy = Math.cos(scrollY / 380);
        if (pX == null || !r.width) { L.tx = CS / 2 - 420 * Math.abs(sy) + 120; L.ty = HS / 2 - 160 + 120 * cy; if (gyro) { T.tx = gyro[0]; T.ty = gyro[1]; } else { T.tx = 0.55 * sy; T.ty = -0.2 + 0.4 * cy; } }
        else { const k = r.width / CS; L.tx = (pX - r.left) / k + 60 * sy; L.ty = (pY - r.top) / k; const cl = (q) => Math.max(-1, Math.min(1, q)); T.tx = cl((pX - r.left - r.width / 2) / (innerWidth * 0.5)) + 0.15 * sy; T.ty = cl((pY - r.top - r.height / 2) / (innerHeight * 0.5)); }
      };
      const tick = (now) => {
        raf = 0;
        if (document.hidden) { lastT = 0; return; }
        if (gl) {
          const t = now / 1000, dt = Math.min(0.05, lastT ? Math.max(0, t - lastT) : 0.016); lastT = t;
          // one showcase pass the first time the label comes into view: it turns through the light, then settles
          let tx = T.tx, ty = T.ty;
          if (show >= 0) { const u = (t - show) / 2.4; if (u < 1) { const e = u * u * (3 - 2 * u); tx = -0.75 + 1.5 * e; ty = -0.3 + 0.5 * Math.sin(Math.PI * u); act = Math.max(act, 0.9 * Math.sin(Math.PI * u)); } else show = -2; }
          // the tilt on a spring, as a held thing: it lags a touch behind the hand, then settles
          const k = 70, cd = 2 * 0.62 * Math.sqrt(k);
          T.vx += ((tx - T.x) * k - T.vx * cd) * dt; T.vy += ((ty - T.y) * k - T.vy * cd) * dt; T.x += T.vx * dt; T.y += T.vy * dt;
          G.x += (L.tx - G.x) * Math.min(1, dt * 14); G.y += (L.ty - G.y) * Math.min(1, dt * 14);
          act *= Math.exp(-dt * 0.9);
          drawGL(t); if (vis && gl && !document.hidden) raf = requestAnimationFrame(tick);
        } else if (g) { L.x += (L.tx - L.x) * 0.2; L.y += (L.ty - L.y) * 0.2; shade(); if (vis && !document.hidden && Math.abs(L.tx - L.x) + Math.abs(L.ty - L.y) > 0.5) raf = requestAnimationFrame(tick); }
      };
      const go = () => { if (reduce || !vis || !shape || document.hidden) return; target(); if (!raf) raf = requestAnimationFrame(tick); };
      const first = () => { build(); target(); L.x = L.tx; L.y = L.ty; T.x = T.tx; T.y = T.ty; if (gl && !gl.c.isContextLost()) { upload(); if (gl) drawGL(0); } else { gl = null; if (!g) cpu(); buildField(); shade(); } };
      // built once, after the fonts, when the label nears the screen or the page first goes idle: built during load it held the page and the wire's first frames for most of a second
      const start = () => {
        if (started) return; started = true;
        Promise.all([glReady, document.fonts && document.fonts.ready]).then(([c]) => {
          gl = (!glFailed && c && !c.c.isContextLost()) ? c : null;
          if (!gl && !g) cpu();
          first();
          visObserver = new IntersectionObserver((es) => {
            vis = lastEntry(es).isIntersecting;
            if (vis && show === -1 && gl && !reduce) show = performance.now() / 1000;
            go();
          });
          visObserver.observe(cv);
        });
      };
      new IntersectionObserver((es, io) => { if (es.some((en) => en.isIntersecting)) { io.disconnect(); start(); } }, { rootMargin: '100% 0px' }).observe(cv);
      addEventListener('load', () => (window.requestIdleCallback ? requestIdleCallback(start, { timeout: 2000 }) : setTimeout(start, 500)), { once: true });
      document.addEventListener('visibilitychange', () => { if (document.hidden) { lastT = 0; if (raf) { cancelAnimationFrame(raf); raf = 0; } } else go(); });
      addEventListener('pageshow', go);
      addEventListener('pointermove', (e) => {
        if (e.pointerType === 'touch') return;
        // moving near the label wakes the hologram, more the closer and quicker
        const r = cv.getBoundingClientRect(), dd = Math.hypot(e.clientX - (r.left + r.width / 2), e.clientY - (r.top + r.height / 2)), moved = pX == null ? 0 : Math.hypot(e.clientX - pX, e.clientY - pY);
        act = Math.min(1, act + Math.exp(-(dd * dd) / (2 * 240 * 240)) * Math.min(moved, 30) / 30 * 0.3);
        pX = e.clientX; pY = e.clientY; go();
      }, { passive: true });
      // phones: tilting the phone tilts the label, where the browser gives orientation without asking
      addEventListener('deviceorientation', (e) => { if (pX != null || e.gamma == null || e.beta == null) return; gyro = [cl1(e.gamma / 30), cl1((e.beta - 40) / 30)]; act = Math.min(1, act + 0.05); go(); }, { passive: true });
      addEventListener('scroll', go, { passive: true });
    }
  }

  /* ---------- geodesic mesh (#netc) ---------- */
  if ($('#netc')) {
  const COL = { ink: '#0C0D0E', paper: '#F5F5F3', signal: '#0048BD', grey: '#5C6066' };
  const hexRgb = (h) => { const n = parseInt(h.slice(1, 7), 16); return [n >> 16 & 255, n >> 8 & 255, n & 255]; };
  const mixHex = (a, b, t) => { const A = hexRgb(a), B = hexRgb(b); return 'rgb(' + A.map((v, k) => Math.round(v + (B[k] - v) * t)).join(',') + ')'; };
  const setCol = (c) => {
    const cardSolid = getComputedStyle(document.body).getPropertyValue('--bento-card-solid').trim() || c.paper;
    COL.ink = c.ink; COL.paper = cardSolid.slice(0, 7); COL.signal = c.signal; COL.grey = mixHex(c.ink, COL.paper, 0.48);
  };
  onLook.push(setCol); setCol(palette());
  const net = (() => {
    // icosahedron, each face split in four, pushed out to the sphere: 42 nodes, 120 links
    const ph = (1 + Math.sqrt(5)) / 2, V = [[-1, ph, 0], [1, ph, 0], [-1, -ph, 0], [1, -ph, 0], [0, -1, ph], [0, 1, ph], [0, -1, -ph], [0, 1, -ph], [ph, 0, -1], [ph, 0, 1], [-ph, 0, -1], [-ph, 0, 1]];
    let F = [[0, 11, 5], [0, 5, 1], [0, 1, 7], [0, 7, 10], [0, 10, 11], [1, 5, 9], [5, 11, 4], [11, 10, 2], [10, 7, 6], [7, 1, 8], [3, 9, 4], [3, 4, 2], [3, 2, 6], [3, 6, 8], [3, 8, 9], [4, 9, 5], [2, 4, 11], [6, 2, 10], [8, 6, 7], [9, 8, 1]];
    const nrm = (v) => { const l = Math.hypot(...v); return v.map((x) => x / l); };
    const verts = V.map(nrm), mid = {};
    const midpt = (a, b) => { const k = a < b ? a + '_' + b : b + '_' + a; if (mid[k] == null) { mid[k] = verts.length; verts.push(nrm(verts[a].map((x, i) => (x + verts[b][i]) / 2))); } return mid[k]; };
    const F2 = []; F.forEach(([a, b, c]) => { const ab = midpt(a, b), bc = midpt(b, c), ca = midpt(c, a); F2.push([a, ab, ca], [b, bc, ab], [c, ca, bc], [ab, bc, ca]); });
    const eset = new Set(), edges = [], adj = verts.map(() => []);
    F2.forEach((f) => [[f[0], f[1]], [f[1], f[2]], [f[2], f[0]]].forEach(([a, b]) => { const k = a < b ? a + '_' + b : b + '_' + a; if (!eset.has(k)) { eset.add(k); edges.push([a, b]); adj[a].push(b); adj[b].push(a); } }));
    // eight sessions, spread out over the sphere
    const NAMES = ['auth', 'api', 'billing', 'docs', 'web', 'infra', 'queue', 'search'];
    const pick = [0]; while (pick.length < NAMES.length) { let best = -1, bd = -1; verts.forEach((v, i) => { if (pick.includes(i)) return; const md = Math.min(...pick.map((q) => 1 - (v[0] * verts[q][0] + v[1] * verts[q][1] + v[2] * verts[q][2]))); if (md > bd) { bd = md; best = i; } }); pick.push(best); }
    const node = {}; NAMES.forEach((n, i) => (node[n] = pick[i]));
    const path = (a, b) => { const prev = new Array(verts.length).fill(-1), q = [a], seen = new Set([a]); while (q.length) { const v = q.shift(); if (v === b) break; adj[v].forEach((w) => { if (!seen.has(w)) { seen.add(w); prev[w] = v; q.push(w); } }); } const out = [b]; while (out[0] !== a) out.unshift(prev[out[0]]); return out; };
    const slerp = (a, b, t) => { const d = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])), om = Math.acos(d), so = Math.sin(om); if (so < 1e-5) return a.slice(); const ka = Math.sin((1 - t) * om) / so, kb = Math.sin(t * om) / so; return a.map((x, i) => x * ka + b[i] * kb); };
    return { verts, edges, adj, node, path, slerp, NAMES };
  })();

  const MSG_MESH = [
    ['api', 'auth', "cw msg auth --session codex 'token ttl?'"], ['auth', 'api', 'reply · ttl is 15m'],
    ['api', 'billing', "cw msg billing --session claude 'use backoff v2'"], ['billing', 'infra', "cw msg infra --session claude 'raise webhook timeout'"],
    ['infra', 'billing', 'reply · timeout now 30s'], ['web', 'docs', "cw msg docs --session codex 'document retry ui'"],
    ['docs', 'web', 'reply · docs merged'], ['queue', 'search', "cw msg search --session claude 'reindex after retry'"], ['search', 'api', 'reply · index rebuilt'],
  ];
  const MSG_IND = [
    ['you', 'auth', "cw msg auth --session codex 'fix session expiry'"], ['auth', 'you', 'inbox · expiry fixed'],
    ['you', 'docs', "cw msg docs --session codex 'update quickstart'"], ['docs', 'you', 'inbox · quickstart updated'],
    ['you', 'billing', "cw msg billing --session claude 'trace failed invoice'"], ['billing', 'you', 'inbox · root cause found'],
  ];
  const netc = $('#netc'), ng = netc.getContext('2d'), log = $('#log'), lines = [];
  let NW = 0, NH = 0, NDPR = 1, netFrame = 0, netDrawn = false;
  const fitNet = () => {
    const r = netc.getBoundingClientRect();
    if (!r.width || !r.height) return;
    NDPR = Math.min(devicePixelRatio || 1, 2);
    NW = r.width; NH = r.height;
    netc.width = Math.round(NW * NDPR); netc.height = Math.round(NH * NDPR);
    if (netVisible || reduce || !netDrawn) { drawNet(performance.now()); netDrawn = true; }
  };
  let netVisible = true;
  const netLoop = (now) => {
    netFrame = 0;
    if (!netVisible || document.hidden) return;
    drawNet(now);
    netDrawn = true;
    if (!reduce) netFrame = requestAnimationFrame(netLoop);
  };
  const syncNet = () => {
    if (netFrame) { cancelAnimationFrame(netFrame); netFrame = 0; }
    if (reduce) { drawNet(performance.now()); netDrawn = true; }
    else if (netVisible && !document.hidden) netFrame = requestAnimationFrame(netLoop);
  };
  new ResizeObserver(fitNet).observe(netc);
  new IntersectionObserver((es) => { netVisible = lastEntry(es).isIntersecting; syncNet(); }, { rootMargin: '200px' }).observe(netc);
  document.addEventListener('visibilitychange', syncNet);
  addEventListener('pageshow', syncNet);

  let mode = 'ind', mval = 0, manualUntil = 0, phaseStart = performance.now(), mi = 0, nextMsg = 0;
  const PHASE = { ind: 8000, mesh: 12000 };
  const setMode = (m, manual) => {
    if (m !== mode) { mode = m; mi = 0; nextMsg = 0; }
    phaseStart = performance.now(); if (manual) manualUntil = performance.now() + 25000;
    $('#mA').setAttribute('aria-pressed', String(m === 'ind')); $('#mB').setAttribute('aria-pressed', String(m === 'mesh'));
    $('#netcap').textContent = m === 'ind' ? 'Independent. Each sandbox is wired only to you.' : 'Mesh. Sandboxes reach each other hop by hop over encrypted links.';
    if (reduce) drawNet(performance.now());
  };
  $('#mA').addEventListener('click', () => setMode('ind', true)); $('#mB').addEventListener('click', () => setMode('mesh', true));
  const flights = [], pulses = [];
  const pushLog = (m) => {
    const t = new Date().toTimeString().slice(3, 8);
    lines.push([t, m[0] + ' → ' + m[1], m[2]]); while (lines.length > 3) lines.shift();
    log.innerHTML = lines.map((l, k) => `<li class="${k === lines.length - 1 ? 'now' : ''}"><span>${l[0]}</span><span>${l[1]}</span><span>${l[2].replace(/</g, '&lt;')}</span></li>`).join('');
  };
  const launch = (now) => {
    const list = mode === 'mesh' ? MSG_MESH : MSG_IND, m = list[mi++ % list.length];
    let route;
    if (m[0] === 'you' || m[1] === 'you') route = { spoke: true, v: net.node[m[0] === 'you' ? m[1] : m[0]], out: m[0] === 'you' };
    else route = { spoke: false, path: net.path(net.node[m[0]], net.node[m[1]]) };
    const hops = route.spoke ? 2.2 : route.path.length - 1;
    flights.push({ m, route, t0: now, dur: 450 + hops * 380 });
    pushLog(m);
  };
  for (let k = 0; k < 3; k++) pushLog(MSG_IND[k]);

  function drawNet(now) {
    if (!netVisible || !NW) return;
    const t = reduce ? 0 : now / 1000;
    if (!reduce && now > manualUntil && now - phaseStart > PHASE[mode]) setMode(mode === 'ind' ? 'mesh' : 'ind', false);
    const auto = now > manualUntil;
    $('#autoBar').style.width = (auto ? Math.min(1, Math.max(0, now - phaseStart) / PHASE[mode]) * 100 : 100) + '%';
    $('#autoLbl').textContent = auto ? 'Auto' : 'Manual';
    mval += ((mode === 'mesh' ? 1 : 0) - mval) * Math.min(1, reduce ? 1 : 0.06);
    if (!reduce && now > nextMsg) { launch(now); nextMsg = now + (mode === 'mesh' ? 1500 : 1900); }

    const g = ng, W = NW, H = NH, cx = W / 2, cy = H / 2, R = Math.min(W, H) * 0.42;
    g.setTransform(NDPR, 0, 0, NDPR, 0, 0); g.clearRect(0, 0, W, H);
    const yaw = t * 0.12 + 0.6, tilt = 0.32, c1 = Math.cos(yaw), s1 = Math.sin(yaw), c2 = Math.cos(tilt), s2 = Math.sin(tilt);
    const rot = (v) => { const x = v[0] * c1 + v[2] * s1, z0 = -v[0] * s1 + v[2] * c1, y = v[1] * c2 - z0 * s2, z = v[1] * s2 + z0 * c2; return [x, y, z]; };
    const proj = (p) => { const k = R * (1 + 0.14 * p[2]); return [cx + p[0] * k, cy - p[1] * k, p[2]]; };
    const P = net.verts.map((v) => proj(rot(v)));
    const arc = (a, b, n) => { const pts = []; for (let i = 0; i <= n; i++) pts.push(proj(rot(net.slerp(net.verts[a], net.verts[b], i / n)))); return pts; };
    const depthA = (z) => 0.16 + 0.84 * Math.min(1, Math.max(0, (z + 0.55) / 1.1));
    const live = new Map();
    flights.forEach((f) => { if (!f.route.spoke) for (let i = 0; i < f.route.path.length - 1; i++) { const a = f.route.path[i], b = f.route.path[i + 1]; live.set(a < b ? a + '_' + b : b + '_' + a, 1); } });

    const E = net.edges.map(([a, b]) => ({ a, b, z: (P[a][2] + P[b][2]) / 2 })).sort((x, y) => x.z - y.z);
    const drawEdge = (e, front) => {
      if ((e.z >= 0) !== front) return;
      const pts = arc(e.a, e.b, 8), da = depthA(e.z), key = e.a < e.b ? e.a + '_' + e.b : e.b + '_' + e.a, on = live.has(key);
      const strength = 0.14 + 0.86 * mval;
      g.beginPath(); pts.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])));
      g.lineCap = 'round'; g.strokeStyle = on ? COL.signal : COL.ink; g.globalAlpha = on ? 0.95 : da * strength;
      g.lineWidth = (on ? 3.0 : 1 + 1.7 * da * (0.4 + 0.6 * mval)); g.stroke();
      g.globalAlpha = 1;
    };
    const drawCrimps = (front) => P.forEach((p, i) => {
      if ((p[2] >= 0) !== front || Object.values(net.node).includes(i)) return;
      const da = depthA(p[2]), s = (2.5 + 2.5 * da) * (0.5 + 0.5 * mval), n = net.adj[i][0], ang = Math.atan2(P[n][1] - p[1], P[n][0] - p[0]);
      g.save(); g.translate(p[0], p[1]); g.rotate(ang); g.globalAlpha = da * (0.25 + 0.75 * mval); g.fillStyle = COL.ink; g.fillRect(-s * 1.3, -s, s * 2.6, s * 2);
      g.globalAlpha = 1; g.restore();
    });
    const spokes = (front) => net.NAMES.forEach((nm) => {
      const v = net.node[nm], p = P[v]; if ((p[2] >= 0) !== front) return;
      const da = depthA(p[2] * 0.5), flying = flights.some((f) => f.route.spoke && f.route.v === v);
      g.beginPath(); g.moveTo(cx, cy); g.lineTo(p[0], p[1]);
      g.strokeStyle = flying ? COL.signal : COL.ink; g.globalAlpha = flying ? 0.95 : da * (0.12 + 0.78 * (1 - mval)); g.lineWidth = flying ? 2.8 : 1 + 1.4 * (1 - mval);
      g.setLineDash(mval > 0.5 && !flying ? [3, 5] : []); g.stroke(); g.setLineDash([]); g.globalAlpha = 1;
    });
    const chip = (x, y, s, you, label, hot, da) => {
      g.globalAlpha = 0.35 + 0.65 * da;
      g.fillStyle = you ? COL.ink : COL.paper; g.fillRect(x - s / 2, y - s / 2, s, s);
      g.strokeStyle = hot ? COL.signal : COL.ink; g.lineWidth = hot ? 2.2 : 1.3; g.strokeRect(x - s / 2, y - s / 2, s, s);
      const ins = s * 0.42; g.strokeStyle = you ? COL.signal : COL.ink; g.lineWidth = 1; if (you) { g.fillStyle = COL.signal; g.fillRect(x - ins / 2, y - ins / 2, ins, ins); } else g.strokeRect(x - ins / 2, y - ins / 2, ins, ins);
      if (da > 0.45) {
        g.font = `500 ${you ? 12 : 11}px ${getComputedStyle(root).getPropertyValue('--f-mono')}`; g.fillStyle = COL.ink; g.textBaseline = 'middle';
        const tw = g.measureText(label).width, flip = x + s / 2 + 7 + tw > W - 4, ty = Math.min(H - 8, Math.max(8, y - s / 2 + 5));
        g.textAlign = flip ? 'right' : 'left'; g.fillText(label, flip ? x - s / 2 - 7 : x + s / 2 + 7, ty); g.textAlign = 'left';
      }
      g.globalAlpha = 1;
    };
    const hotNames = new Set(); flights.forEach((f) => { const u = (now - f.t0) / f.dur; if (u < 0.25) hotNames.add(f.m[0]); if (u > 0.75) hotNames.add(f.m[1]); });
    const chips = (front) => net.NAMES.forEach((nm) => { const p = P[net.node[nm]]; if ((p[2] >= 0) !== front) return; const da = depthA(p[2]); chip(p[0], p[1], 14 + 12 * da, false, nm, hotNames.has(nm), da); });

    E.forEach((e) => drawEdge(e, false)); drawCrimps(false); spokes(false); chips(false);
    chip(cx, cy, 32, true, 'you', hotNames.has('you'), 1);
    E.forEach((e) => drawEdge(e, true)); drawCrimps(true); spokes(true); chips(true);

    for (let q = flights.length - 1; q >= 0; q--) {
      const f = flights[q], u = (now - f.t0) / f.dur;
      if (u >= 1) { const to = f.m[1] === 'you' ? [cx, cy] : P[net.node[f.m[1]]]; pulses.push({ x: to[0], y: to[1], t0: now }); flights.splice(q, 1); continue; }
      const e = u < 0.5 ? 2 * u * u : 1 - Math.pow(-2 * u + 2, 2) / 2;
      const at = (uu) => {
        if (f.route.spoke) { const p = P[f.route.v], k = f.route.out ? uu : 1 - uu; return [cx + (p[0] - cx) * k, cy + (p[1] - cy) * k]; }
        const n = f.route.path.length - 1, x = uu * n, i = Math.min(n - 1, Math.floor(x)), pts = arc(f.route.path[i], f.route.path[i + 1], 6), k = (x - i) * 6, j = Math.min(5, Math.floor(k)), r = k - j;
        return [pts[j][0] + (pts[j + 1][0] - pts[j][0]) * r, pts[j][1] + (pts[j + 1][1] - pts[j][1]) * r];
      };
      g.strokeStyle = COL.signal; g.lineWidth = 2.8; g.lineCap = 'round'; g.beginPath();
      for (let k = 0; k <= 10; k++) { const pt = at(Math.max(0, e - 0.12 + k * 0.012)); k ? g.lineTo(pt[0], pt[1]) : g.moveTo(pt[0], pt[1]); } g.stroke();
      const d = at(e); g.fillStyle = COL.signal; g.beginPath(); g.arc(d[0], d[1], 5, 0, 7); g.fill();
      const txt = f.m[2].startsWith('cw msg') ? f.m[2].replace(/^cw msg \S+ --session \S+ /, '') : f.m[2];
      g.font = `400 11px ${getComputedStyle(root).getPropertyValue('--f-mono')}`; const tw = Math.min(W - 8, g.measureText(txt).width + 12), bx = Math.min(W - tw - 4, Math.max(4, d[0] + 10)), by = Math.min(H - 22, Math.max(4, d[1] - 24));
      g.fillStyle = COL.paper; g.fillRect(bx, by, tw, 18); g.strokeStyle = COL.signal; g.lineWidth = 1; g.strokeRect(bx + 0.5, by + 0.5, tw - 1, 17);
      g.fillStyle = COL.ink; g.textBaseline = 'middle'; g.fillText(txt, bx + 6, by + 9.5);
    }
    for (let q = pulses.length - 1; q >= 0; q--) {
      const pu = pulses[q], u = (now - pu.t0) / 700; if (u >= 1) { pulses.splice(q, 1); continue; }
      g.strokeStyle = COL.signal; g.globalAlpha = 1 - u; g.lineWidth = 1.5; g.beginPath(); g.arc(pu.x, pu.y, 10 + 20 * u, 0, 7); g.stroke(); g.globalAlpha = 1;
    }
  }
  setMode('ind', false);
  fitNet();
  syncNet();
  onLook.push(() => { drawNet(performance.now()); netDrawn = true; });
  }

  /* ---------- exploded isolation diagram (#isoc) & sizing trays (#szc) ---------- */
  const IT = {};
  const readTok = (el) => {
    const cs = getComputedStyle(el || document.body);
    const tok = {};
    ['paper', 'ink', 'grey', 'signal'].forEach((k) => (tok[k] = cs.getPropertyValue('--' + k).trim()));
    tok.paper = cs.getPropertyValue('--bento-card-solid').trim() || tok.paper;
    tok.sans = cs.getPropertyValue('--f-sans');
    tok.mono = cs.getPropertyValue('--f-mono');
    return tok;
  };
  const isoTok = (el) => Object.assign(IT, readTok(el || $('#isoc') || document.body));
  isoTok();
  const rgbT = (c) => { c = String(c).trim(); if (c[0] === '#') { const n = parseInt(c.slice(1, 7), 16); return [n >> 16 & 255, n >> 8 & 255, n & 255]; } const m = c.match(/[\d.]+/g); return m ? m.slice(0, 3).map(Number) : [0, 0, 0]; };
  const mixT = (a, b, t) => { const A = rgbT(a), B = rgbT(b); return `rgb(${A.map((v, i) => Math.round(v + (B[i] - v) * t)).join(',')})`; };
  const easeT = (x) => (x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x));
  if ($('#isoc')) {
  let confOn = false;
  const isoCv = $('#isoc'), isoBox = isoCv.parentNode, ig = isoCv.getContext('2d');
  onLook.push(() => requestAnimationFrame((now) => { isoTok(); isoDraw(now); }));
  const ISOC = { w: 0, h: 0, k: 1, conf: 0, t0: null, oy: null, hover: -1, hoverKey: null, rects: [], keys: [], vis: false };
  let isoW = 0, isoRaf = 0;
  const isoFit = (force) => {
    const w = isoBox.clientWidth;
    if (!w || (force !== true && Math.abs(w - isoW) < 0.5)) return;
    isoW = w;
    const h = Math.round(Math.min(480, w * (w < 560 ? 1.08 : 0.76))), d = Math.min(devicePixelRatio || 1, 2);
    isoCv.style.height = h + 'px'; isoCv.width = Math.round(w * d); isoCv.height = Math.round(h * d);
    ISOC.w = w; ISOC.h = h; ig.setTransform(d, 0, 0, d, 0, 0); ISOC.oy = null;
    if (ISOC.vis || reduce || !isoRaf) isoDraw(performance.now());
  };
  const isoLoop = (now) => {
    isoRaf = 0;
    if (!ISOC.w || !ISOC.h) return;
    if (ISOC.vis || ISOC.oy == null) isoDraw(now);
    if (!reduce && ISOC.vis && !document.hidden) isoRaf = requestAnimationFrame(isoLoop);
  };
  const syncIso = () => {
    if (isoRaf) { cancelAnimationFrame(isoRaf); isoRaf = 0; }
    ISOC.last = 0;
    if (reduce) { if (ISOC.w && ISOC.h) isoDraw(performance.now()); }
    else if (ISOC.vis && !document.hidden) isoRaf = requestAnimationFrame(isoLoop);
    else if (ISOC.oy == null && ISOC.w && ISOC.h) isoRaf = requestAnimationFrame(isoLoop);
  };
  new ResizeObserver(() => isoFit()).observe(isoBox); window.cwRelayout = () => isoFit();
  new IntersectionObserver((es) => {
    const e = lastEntry(es);
    ISOC.vis = e.isIntersecting;
    if (ISOC.vis && ISOC.t0 == null) ISOC.t0 = performance.now() / 1000;
    syncIso();
  }, { threshold: 0 }).observe(isoCv);
  document.addEventListener('visibilitychange', syncIso);
  addEventListener('pageshow', syncIso);
  isoCv.addEventListener('pointermove', (e) => { const r = isoCv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top; ISOC.hover = ISOC.rects.findIndex((q) => x >= q[0] - 4 && x <= q[2] + 4 && y >= q[1] - 4 && y <= q[3] + 4); isoCv.style.cursor = ISOC.hover >= 0 ? 'pointer' : 'default'; });
  isoCv.addEventListener('pointerleave', () => { ISOC.hover = -1; });
  // the list beside it points at the same parts
  const ROWKEYS = ['hw', 'host', 'hyp', 'ker', 'ses', 'mem'];
  $$('.layers > div').forEach((row, i) => { row.dataset.k = ROWKEYS[i]; row.addEventListener('mouseenter', () => (ISOC.hoverKey = ROWKEYS[i])); row.addEventListener('mouseleave', () => (ISOC.hoverKey = null)); });
  const STEPS = ['auth writes a file', 'its own guest kernel takes the call', 'the hypervisor passes the write on', 'the host kernel queues it', 'the disk stores it'];
  const STEPS_C = ['auth writes a file', 'its kernel encrypts the page with its own key', 'the hypervisor passes on ciphertext', 'the host kernel sees only ciphertext', 'the disk stores ciphertext'];

  const isoDraw = (now) => {
    const g = ig, { w, h } = ISOC;
    if (!w || !h) return;
    isoTok(isoCv);
    const t = reduce ? 0 : now / 1000, dt = Math.max(0, Math.min(0.1, (now - (ISOC.last || now)) / 1000)); ISOC.last = now;
    const Cc = Math.cos(Math.PI / 6), Sn = Math.sin(Math.PI / 6);
    const bt = reduce || ISOC.t0 == null ? 99 : Math.max(0, t - ISOC.t0), built = bt > 4.4;
    const target = reduce ? 1 : !built ? 1 : 0.5 + 0.5 * Math.cos((bt - 4.4) * 0.5);
    ISOC.k += (target - ISOC.k) * (reduce ? 1 : Math.min(1, 3 * dt)); ISOC.conf += ((confOn ? 1 : 0) - ISOC.conf) * (reduce ? 1 : Math.min(1, 4 * dt));
    const k = easeT(ISOC.k), cf = easeT(ISOC.conf), gap = 0.5 + 2.2 * k;
    const fs = w < 560 ? 11 : 12, sub = 'auth · codex · 8 GB', shared = confOn ? 'shared · sees ciphertext' : 'shared';
    // label column: measured, so labels are never clipped; the drawing takes the rest
    g.font = `500 ${fs}px ${IT.sans}`; let lw = Math.max(...['VM boundary', 'Encrypted memory', 'Session', 'Guest kernel', 'Hypervisor', 'Host kernel', 'Hardware'].map((n) => g.measureText(n).width));
    g.font = `400 ${Math.round(fs * 0.85)}px ${IT.mono}`; [sub, 'shared · sees ciphertext', 'shared'].forEach((x) => (lw = Math.max(lw, g.measureText(x).width)));
    const mk = 26, colW = Math.ceil(lw + mk + 10 + 18), drawW = w - colW;
    const u = Math.min(drawW / 18, (h - 44) / 28), R = 8.5 * Cc * u, lead = Math.min(48, Math.max(24, drawW - 2 * R - 6)), shift = Math.max(0, (w - (2 * R + 6 + lead + colW)) / 2);
    const ox = R + 6 + shift, colX = Math.min(ox + R + lead + 14, w - colW + 14);
    let oy = 0; const P = (x, y, z) => [ox + (x - y) * Cc * u, oy + (x + y) * Sn * u - z * u];
    g.clearRect(0, 0, w, h);
    const L = [
      { key: 'hw', x: -5, y: -3.5, dx: 10, dy: 7, dz: 0.8 },
      { key: 'host', x: -5, y: -3.5, dx: 10, dy: 7, dz: 0.45 },
      { key: 'hyp', x: -5, y: -3.5, dx: 10, dy: 7, dz: 0.45 },
      { key: 'mem', x: -3, y: -2, dx: 6, dy: 4, dz: 0.3 * cf },
      { key: 'ker', x: -3, y: -2, dx: 6, dy: 4, dz: 0.45 },
      { key: 'ses', x: -3, y: -2, dx: 6, dy: 4, dz: 0.75 },
    ];
    const order = { hw: 0, host: 1, hyp: 2, mem: 3, ker: 3, ses: 4 };
    let z = 0; L.forEach((l) => { if (l.key === 'mem') z += gap * 0.25; if (l.key === 'mem' && cf < 0.01) { l.z = z; l.a = 0; l.drop = 0; return; } l.z = z; z += l.dz + (l.key === 'mem' ? gap * 0.6 * cf : gap); l.a = easeT((bt - order[l.key] * 0.55) / 0.6) * (l.key === 'mem' ? cf : 1); l.drop = (1 - easeT((bt - order[l.key] * 0.55) / 0.6)) * 3; });
    const S = L.find((l) => l.key === 'ses'), K = L.find((l) => l.key === 'ker'), M = L.find((l) => l.key === 'mem');
    const zTop = S.z + S.dz, vmZ = (cf > 0.01 ? M.z : K.z) - gap * 0.3, vmTop = zTop + 0.3;
    const zMax = Math.max(...L.map((l) => l.z + l.drop + l.dz)) + 0.9, oyT = (h - 22) / 2 + (zMax * u) / 2;
    ISOC.oy = ISOC.oy == null || reduce ? oyT : ISOC.oy + (oyT - ISOC.oy) * Math.min(1, dt * 4); oy = ISOC.oy;
    const hover = ISOC.hover >= 0 ? ISOC.keys[ISOC.hover] : ISOC.hoverKey, hiKey = hover || ISOC.flash || null;
    const slab = (l) => {
      if (l.a <= 0.001 || l.dz <= 0.001) return;
      const z0 = l.z + l.drop, cc = (i, j, kk) => P(l.x + i * l.dx, l.y + j * l.dy, z0 + kk * l.dz), ink = l.key === 'ses', mem = l.key === 'mem';
      const hi = hiKey === l.key, dim = hover && hover !== l.key;
      g.globalAlpha = l.a * (dim ? 0.28 : 1);
      const stroke = hi || mem ? IT.signal : IT.ink, lw2 = hi ? 1.6 : 1;
      const face = (pts, fill) => { g.beginPath(); pts.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1]))); g.closePath(); g.fillStyle = fill; g.fill(); g.strokeStyle = stroke; g.lineWidth = lw2; g.stroke(); };
      face([cc(1, 0, 0), cc(1, 1, 0), cc(1, 1, 1), cc(1, 0, 1)], ink ? mixT(IT.ink, IT.paper, 0.35) : mem ? mixT(IT.paper, IT.signal, 0.35) : mixT(IT.paper, IT.ink, 0.14));
      face([cc(1, 1, 0), cc(0, 1, 0), cc(0, 1, 1), cc(1, 1, 1)], ink ? mixT(IT.ink, IT.paper, 0.2) : mem ? mixT(IT.paper, IT.signal, 0.22) : mixT(IT.paper, IT.ink, 0.07));
      if (l.key === 'hw') { const o = cc(0, 1, 1); g.save(); g.transform(Cc, Sn, 0, 1, o[0], o[1]); g.strokeStyle = mixT(IT.paper, IT.ink, 0.45); g.lineWidth = 1; for (let x = u * 0.6; x < l.dx * u - u * 0.4; x += Math.max(4, u * 0.35)) { g.beginPath(); g.moveTo(x, l.dz * u * 0.25); g.lineTo(x, l.dz * u * 0.75); g.stroke(); } g.restore(); }
      const top = [cc(0, 0, 1), cc(1, 0, 1), cc(1, 1, 1), cc(0, 1, 1)];
      face(top, ink ? IT.ink : mem ? mixT(IT.paper, IT.signal, 0.12) : IT.paper);
      const o = cc(0, 0, 1), W = l.dx * u, D = l.dy * u, fpx = Math.max(7, u * 0.42);
      g.save(); g.beginPath(); top.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1]))); g.closePath(); g.clip();
      g.transform(Cc, Sn, -Cc, Sn, o[0], o[1]);   // the face's own coordinates: 1px along each edge
      const faint = mixT(IT.paper, IT.ink, 0.2), print = (txt, x, y, size, col, weight = 500) => { g.fillStyle = col; g.font = `${weight} ${size}px ${IT.mono}`; g.textAlign = 'left'; g.textBaseline = 'alphabetic'; g.fillText(txt, x, y); };
      g.lineWidth = 1;
      if (l.key === 'hw') {
        g.strokeStyle = faint; for (let i = -D; i < W; i += Math.max(5, u * 0.4)) { g.beginPath(); g.moveTo(i, D); g.lineTo(i + D, 0); g.stroke(); }
        const part = (x, y, ww, hh, label, col) => { g.fillStyle = IT.paper; g.fillRect(x, y, ww, hh); g.strokeStyle = col || IT.ink; g.strokeRect(x, y, ww, hh); if (label) print(label, x + u * 0.25, y + hh - u * 0.25, fpx * 0.9, col || IT.ink); };
        part(u * 0.8, u * 0.9, u * 3, u * 3, cf > 0.5 ? 'SEV-SNP' : 'CPU', cf > 0.5 ? IT.signal : IT.ink);
        for (let i = 0; i < 4; i++) part(u * 4.4 + i * u * 0.7, u * 0.8, u * 0.4, u * 3.2, '');
        print('MEM', u * 4.4, u * 4.6, fpx * 0.9, IT.ink); part(u * 7.6, u * 0.9, u * 1.6, u * 2.2, ''); print('DISK', u * 7.6, u * 3.7, fpx * 0.9, IT.ink);
        print('HARDWARE', u * 0.4, D - u * 0.45, fpx, IT.grey);
      } else if (l.key === 'host') {
        g.fillStyle = mixT(IT.paper, IT.ink, 0.35); const st = Math.max(5, u * 0.5);
        for (let x = st / 2; x < W; x += st) for (let y = st / 2; y < D; y += st) { g.beginPath(); g.arc(x, y, Math.max(0.7, u * 0.05), 0, 7); g.fill(); }
        print('HOST KERNEL', u * 0.4, D - u * 0.45, fpx, IT.grey);
      } else if (l.key === 'hyp') {
        g.strokeStyle = faint; for (let y = u * 0.35; y < D; y += Math.max(4, u * 0.35)) { g.beginPath(); g.moveTo(0, y); g.lineTo(W, y); g.stroke(); }
        g.fillStyle = IT.paper; g.fillRect(u * 1.6, u * 1.1, u * 6.8, u * 4.8); g.setLineDash([3, 3]); g.strokeStyle = IT.signal; g.strokeRect(u * 1.6, u * 1.1, u * 6.8, u * 4.8); g.setLineDash([]);
        print('VM SLOT', u * 1.85, u * 1.1 + fpx * 1.3, fpx * 0.9, IT.signal);
        print('HYPERVISOR', u * 0.4, D - u * 0.45, fpx, IT.grey);
      } else if (l.key === 'ker') {
        g.strokeStyle = faint; for (let x = u * 0.3; x < W; x += Math.max(4, u * 0.3)) { g.beginPath(); g.moveTo(x, 0); g.lineTo(x, D); g.stroke(); }
        g.fillStyle = IT.paper; g.fillRect(u * 0.25, D - u * 1.05, u * 3.6, u * 0.8); print('GUEST KERNEL', u * 0.4, D - u * 0.45, fpx, IT.ink);
      } else if (mem) {
        print('ENCRYPTED · KEY 0x7F3A…', u * 0.4, D - u * 0.45, fpx * 0.9, IT.signal);
        g.fillStyle = mixT(IT.paper, IT.signal, 0.5); for (let i = 0; i < 18; i++) { const x = u * 0.4 + (i % 9) * u * 0.6, y = u * (0.8 + Math.floor(i / 9) * 0.6); print(((i * 2654435761 + Math.floor(t * 2)) >>> 0).toString(16).slice(0, 2).toUpperCase(), x, y, fpx * 0.8, mixT(IT.paper, IT.signal, 0.6), 400); }
      } else {
        print('auth', u * 0.45, u * 1.3, Math.max(10, u * 0.9), IT.paper);
        print('codex · 8 GB', u * 0.45, u * 2.05, fpx, mixT(IT.ink, IT.paper, 0.6), 400);
        g.fillStyle = mixT(IT.ink, IT.paper, 0.55);
        for (let i = 0; i < 3; i++) { const wv = reduce ? 0.6 : 0.35 + 0.5 * (0.5 + 0.5 * Math.sin(t * (1.3 + i * 0.7) + i * 2)); g.fillRect(u * 0.45, u * (2.6 + i * 0.42), u * 4.6 * wv, Math.max(1.5, u * 0.14)); }
      }
      g.restore(); g.globalAlpha = 1;
    };
    const hyp = L.find((l) => l.key === 'hyp'), pinP = easeT((bt - 3.6) / 0.7);
    const pin = (x, y, p) => {
      if (p <= 0) return; const top = zTop + 0.9, bot = hyp.z + hyp.dz, z0 = top - (top - bot) * p;
      const a = P(x, y, z0), b = P(x, y, top); g.setLineDash([2, 4]); g.strokeStyle = IT.grey; g.lineWidth = 1; g.beginPath(); g.moveTo(a[0], a[1]); g.lineTo(b[0], b[1]); g.stroke(); g.setLineDash([]);
      g.fillStyle = IT.paper; g.strokeStyle = IT.grey; g.beginPath(); g.arc(b[0], b[1], 2.6, 0, 7); g.fill(); g.stroke();
      if (p >= 1) { g.fillStyle = IT.grey; g.beginPath(); g.arc(a[0], a[1], 1.8, 0, 7); g.fill(); }
    };
    ['hw', 'host', 'hyp'].forEach((key) => slab(L.find((l) => l.key === key)));
    [[-3, -2], [3, -2], [-3, 2]].forEach(([x, y]) => pin(x, y, pinP));
    ['mem', 'ker', 'ses'].forEach((key) => slab(L.find((l) => l.key === key)));
    // the VM boundary: dashed and slowly marching; sealed solid in confidential mode
    const vmP = easeT((bt - 2.9) / 0.9);
    if (vmP > 0) {
      const vx = -3.4, vy = -2.4, vdx = 6.8, vdy = 4.8, vdz = vmTop - vmZ, q = (i, j, kk) => P(vx + i * vdx, vy + j * vdy, vmZ + kk * vdz);
      const E = [[0,0,0,1,0,0],[1,0,0,1,1,0],[1,1,0,0,1,0],[0,1,0,0,0,0],[0,0,1,1,0,1],[1,0,1,1,1,1],[1,1,1,0,1,1],[0,1,1,0,0,1],[0,0,0,0,0,1],[1,0,0,1,0,1],[1,1,0,1,1,1],[0,1,0,0,1,1]];
      g.globalAlpha = hover && hover !== 'vm' ? 0.3 : 1; g.strokeStyle = IT.signal; g.lineWidth = hiKey === 'vm' || cf > 0.5 ? 1.6 : 1;
      g.setLineDash(cf > 0.5 ? [] : [4, 3]); g.lineDashOffset = reduce ? 0 : -t * 10;
      E.forEach((e) => { const a2 = q(e[0], e[1], e[2]), b2 = q(e[3], e[4], e[5]); g.beginPath(); g.moveTo(a2[0], a2[1]); g.lineTo(a2[0] + (b2[0] - a2[0]) * vmP, a2[1] + (b2[1] - a2[1]) * vmP); g.stroke(); });
      g.setLineDash([]); g.lineDashOffset = 0;
      if (vmP >= 1) [[0, 0], [1, 0], [1, 1], [0, 1]].forEach(([i, j]) => { const p = q(i, j, 1); g.fillStyle = IT.signal; g.fillRect(p[0] - 2, p[1] - 2, 4, 4); });
      g.globalAlpha = 1;
    }
    pin(3, 2, pinP);
    // a write, traced down through its own stack
    ISOC.flash = null; let stepNow = -1;
    if (!reduce && built) {
      const pt = t % 6.5;
      if (pt < 3.6) {
        const stops = [S, K, hyp, L[1], L[0]].map((l) => l.z + l.dz), f = pt / 3.6, sg = Math.min(3.999, f * 4), i = Math.floor(sg), zz = stops[i] + (stops[i + 1] - stops[i]) * easeT(sg - i);
        const head = P(1.6, 0.6, zz + 0.05), from = P(1.6, 0.6, stops[0] + 0.05);
        g.strokeStyle = IT.signal; g.lineWidth = 2; g.beginPath(); g.moveTo(from[0], from[1]); g.lineTo(head[0], head[1]); g.stroke();
        g.fillStyle = IT.signal; g.beginPath(); g.moveTo(head[0], head[1] - 5); g.lineTo(head[0] + 5, head[1]); g.lineTo(head[0], head[1] + 5); g.lineTo(head[0] - 5, head[1]); g.closePath(); g.fill();
        stepNow = sg - i < 0.35 ? i : i + 1; if (pt > 3.3) stepNow = 4;
        ISOC.flash = ['ses', 'ker', 'hyp', 'host', 'hw'][Math.min(4, stepNow)];
      }
    }
    // callouts: numbered to match the list beside the figure (4.1 to 4.6), each appearing as its part arrives
    const at = (l) => P(l.x + l.dx, l.y, l.z + l.drop + l.dz / 2);
    const items = [{ key: 'vm', n: 'VM', name: 'VM boundary', at: P(3.4, -2.4, vmTop), vm: true, a: vmP }];
    if (cf > 0.01) items.push({ key: 'mem', n: '4.6', name: 'Encrypted memory', at: at(M), vm: true, a: cf * easeT((bt - 1.65) / 0.6) });
    items.push({ key: 'ses', n: '4.5', name: 'Session', sub, at: at(S), a: S.a }, { key: 'ker', n: '4.4', name: 'Guest kernel', at: at(K), a: K.a },
      { key: 'hyp', n: '4.3', name: 'Hypervisor', sub: shared, at: at(hyp), a: hyp.a }, { key: 'host', n: '4.2', name: 'Host kernel', sub: shared, at: at(L[1]), a: L[1].a }, { key: 'hw', n: '4.1', name: 'Hardware', sub: 'shared', at: at(L[0]), a: L[0].a });
    items.sort((p, q) => p.at[1] - q.at[1]);   // labels follow the drawing top to bottom, so leaders never cross
    ISOC.keys = items.map((x) => x.key);
    const lh = fs + 6, minGap = lh * 2 + 2, ys = items.map((x) => x.at[1]);
    for (let i = 1; i < ys.length; i++) ys[i] = Math.max(ys[i], ys[i - 1] + minGap);
    const over = ys[ys.length - 1] + lh * 1.5 - (h - 24); if (over > 0) for (let i = 0; i < ys.length; i++) ys[i] -= over;
    for (let i = 1; i < ys.length; i++) ys[i] = Math.max(ys[i], ys[i - 1] + minGap);
    ISOC.rects = [];
    items.forEach((it, i) => {
      const y = ys[i], on = hiKey === it.key, col = it.vm || on ? IT.signal : IT.ink;
      g.globalAlpha = (it.a == null ? 1 : Math.max(0, it.a)) * (hover && hover !== it.key ? 0.35 : 1);
      g.strokeStyle = col; g.lineWidth = 1; g.beginPath(); g.moveTo(it.at[0], it.at[1]); g.lineTo(colX - 12, y); g.lineTo(colX, y); g.stroke();
      g.font = `500 ${Math.round(fs * 0.8)}px ${IT.mono}`; const nw = Math.max(mk, g.measureText(it.n).width + 8);
      g.fillStyle = on ? col : IT.paper; g.fillRect(colX, y - 8, nw, 16); g.strokeRect(colX + 0.5, y - 7.5, nw - 1, 15);
      g.fillStyle = on ? IT.paper : col; g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillText(it.n, colX + nw / 2, y + 0.5);
      g.textAlign = 'left'; g.fillStyle = col; g.font = `500 ${fs}px ${IT.sans}`; g.fillText(it.name, colX + nw + 8, y);
      let wid = g.measureText(it.name).width;
      if (it.sub) { g.fillStyle = IT.grey; g.font = `400 ${Math.round(fs * 0.85)}px ${IT.mono}`; g.fillText(it.sub, colX + nw + 8, y + lh); wid = Math.max(wid, g.measureText(it.sub).width); }
      ISOC.rects.push([colX, y - lh / 2, colX + nw + 8 + wid, y + (it.sub ? lh * 1.5 : lh / 2)]);
      g.globalAlpha = 1;
    });
    // the step being traced, under the drawing
    g.textAlign = 'left'; g.textBaseline = 'alphabetic'; g.font = `400 11px ${IT.mono}`; g.fillStyle = stepNow >= 0 ? IT.signal : IT.grey;
    g.fillText(stepNow >= 0 ? `${stepNow + 1}/5 · ${(confOn ? STEPS_C : STEPS)[stepNow]}` : (built || reduce ? 'hover a label to pick out its part' : ''), 0, h - 6);
    // the list beside the figure lights the same part
    $$('.layers > div').forEach((row) => row.classList.toggle('lit', row.dataset.k === hiKey));
  };
  isoFit(true);
  syncIso();
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => isoDraw(performance.now()));
  const setConf = (on) => {
    confOn = on;
    if (reduce) requestAnimationFrame(isoDraw);
    $('#iA').setAttribute('aria-pressed', String(!on)); $('#iB').setAttribute('aria-pressed', String(on)); $('#confRow').classList.toggle('on', on);
    $('#isocap').textContent = on ? 'Confidential. Memory encrypted with its own key; hypervisor and host see only ciphertext.' : 'Hypervisor. Dedicated session, guest kernel, and VM above three shared layers.';
  };
  $('#iA').addEventListener('click', () => setConf(false)); $('#iB').addEventListener('click', () => setConf(true));
  setConf(false);
  }

  /* ---------- six VM memory columns (#szc) ---------- */
  if ($('#szc')) {
    const SESS = [['1.1', 'auth', 'codex', 8], ['1.2', 'api', 'claude', 32], ['1.3', 'billing', 'claude', 16], ['1.4', 'docs', 'codex', 2], ['1.5', 'web', 'codex', 8], ['1.6', 'infra', 'claude', 16]];
    const POS = { auth: -11, docs: -7, api: -1.5, billing: 2.5, web: 6.5, infra: 10.5 }, ORDER = ['auth', 'docs', 'api', 'billing', 'web', 'infra'];
    const PER = 0.16; // column height = BASE + GB x PER, in grid units; BASE is taller on phones so the shortest face still holds its label
    const cv = $('#szc'), box = cv.parentNode, g = cv.getContext('2d');
    const Z = { w: 0, h: 0, vis: false, t0: null, mx: -1, my: -1, hits: [], hoverRow: -1, hT: null, hk: 0 };
    const ph = SESS.map(() => Math.random() * 10), use = SESS.map(() => 0.4), HOGS = [1, 4, 0, 2, 5, 3];
    let zW = 0, drawn = false, szRaf = 0;
    const fit = (force) => {
      const w = box.clientWidth;
      if (!w || (force !== true && Math.abs(w - zW) < 0.5)) return;
      zW = w;
      const h = Math.round(w * 0.64 + 16), d = Math.min(devicePixelRatio || 1, 2);
      cv.style.height = h + 'px'; cv.width = Math.round(w * d); cv.height = Math.round(h * d);
      Z.w = w; Z.h = h; g.setTransform(d, 0, 0, d, 0, 0);
      if (Z.vis || reduce || !drawn) { draw(performance.now()); drawn = true; }
    };
    const loop = (now) => {
      szRaf = 0;
      if (!Z.w || !Z.h) return;
      if (Z.vis || !drawn) { draw(now); drawn = true; }
      if (!reduce && Z.vis && !document.hidden) szRaf = requestAnimationFrame(loop);
    };
    const syncSz = () => {
      if (szRaf) { cancelAnimationFrame(szRaf); szRaf = 0; }
      if (reduce) { if (Z.w && Z.h) { draw(performance.now()); drawn = true; } }
      else if ((Z.vis && !document.hidden) || (!drawn && Z.w && Z.h)) szRaf = requestAnimationFrame(loop);
    };
    new ResizeObserver(() => fit()).observe(box);
    new IntersectionObserver((es) => {
      const e = lastEntry(es);
      Z.vis = e.isIntersecting;
      if (Z.vis && Z.t0 == null) Z.t0 = performance.now() / 1000;
      syncSz();
    }, { threshold: 0 }).observe(cv);
    document.addEventListener('visibilitychange', syncSz);
    addEventListener('pageshow', syncSz);
    cv.addEventListener('pointermove', (e) => { const r = cv.getBoundingClientRect(); Z.mx = e.clientX - r.left; Z.my = e.clientY - r.top; });
    cv.addEventListener('pointerleave', () => { Z.mx = Z.my = -1; });
    const rows = $$('[data-sz-row]'); rows.forEach((row, i) => { row.addEventListener('mouseenter', () => (Z.hoverRow = i)); row.addEventListener('mouseleave', () => (Z.hoverRow = -1)); });
    // isometric helpers
    const Cc = Math.cos(Math.PI / 6), Sn = 0.5;
    const iso = (ox, oy, u) => {
      const P = (x, y, z) => [ox + (x - y) * Cc * u, oy + (x + y) * Sn * u - z * u];
      const poly = (pts, fill, stroke, lw = 1) => { g.beginPath(); pts.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1]))); g.closePath(); if (fill) { g.fillStyle = fill; g.fill(); } if (stroke) { g.strokeStyle = stroke; g.lineWidth = lw; g.stroke(); } };
      const box3 = (x, y, z, dx, dy, dz, o = {}) => { const c = (i, j, k) => P(x + i * dx, y + j * dy, z + k * dz), st = o.stroke || IT.ink, lw = o.lw || 1;
        poly([c(1, 0, 0), c(1, 1, 0), c(1, 1, 1), c(1, 0, 1)], o.sideR || mixT(IT.paper, IT.ink, 0.14), st, lw);
        poly([c(1, 1, 0), c(0, 1, 0), c(0, 1, 1), c(1, 1, 1)], o.sideF || mixT(IT.paper, IT.ink, 0.07), st, lw);
        poly([c(0, 0, 1), c(1, 0, 1), c(1, 1, 1), c(0, 1, 1)], o.top || IT.paper, st, lw); };
      const onTop = (x, y, z, fn) => { const o = P(x, y, z); g.save(); g.transform(Cc, Sn, -Cc, Sn, o[0], o[1]); fn(); g.restore(); };
      const onFront = (x, y, z, fn) => { const o = P(x, y, z); g.save(); g.transform(Cc, Sn, 0, 1, o[0], o[1]); fn(); g.restore(); };
      const wire = (x, y, z, dx, dy, dz, t) => { const c = (i, j, k) => P(x + i * dx, y + j * dy, z + k * dz);
        const E = [[0,0,0,1,0,0],[1,0,0,1,1,0],[1,1,0,0,1,0],[0,1,0,0,0,0],[0,0,1,1,0,1],[1,0,1,1,1,1],[1,1,1,0,1,1],[0,1,1,0,0,1],[0,0,0,0,0,1],[1,0,0,1,0,1],[1,1,0,1,1,1],[0,1,0,0,1,1]];
        g.setLineDash([4, 3]); g.lineDashOffset = -t * 8; g.strokeStyle = IT.signal; g.lineWidth = 1;
        E.forEach((e) => { const a2 = c(e[0], e[1], e[2]), b2 = c(e[3], e[4], e[5]); g.beginPath(); g.moveTo(a2[0], a2[1]); g.lineTo(b2[0], b2[1]); g.stroke(); });
        g.setLineDash([]); g.lineDashOffset = 0; };
      return { P, poly, box3, onTop, onFront, wire };
    };
    const inPoly = (pts, px, py) => { let c = false; for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) { const [xi, yi] = pts[i], [xj, yj] = pts[j]; if ((yi > py) !== (yj > py) && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) c = !c; } return c; };
    const draw = (now) => {
      const { w, h } = Z;
      if (!w || !h) return;
      isoTok(cv);
      const t = reduce ? 0 : now / 1000, bt = reduce || Z.t0 == null ? (reduce ? 99 : 0) : Math.max(0, t - Z.t0);
      if (Z.hT == null && bt > 3) Z.hT = t;
      let lt = Z.hT == null || reduce ? 2.5 : t - Z.hT; if (lt > 9) { Z.hT = t; Z.hk = (Z.hk + 1) % 6; lt = 0; }
      const hog = HOGS[Z.hk];
      // the drawing runs from the top of auth's boundary (the left end sits highest) to the cloud tray's front corner
      const BASE = w < 560 ? 1.7 : 1.1, topU = 9.23 + BASE, u = Math.min(w / 31, (h - 20) / (topU + 8.5)), oy = h / 2 + (topU - 8.5) / 2 * u, J = iso(w / 2 - 0.65 * Cc * u, oy, u);
      const fs = Math.max(8, Math.min(12, u * 0.42)), pad = u * 0.18;
      let hi = Z.hoverRow; for (let k = Z.hits.length - 1; k >= 0; k--) if (inPoly(Z.hits[k].pts, Z.mx, Z.my)) { hi = Z.hits[k].i; break; }
      g.clearRect(0, 0, w, h);
      const tray = (x0, x1, txt) => { J.box3(x0, -3, 0, x1 - x0, 6, 0.5); J.onTop(x0, -3, 0.5, () => { g.fillStyle = IT.grey; g.font = `500 ${Math.max(7, u * 0.38)}px ${IT.mono}`; g.textAlign = 'left'; g.textBaseline = 'alphabetic'; g.fillText(txt, u * 0.35, 6 * u - u * 0.35); }); };
      tray(-12.5, -3.6, 'LOCAL'); tray(-2.9, 14, 'CLOUD');
      Z.hits = [];
      ORDER.forEach((nm) => {
        const i = SESS.findIndex((x) => x[1] === nm), S = SESS[i], gb = S[3], x = POS[nm], y = -1.5, d = 3, rise = reduce ? 1 : easeT((bt - i * 0.3) / 0.9);
        const H = (BASE + gb * PER) * rise, z0 = 0.5, dim = hi >= 0 && hi !== i;
        const calm = 0.3 + 0.15 * Math.sin(t * 0.8 + ph[i]) + 0.07 * Math.sin(t * 2.1 + ph[i] * 2), spike = i === hog ? (lt < 1.2 ? easeT(lt / 1.2) : lt < 5 ? 1 : 1 - easeT((lt - 5) / 1.4)) : 0;
        use[i] = reduce ? (i === hog ? 1 : 0.42) : Math.min(1, calm + (1 - calm) * spike);
        const atCap = use[i] > 0.995 && rise >= 1, lit = atCap || hi === i, al = dim ? 0.3 : 1;
        g.globalAlpha = al;
        J.box3(x, y, z0, d, d, H, { stroke: lit ? IT.signal : IT.ink, lw: lit ? 1.6 : 1 });
        const fillH = H * use[i] * (rise >= 1 ? 1 : 0);
        if (fillH > 0.01) { J.poly([J.P(x + d, y, z0), J.P(x + d, y + d, z0), J.P(x + d, y + d, z0 + fillH), J.P(x + d, y, z0 + fillH)], mixT(IT.paper, IT.signal, atCap ? 0.55 : 0.3)); J.poly([J.P(x + d, y + d, z0), J.P(x, y + d, z0), J.P(x, y + d, z0 + fillH), J.P(x + d, y + d, z0 + fillH)], mixT(IT.paper, IT.signal, atCap ? 0.4 : 0.18)); }
        // a tick every 2 GB down the face's outer edge
        J.onFront(x, y + d, z0 + H, () => { g.strokeStyle = mixT(IT.paper, IT.ink, 0.35); g.lineWidth = 1; for (let k = 2; k < gb; k += 2) { const yy = (gb - k) * PER * u * rise; g.beginPath(); g.moveTo(0, yy); g.lineTo(u * 0.5, yy); g.stroke(); } });
        const c2 = (a2, b2, k) => J.P(x + a2 * d, y + b2 * d, z0 + k * H); g.strokeStyle = lit ? IT.signal : IT.ink; g.lineWidth = lit ? 1.6 : 1;
        [[c2(1, 0, 0), c2(1, 0, 1)], [c2(1, 1, 0), c2(1, 1, 1)], [c2(0, 1, 0), c2(0, 1, 1)]].forEach(([p, q]) => { g.beginPath(); g.moveTo(p[0], p[1]); g.lineTo(q[0], q[1]); g.stroke(); });
        const capZ = z0 + H + 0.25 * rise;
        J.box3(x, y, capZ, d, d, 0.45, { top: IT.ink, sideR: mixT(IT.ink, IT.paper, 0.35), sideF: mixT(IT.ink, IT.paper, 0.2), stroke: IT.ink });
        J.onTop(x, y, capZ + 0.45, () => { g.fillStyle = IT.paper; g.font = `500 ${Math.max(8, u * 0.5)}px ${IT.mono}`; g.textAlign = 'left'; g.textBaseline = 'alphabetic'; g.fillText(S[0], u * 0.3, u * 1.0); });
        // the label, turned 90 degrees and printed up the front face; on a face too short for it, it stands on the cap in the same plane
        if (rise > 0.6) {
          const sub = `${gb} GB`; g.font = `500 ${fs}px ${IT.sans}`; const nW = g.measureText(nm).width; g.font = `400 ${fs * 0.9}px ${IT.mono}`; const sW = g.measureText(sub).width;
          const fits = Math.max(nW, sW) + pad * 2 <= H * u, zb = fits ? z0 : capZ + 0.6;
          g.globalAlpha = al * Math.min(1, (rise - 0.6) / 0.4);
          J.onFront(x, y + d, zb, () => { g.rotate(-Math.PI / 2); g.textAlign = 'left'; g.textBaseline = 'top';
            g.fillStyle = lit ? IT.signal : IT.ink; g.font = `500 ${fs}px ${IT.sans}`; g.fillText(nm, pad, u * 0.75);
            g.fillStyle = lit ? IT.signal : IT.grey; g.font = `400 ${fs * 0.9}px ${IT.mono}`; g.fillText(sub, pad, u * 0.75 + fs * 1.3); });
          g.globalAlpha = al;
        }
        if (rise >= 1) J.wire(x - 0.3, y - 0.3, z0, d + 0.6, d + 0.6, H + 0.9, t);
        g.globalAlpha = 1;
        // the column's outline, for hover
        const zt = capZ + 0.45; Z.hits.push({ i, pts: [J.P(x, y + d, z0), J.P(x + d, y + d, z0), J.P(x + d, y, z0), J.P(x + d, y, zt), J.P(x, y, zt), J.P(x, y + d, zt)] });
      });
      rows.forEach((row, i) => row.classList.toggle('lit', i === hi));
    };
    fit(true);
    onLook.push(() => requestAnimationFrame((now) => { isoTok(); draw(now); }));
    syncSz();
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => draw(performance.now()));
  }

  /* ---------- the wire behind the page ---------- */
  const canvas = $('#wire');
  if (!canvas) return;
  const gl = webgl(canvas, { antialias: false, alpha: true, premultipliedAlpha: true, powerPreference: 'high-performance' });
  if (!gl) { canvas.remove(); return; }
  const ST = {
    top:       { cam: [-0.8, 0.0, 7.2],  tgt: [0.2, 0.0, 0],    roll: -0.14,  spread: 1.0, twist: 1.0,  fade: 0.0,  fov: 40, ws: 1.0 },
    speed:     { cam: [4.2, 0.9, 5.8],   tgt: [-0.4, 0.0, 0],   roll: 0.52,   spread: 1.6, twist: 0.6,  fade: 0.18, fov: 42, ws: 1.0 },
    where:     { cam: [3.6, 0.7, 6.4],   tgt: [-0.4, 0.0, 0],   roll: 0.36,   spread: 1.45, twist: 0.7, fade: 0.22, fov: 42, ws: 1.0 },
    choose:    { cam: [1.4, 0.2, 7.8],   tgt: [0.0, 0.0, 0],    roll: 0.92,   spread: 1.15, twist: 0.9, fade: 0.16, fov: 43, ws: 1.0 },
    sessions:  { cam: [5.0, 1.1, 4.8],   tgt: [-0.6, 0.0, 0],   roll: 0.40,   spread: 1.85, twist: 0.45, fade: 0.24, fov: 42, ws: 1.0 },
    workbench: { cam: [2.2, 0.6, 7.4],   tgt: [-0.2, 0.0, 0],   roll: 1.05,   spread: 1.25, twist: 0.85, fade: 0.14, fov: 43, ws: 1.0 },
    safety:    { cam: [0.0, 0.0, 8.6],   tgt: [0.0, 0.0, 0],    roll: 1.52,   spread: 1.05, twist: 1.0,  fade: 0.12, fov: 44, ws: 1.0 },
    mesh:      { cam: [-1.0, 1.2, 13.5], tgt: [0.6, -0.3, 0],   roll: 0.32,   spread: 4.6, twist: 0.34, fade: 0.22, fov: 44, ws: 2.4 },
    tools:     { cam: [2.8, 1.2, 5.4],   tgt: [-1.1, -0.2, 0],  roll: -0.48,  spread: 1.05, twist: 1.0,  fade: 0.18, fov: 42, ws: 1.0 },
    open:      { cam: [0.0, 0.0, 10.2],  tgt: [0.0, 1.2, 0],    roll: 0.08,   spread: 1.0, twist: 1.0,  fade: 0.22, fov: 44, ws: 1.0 },
    end:       { cam: [0.0, 0.0, 7.2],   tgt: [0.0, 1.15, 0],   roll: -0.10,  spread: 1.0, twist: 1.0,  fade: 0.10, fov: 40, ws: 1.0 },
  };
  const glyphAtlas = (() => {
    const N = 8, S2 = 64, cv = document.createElement('canvas'); cv.width = cv.height = N * S2;
    const g = cv.getContext('2d'); g.fillStyle = '#000'; g.fillRect(0, 0, cv.width, cv.height);
    g.fillStyle = '#fff'; g.textAlign = 'center'; g.textBaseline = 'middle';
    g.font = '600 44px "MS Gothic","Hiragino Kaku Gothic ProN","Hiragino Sans","Noto Sans JP","Yu Gothic",monospace';
    const set = Array.from('ｦｱｳｴｵｶｷｹｺｻｼｽｾｿﾀﾂﾃﾅﾆﾇﾈﾊﾋﾎﾏﾐﾑﾒﾓﾔﾕﾗﾘﾜ0123456789Z:."=*+-<>¦|_');
    for (let i = 0; i < N * N; i++) { g.save(); g.translate((i % N) * S2 + 32, Math.floor(i / N) * S2 + 33); g.scale(-1, 1); g.fillText(set[i % set.length], 0, 0); g.restore(); }
    const img = g.getImageData(0, 0, cv.width, cv.height), d = img.data, W2 = cv.width;
    for (let i = 0; i < N * N; i++) {
      const x0 = (i % N) * S2, y0 = Math.floor(i / N) * S2; let L = S2, R = -1;
      for (let y = y0; y < y0 + S2; y++) for (let x = x0; x < x0 + S2; x++) if (d[(y * W2 + x) * 4] > 60) { if (x - x0 < L) L = x - x0; if (x - x0 > R) R = x - x0; }
      const l = R < 0 ? 0.5 : L / S2, r = R < 0 ? 0.5 : (R + 1) / S2;
      for (let y = y0; y < y0 + S2; y++) for (let x = x0; x < x0 + S2; x++) { const o = (y * W2 + x) * 4; d[o + 1] = Math.round(l * 255); d[o + 2] = Math.round(r * 255); }
    }
    g.putImageData(img, 0, 0);
    return cv;
  })();

  let U = {}, trU = null, wireLost = false, wireReady = false, wireRaf = 0, wireGen = 0;
  const maxWireScale = () => (innerWidth <= 900 ? 1 : Math.min(devicePixelRatio || 1, 2));
  let scale = maxWireScale();
  const rgb = (h) => { const n = parseInt(h.slice(1, 7), 16); return [(n >> 16 & 255) / 255, (n >> 8 & 255) / 255, (n & 255) / 255]; };
  const setColours = (c) => {
    if (!wireReady || wireLost || gl.isContextLost()) return;
    const pa = rgb(c.paper), st = rgb(c.steel), sa = a01(c.steel), ra = a01(c.rim);
    gl.uniform3f(U.uBg, ...pa); gl.uniform3f(U.uSteel, ...st.map((v, i) => pa[i] + (v - pa[i]) * sa)); gl.uniform3f(U.uSig, ...rgb(c.signal)); gl.uniform3f(U.uRim, ...rgb(c.rim).map((v) => v * ra));
    const darkSurface = resolved() === 'dark';
    const rc = rgb(c.rain), hc = darkSurface ? rc.map((v) => v + (1 - v) * 0.6) : rc.map((v, i) => v + (rgb(c.ink)[i] - v) * 0.45);
    gl.uniform3f(U.uRainH, ...hc); gl.uniform3f(U.uRainC, ...rc); gl.uniform1f(U.uRain, LOOK.fx.rain ? a01(c.rain) : 0);
    if (reduce) requestAnimationFrame(frame);
  };
  const resize = () => {
    scale = Math.min(scale, maxWireScale());
    const w = Math.max(2, Math.floor(innerWidth * scale));
    const h = Math.max(2, Math.floor(innerHeight * scale));
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }
    if (wireReady && !wireLost && !gl.isContextLost()) {
      gl.viewport(0, 0, canvas.width, canvas.height);
      if (reduce) requestAnimationFrame(frame);
    }
  };

  const secs = $$('[data-st]'), keys = secs.map((s) => s.dataset.stKey || s.id);
  const lerp = (a, b, k) => a + (b - a) * k, ss = (a, b, x) => { const t = Math.min(1, Math.max(0, (x - a) / (b - a))); return t * t * (3 - 2 * t); };
  const P = JSON.parse(JSON.stringify(ST.top));
  const TR = [], trV = new Float32Array(96); let trLast = null;
  const HV = { px: null, py: null, x: 0, s: 0, v: 0, t: 0 }, CAMS = { ok: false };
  const nz = (v) => { const l = Math.hypot(...v) || 1; return v.map((q) => q / l); };
  const ropeAt = (px, py) => {
    if (!CAMS.ok) return null;
    const { W, H, th, cam, tgt, roll, outer, fade } = CAMS, ux = (px * scale - 0.5 * W) / H * 2, uy = (0.5 * H - py * scale) / H * 2;
    const fw = nz([tgt[0] - cam[0], tgt[1] - cam[1], tgt[2] - cam[2]]), rt = nz([-fw[2], 0, fw[0]]), up = [rt[1] * fw[2] - rt[2] * fw[1], rt[2] * fw[0] - rt[0] * fw[2], rt[0] * fw[1] - rt[1] * fw[0]];
    const c = Math.cos(roll), sn = Math.sin(roll), rot = (v) => [c * v[0] + sn * v[1], -sn * v[0] + c * v[1], v[2]];
    const ro = rot(cam), rd = rot(nz([0, 1, 2].map((k) => fw[k] + (ux * rt[k] + uy * up[k]) * th)));
    const den = rd[1] * rd[1] + rd[2] * rd[2], t = den > 1e-6 ? -(ro[1] * rd[1] + ro[2] * rd[2]) / den : -1;
    const d0 = Math.hypot(ro[1] + rd[1] * t, ro[2] + rd[2] * t);
    return t > 0 && d0 < outer + 0.2 && fade < 0.9 ? ro[0] + rd[0] * t : null;
  };
  addEventListener('pointermove', (e) => {
    if (e.pointerType === 'touch' || reduce) return;
    const moved = HV.px == null ? 0 : Math.hypot(e.clientX - HV.px, e.clientY - HV.py);
    HV.px = e.clientX; HV.py = e.clientY;
    const x0 = moved > 0 ? ropeAt(HV.px, HV.py) : null;
    if (x0 != null) { HV.x = HV.s < 0.05 ? x0 : HV.x + (x0 - HV.x) * 0.5; HV.v = Math.min(9, HV.v + Math.min(moved, 30) * 0.28); }
    if (LOOK.fx.rain && LOOK.fx.ripple) {
      const x = e.clientX, y = e.clientY + scrollY;
      if (!trLast || time - trLast[2] > 0.25) { TR.push({ x, y, t0: time }); if (TR.length > 24) TR.shift(); trLast = [x, y, time]; }
    }
  }, { passive: true });
  document.addEventListener('pointerleave', () => { HV.px = null; });
  addEventListener('blur', () => { HV.px = null; });

  let time = 0, rainT = 0, last = performance.now(), acc = 0, frames = 0, placed = false;
  function frame(now) {
    wireRaf = 0;
    if (!wireReady || wireLost || gl.isContextLost() || document.hidden) return;
    const dt = Math.max(0, Math.min(0.05, (now - last) / 1000)); last = now;
    if (!reduce) { time += dt; rainT += dt * LOOK.fx.rainSpeed; }
    acc += dt; frames++;
    if (!reduce && acc > 1.5) {
      const fps = frames / acc;
      const maxS = maxWireScale();
      if (fps < 28 && scale > 0.5) { scale = Math.max(0.5, scale * 0.8); resize(); }
      else if (fps > 52 && scale < maxS) { scale = Math.min(maxS, scale / 0.85); resize(); }
      acc = 0; frames = 0;
    }
    const mid = innerHeight * 0.5; let i = 0, prog = 0;
    secs.forEach((s, k) => { const r = s.getBoundingClientRect(); if (r.top <= mid) { i = k; prog = Math.min(1, Math.max(0, (mid - r.top) / r.height)); } });
    const A = ST[keys[i]] || ST.top, B = ST[keys[Math.min(keys.length - 1, i + 1)]] || A;
    const k = ss(0.55, 1, prog), f = reduce || !placed ? 1 : Math.min(1, dt * 2.4);
    placed = true;
    for (let j = 0; j < 3; j++) { P.cam[j] = lerp(P.cam[j], lerp(A.cam[j], B.cam[j], k), f); P.tgt[j] = lerp(P.tgt[j], lerp(A.tgt[j], B.tgt[j], k), f); }
    ['roll', 'spread', 'twist', 'fade', 'fov', 'ws'].forEach((n) => (P[n] = lerp(P[n], lerp(A[n], B[n], k), f)));
    const drift = reduce ? 0 : Math.sin(time * 0.3) * 0.04;
    gl.uniform2f(U.uRes, canvas.width, canvas.height); gl.uniform1f(U.uTime, time);
    gl.uniform1f(U.uTan, Math.tan(P.fov * Math.PI / 360)); gl.uniform1f(U.uRoll, P.roll + drift * 0.5);
    gl.uniform1f(U.uSpread, P.spread); gl.uniform1f(U.uWS, P.ws); gl.uniform1f(U.uTwist, P.twist);
    gl.uniform1f(U.uFade, P.fade); gl.uniform1f(U.uPulse, 1); gl.uniform1f(U.uSoft, LOOK.soft);
    gl.uniform1f(U.uPx, scale); gl.uniform1f(U.uRainT, rainT);
    if (LOOK.fx.rain) {
      const cols = innerWidth > 900 ? 12 : 6, gap = 16, colW = (innerWidth - gap * (cols + 1)) / cols;
      const rowH = 24, n = Math.max(1, Math.round(colW / rowH));
      gl.uniform4f(U.uRainG, gap * scale, colW * scale, (colW + gap) * scale, n);
      gl.uniform2f(U.uRainR, rowH * scale, scrollY * scale); gl.uniform1f(U.uRainN, cols);
      trV.fill(0); TR.forEach((r, idx) => { const age = time - r.t0; if (age < 0.6) trV.set([r.x * scale, r.y * scale, age, 1], idx * 4); }); gl.uniform4fv(trU, trV);
    }
    gl.uniform3f(U.uCam, P.cam[0] + drift, P.cam[1], P.cam[2]); gl.uniform3f(U.uTgt, ...P.tgt);
    Object.assign(CAMS, { ok: true, W: canvas.width, H: canvas.height, th: Math.tan(P.fov * Math.PI / 360), cam: [P.cam[0] + drift, P.cam[1], P.cam[2]], tgt: P.tgt.slice(), roll: P.roll + drift * 0.5, outer: 0.6667 * P.spread + 0.3333 * P.ws, fade: P.fade });
    const nowS = now / 1000, sdt = Math.min(0.05, HV.t ? Math.max(0, nowS - HV.t) : 0.016); HV.t = nowS;
    HV.v += (-90 * HV.s - 2 * 0.8 * Math.sqrt(90) * HV.v) * sdt; HV.s += HV.v * sdt;
    if (HV.s > 1) { HV.s = 1; HV.v = Math.min(HV.v, 0); }
    if (Math.abs(HV.s) < 0.002 && Math.abs(HV.v) < 0.02) { HV.s = 0; HV.v = 0; }
    gl.uniform3f(U.uHov, HV.x, HV.s, 1.15);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    if (!reduce && !document.hidden && !wireLost && wireReady) wireRaf = requestAnimationFrame(frame);
  }
  const syncWire = () => {
    if (wireRaf) { cancelAnimationFrame(wireRaf); wireRaf = 0; }
    if (!wireReady || wireLost || gl.isContextLost() || document.hidden) return;
    last = performance.now();
    wireRaf = requestAnimationFrame(frame);
  };
  const initWireGl = async () => {
    const gen = ++wireGen;
    wireReady = false;
    if (wireLost || gl.isContextLost()) return false;
    const sh = (type, src) => { const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); return s; };
    const prog = gl.createProgram(), vs = sh(gl.VERTEX_SHADER, 'attribute vec2 p; void main(){ gl_Position = vec4(p, 0.0, 1.0); }'), fs = sh(gl.FRAGMENT_SHADER, WIRE_SHADER);
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    const ok = await linked(gl, prog);
    if (gen !== wireGen || wireLost || gl.isContextLost()) return false;
    if (!ok) {
      [vs, fs].forEach((s) => gl.getShaderParameter(s, gl.COMPILE_STATUS) || console.warn(gl.getShaderInfoLog(s)));
      canvas.remove();
      return false;
    }
    gl.useProgram(prog);
    const buf = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    const loc = gl.getAttribLocation(prog, 'p'); gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
    U = {}; ['uRes', 'uTime', 'uTan', 'uRoll', 'uSpread', 'uTwist', 'uFade', 'uPulse', 'uWS', 'uCam', 'uTgt', 'uBg', 'uSteel', 'uSig', 'uRim', 'uSoft', 'uRainC', 'uRainH', 'uRain', 'uRainT', 'uPx', 'uRainG', 'uRainR', 'uRainN', 'uHov'].forEach((n) => (U[n] = gl.getUniformLocation(prog, n)));
    trU = gl.getUniformLocation(prog, 'uTrail');
    const tex = gl.createTexture(); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, glyphAtlas); gl.generateMipmap(gl.TEXTURE_2D);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.uniform1i(gl.getUniformLocation(prog, 'uGlyphs'), 0);
    wireReady = true;
    canvas.hidden = false;
    setColours(palette());
    resize();
    syncWire();
    return true;
  };

  canvas.addEventListener('webglcontextlost', (e) => {
    e.preventDefault();
    wireLost = true;
    wireReady = false;
    canvas.hidden = true;
    if (wireRaf) { cancelAnimationFrame(wireRaf); wireRaf = 0; }
  });
  canvas.addEventListener('webglcontextrestored', () => {
    wireLost = false;
    initWireGl();
  });
  onLook.push(setColours);
  addEventListener('resize', resize);
  document.addEventListener('visibilitychange', syncWire);
  addEventListener('pageshow', syncWire);
  await initWireGl();
})();

/* ---------- contentarchitecture.dev x Codewire interactive animation engine (v2) ---------- */
(() => {
  if (document.body.dataset.route !== 'home' && document.body.dataset.route !== 'pricing' && document.body.dataset.route !== 'clusters') return;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const ss = (a, b, x) => {
    const t = clamp((x - a) / (b - a), 0, 1);
    return t * t * (3 - 2 * t);
  };
  const cssVar = (name, fallback) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

  /* Smooth anchor jumps */
  document.querySelectorAll('[data-ca-jump]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      const target = document.querySelector(btn.dataset.caJump || '');
      if (target) {
        e.preventDefault();
        target.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
      }
    });
  });

  /* 1. Hero Right-Hand Live Typing Terminal + TRUE Transparent Circular Iris Portal into Room 2 (Image 1) */
  const TERM_SCRIPT = [
    { txt: '$ cw create --local --name api --repo github.com/acme/api', tone: 'cmd' },
    { txt: '✓ KVM microVM bound · 140 ms · 2 vCPU · 8 GiB RAM · 120 GiB disk', tone: 'ok' },
    { txt: '  guest kernel 6.12 · systemd · docker · 1080p desktop ready', tone: 'dim' },
    { txt: '', tone: 'dim' },
    { txt: '$ cw run claude --in api -- "fix idempotency bug and add tests"', tone: 'cmd' },
    { txt: '✓ Session api/claude active · credential proxy attached', tone: 'ok' },
    { txt: '  proxy -> POST api.anthropic.com/v1/messages [header swapped outside VM]', tone: 'acc' },
    { txt: '  egress -> registry.npmjs.org:443 ALLOWED', tone: 'ok' },
    { txt: '  egress -> pastebin.com:443       REFUSED (policy: npm-only)', tone: 'warn' },
    { txt: '  ▸ editing server.js · running vitest across 14 suites…', tone: 'dim' },
    { txt: '  ✓ 14/14 passed in 1.2s', tone: 'ok' },
    { txt: '', tone: 'dim' },
    { txt: '$ cw desktop api', tone: 'cmd' },
    { txt: '✓ 1920x1080 XFCE desktop live · Chromium + terminal + files', tone: 'ok' },
    { txt: '', tone: 'dim' },
    { txt: '$ cw mesh send auth --session codex "verify token ttl on /orders"', tone: 'cmd' },
    { txt: '✓ encrypted mesh packet -> auth (1.8 ms RTT · ed25519 verified)', tone: 'ok' },
    { txt: '  [auth/codex] verified · expiry edge case fixed in commit 9c2e1f', tone: 'dim' },
    { txt: '', tone: 'dim' },
    { txt: '$ cw fork api --name api-a --name api-b', tone: 'cmd' },
    { txt: '✓ checkpointed memory + disk in 140 ms (api kept running)', tone: 'ok' },
    { txt: '  api-a  ready · 4.9 ms wake · fresh mesh identity', tone: 'acc' },
    { txt: '  api-b  ready · 5.1 ms wake · fresh mesh identity', tone: 'acc' },
    { txt: '', tone: 'dim' },
    { txt: '$ cw ports api --publish 3000 --label web', tone: 'cmd' },
    { txt: '✓ HTTPS preview: https://web-28b97-acme.cwpreview.sh', tone: 'ok' },
    { txt: '$ cw suspend api', tone: 'cmd' },
    { txt: '✓ suspended in 56 ms · 0% CPU · wakes on first packet in 2 ms', tone: 'ok' },
  ];

  const heroCanvas = document.getElementById('caHeroTermCanvas');
  const returnVortex = document.getElementById('caReturnVortex');
  const diveTrack = document.querySelector('[data-ca-dive-track]');
  const diveSticky = document.querySelector('[data-ca-dive-sticky]');
  const diveRight = document.querySelector('[data-ca-dive-right]');
  const diveBody = document.querySelector('[data-ca-dive-body]');
  const diveCue = document.querySelector('[data-ca-dive-cue]');
  const diveBadge = document.querySelector('[data-ca-dive-badge]');
  let diveExpand = 0, diveWrap = 0, diveIris = 0, heroVisible = true, retVisible = false, heroRaf = 0;

  const drawHeroTerminalPortal = (canvas, t, wrapP, irisP) => {
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) return;
    const dpr = Math.min(2, devicePixelRatio || 1);
    const W = Math.round(rect.width * dpr);
    const H = Math.round(rect.height * dpr);
    if (canvas.width !== W || canvas.height !== H) {
      canvas.width = W;
      canvas.height = H;
    }
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const bg = cssVar('--ca-void-elev', '#111114');
    const ink = cssVar('--ca-void-ink', '#F5F5F4');
    const dim = cssVar('--ca-void-grey', '#94949B');
    const ok = cssVar('--ca-void-ok', '#7EE787');
    const acc = cssVar('--ca-void-signal', '#4D9BFF');
    const warn = cssVar('--ca-warn', '#F2CC60');

    ctx.clearRect(0, 0, W, H);
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, W, H);

    const cx = W * 0.5;
    const cy = H * 0.5;
    const maxR = Math.hypot(W, H) * 0.54;
    const irisR = irisP > 0.005 ? Math.pow(irisP, 1.15) * Math.hypot(W, H) * 0.68 : 0;

    // Subtle concentric orbital guide rings that materialize as the terminal text wraps around
    if (wrapP > 0.02) {
      ctx.save();
      ctx.strokeStyle = ink;
      ctx.globalAlpha = clamp(wrapP * 0.16, 0, 0.16);
      ctx.lineWidth = Math.max(1, dpr);
      ctx.setLineDash([dpr * 1.5, dpr * 10]);
      for (let r = 0; r < 9; r++) {
        const baseRad = (0.13 + r * 0.088) * maxR;
        const rad = Math.max(baseRad * (1 + irisP * 1.35), irisR + (20 + r * 36) * dpr);
        if (rad > Math.hypot(W, H) * 0.78) continue;
        ctx.beginPath();
        ctx.arc(cx, cy, rad, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.restore();
    }

    // Compute live typing terminal lines anchored in the right half on desktop (canvas never resizes on scroll)
    const isDesktopSplit = innerWidth > 900;
    const termW = isDesktopSplit ? W * 0.5 : W;
    const padX = Math.round(clamp(termW * 0.06, 22 * dpr, 56 * dpr));
    const termOriginX = (isDesktopSplit ? W * 0.5 : 0) + padX;
    const padY = Math.round((isDesktopSplit ? 104 : 36) * dpr);
    const fs = Math.round(clamp(termW / (isDesktopSplit ? 54 : 50), (isDesktopSplit ? 11.5 : 9.5) * dpr, 14.5 * dpr));
    const lh = Math.round(fs * 1.66);
    const charW = fs * 0.61;
    const maxRows = Math.max(10, Math.floor((H - padY - 56 * dpr) / lh));

    const totalChars = TERM_SCRIPT.reduce((accN, l) => accN + l.txt.length + 14, 0);
    const typed = reduce ? totalChars : Math.floor((540 + t * 50) % (totalChars + 140));

    const rendered = [];
    let rem = typed;
    let cursorLine = 0;
    for (let i = 0; i < TERM_SCRIPT.length; i++) {
      const line = TERM_SCRIPT[i];
      if (rem <= 0) break;
      const take = Math.min(line.txt.length, rem);
      rendered.push({ txt: line.txt.slice(0, take), tone: line.tone });
      cursorLine = rendered.length - 1;
      rem -= line.txt.length + 14;
    }

    const startRow = Math.max(0, rendered.length - maxRows);
    const visibleLines = rendered.slice(startRow);

    // Every single non-empty line gets its OWN dedicated concentric ring (zero overlapping characters!)
    const nonEmptyEntries = [];
    visibleLines.forEach((item, row) => {
      if (item.txt.trim().length > 0) nonEmptyEntries.push({ item, row });
    });
    const NUM_RINGS = Math.min(12, Math.max(1, nonEmptyEntries.length));
    const ringEntries = nonEmptyEntries.slice(-NUM_RINGS);
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';

    const lineCount = Math.max(1, visibleLines.length);

    for (let ringIdx = 0; ringIdx < ringEntries.length; ringIdx++) {
      const { item, row } = ringEntries[ringIdx];
      const txt = item.txt;

      const baseR = (0.12 + ringIdx * 0.072) * maxR;
      const ringR = Math.max(baseR * (1 + irisP * 1.38), irisR + (26 + ringIdx * 36) * dpr);
      const ringFs = Math.round(fs + wrapP * (1.0 + ringIdx * 0.72) * dpr);
      const dir = ringIdx % 2 === 0 ? 1 : -1;
      const ringRot = (t * (0.05 + (NUM_RINGS - ringIdx) * 0.008) + wrapP * 1.35 + irisP * 1.55) * dir + ringIdx * 0.85;
      const toneColor = item.tone === 'ok' ? ok : item.tone === 'acc' ? acc : item.tone === 'warn' ? warn : item.tone === 'cmd' ? ink : dim;

      const useBoneColor = wrapP > 0.72 && item.tone !== 'ok' && item.tone !== 'acc';
      ctx.font = `500 ${ringFs}px "Geist Mono", ui-monospace, monospace`;

      const slotCount = Math.max(txt.length + 8, Math.floor((Math.PI * 2 * ringR) / (ringFs * 0.76)));

      for (let col = 0; col < txt.length; col++) {
        const ch = txt[col];
        if (ch === ' ') continue;

        const tx = termOriginX + col * charW + charW * 0.5;
        const ty = padY + row * lh + fs * 0.5;

        const angle = ringRot + (col / slotCount) * Math.PI * 2;
        const ox = cx + Math.cos(angle) * ringR;
        const oy = cy + Math.sin(angle) * ringR;
        const oa = angle + Math.PI * 0.5;

        const stagger = (row / lineCount) * 0.18 + (col / Math.max(1, txt.length)) * 0.14;
        const u = ss(stagger, stagger + 0.64, wrapP);

        if (u <= 0.001) {
          ctx.fillStyle = toneColor;
          ctx.globalAlpha = 0.96;
          ctx.fillText(ch, tx, ty);
        } else {
          const mx = tx + (ox - tx) * u;
          const my = ty + (oy - ty) * u;
          const dx = ox - tx;
          const dy = oy - ty;
          const arc = Math.sin(u * Math.PI) * 0.22 * dir;
          const px = mx - dy * arc;
          const py = my + dx * arc;
          if (px < -40 || px > W + 40 || py < -40 || py > H + 40) continue;

          const normOa = Math.atan2(Math.sin(oa), Math.cos(oa));
          const rot = normOa * u;

          ctx.fillStyle = useBoneColor ? ink : toneColor;
          ctx.globalAlpha = clamp(0.95 - ringIdx * 0.025 * u, 0.54, 0.96);
          ctx.save();
          ctx.translate(px, py);
          ctx.rotate(rot);
          ctx.fillText(ch, 0, 0);
          ctx.restore();
        }
      }

      // Echo remaining arc on this SAME dedicated ring cleanly (never overlapping the live line!)
      if (wrapP > 0.38 && slotCount > txt.length + 4 && ringR <= Math.hypot(W, H) * 0.8) {
        const echoAlpha = ss(0.38, 0.82, wrapP);
        ctx.fillStyle = ink;
        ctx.globalAlpha = echoAlpha * clamp(0.32 + (ringIdx / NUM_RINGS) * 0.34, 0.26, 0.66);
        const padPhrase = '  ·  ' + txt + '  ·  CODEWIRE  ';
        for (let k = txt.length + 2; k < slotCount - 2; k++) {
          if (Math.sin(k * 9.7 + ringIdx * 4.3) < -0.42) continue;
          const ch = padPhrase[(k - txt.length) % padPhrase.length];
          if (ch === ' ') continue;
          const a = ringRot + (k / slotCount) * Math.PI * 2;
          const x = cx + Math.cos(a) * ringR;
          const y = cy + Math.sin(a) * ringR;
          if (x < -40 || x > W + 40 || y < -40 || y > H + 40) continue;
          ctx.save();
          ctx.translate(x, y);
          ctx.rotate(a + Math.PI * 0.5);
          ctx.fillText(ch, 0, 0);
          ctx.restore();
        }
      }
    }

    // Blinking terminal cursor (fades cleanly as text wraps into orbit)
    if (wrapP < 0.35 && visibleLines.length && (reduce || Math.floor(t * 2.4) % 2 === 0)) {
      const curRow = cursorLine - startRow;
      if (curRow >= 0 && curRow < visibleLines.length) {
        const curLen = visibleLines[curRow].txt.length;
        ctx.fillStyle = ink;
        ctx.globalAlpha = clamp(1 - wrapP * 3.5, 0, 1);
        ctx.fillRect(termOriginX + curLen * charW + 3 * dpr, padY + curRow * lh + 1 * dpr, fs * 0.56, fs * 1.08);
      }
    }
    ctx.globalAlpha = 1;

    // TRUE TRANSPARENT CIRCULAR CUTOUT — opens right through the wrapped terminal vortex into Room 2!
    if (irisR > 1) {
      ctx.save();
      ctx.globalCompositeOperation = 'destination-out';
      ctx.beginPath();
      ctx.arc(cx, cy, irisR, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }
  };

  const drawReturnVortex = (canvas, t) => {
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) return;
    const dpr = Math.min(2, devicePixelRatio || 1);
    const W = Math.round(rect.width * dpr);
    const H = Math.round(rect.height * dpr);
    if (canvas.width !== W || canvas.height !== H) { canvas.width = W; canvas.height = H; }
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const ink = cssVar('--ca-void-ink', '#F5F5F4');
    ctx.clearRect(0, 0, W, H);
    const cx = W * 0.5, cy = H * 1.18, maxR = Math.hypot(W, H) * 0.65;
    const phrase = 'CODEWIRE · PERSONAL COMPUTERS FOR AI AGENTS · LOCAL & CLOUD KVM · 1080P DESKTOP · ';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    for (let i = 0; i < 7; i++) {
      const r = (0.14 + i * 0.11) * maxR;
      const fs = Math.round((11 + i * 1.4) * dpr);
      ctx.font = `500 ${fs}px "Geist Mono", ui-monospace, monospace`;
      ctx.fillStyle = ink;
      ctx.globalAlpha = 0.35 + (i / 7) * 0.52;
      const rot = t * (0.04 + i * 0.008) * (i % 2 === 0 ? 1 : -1) + i;
      const count = Math.max(20, Math.floor((Math.PI * 2 * r) / (fs * 0.76)));
      for (let k = 0; k < count; k++) {
        if (Math.sin(k * 11.7 + i * 5.2) < -0.52) continue;
        const ch = phrase[(k + i * 9) % phrase.length];
        if (ch === ' ') continue;
        const a = rot + (k / count) * Math.PI * 2;
        const x = cx + Math.cos(a) * r, y = cy + Math.sin(a) * r;
        if (y > H + 30 || y < -30) continue;
        ctx.save(); ctx.translate(x, y); ctx.rotate(a + Math.PI * 0.5); ctx.fillText(ch, 0, 0); ctx.restore();
      }
    }
    ctx.globalAlpha = 1;
  };

  const updateDiveScroll = () => {
    if (!diveTrack || !diveSticky) return;
    if (innerWidth <= 900) {
      diveExpand = 0; diveWrap = 0; diveIris = 0;
      if (diveRight) diveRight.style.clipPath = 'none';
      if (diveBody) { diveBody.style.opacity = ''; diveBody.style.transform = ''; }
      if (diveCue) { diveCue.style.opacity = ''; diveCue.style.transform = ''; }
      if (diveBadge) diveBadge.style.opacity = '';
      diveSticky.dataset.diveExpanded = 'false';
      diveTrack.dataset.diveDone = 'false';
      return;
    }
    const rect = diveTrack.getBoundingClientRect();
    const span = Math.max(1, diveTrack.offsetHeight - innerHeight);
    const p = clamp(-rect.top / span, 0, 1);
    diveExpand = ss(0.01, 0.34, p);
    diveWrap = ss(0.02, 0.54, p);
    diveIris = ss(0.56, 0.98, p);
    if (diveRight) {
      const leftPct = (50 * (1 - diveExpand)).toFixed(2);
      diveRight.style.clipPath = `inset(0 0 0 ${leftPct}%)`;
    }
    const leftOpacity = clamp(1 - diveExpand * 1.55, 0, 1).toFixed(3);
    const leftShift = `translate3d(${(-diveExpand * 14).toFixed(2)}%, 0, 0)`;
    if (diveBody) { diveBody.style.opacity = leftOpacity; diveBody.style.transform = leftShift; }
    if (diveCue) { diveCue.style.opacity = leftOpacity; diveCue.style.transform = leftShift; }
    if (diveBadge) diveBadge.style.opacity = clamp(1 - diveExpand * 2.2, 0, 1).toFixed(3);
    diveSticky.dataset.diveExpanded = diveExpand > 0.98 ? 'true' : 'false';
    diveTrack.dataset.diveDone = diveIris > 0.94 ? 'true' : 'false';
  };

  let lastHeroTick = 0;
  const tickHero = (now) => {
    heroRaf = 0;
    if (document.hidden) return;
    const heroActive = heroVisible && heroCanvas && diveIris < 0.99;
    const retActive = retVisible && returnVortex;
    if (!heroActive && !retActive) return;
    const t = reduce ? 0 : now * 0.001;
    // Cap idle typing animation at ~30fps when not actively scrolling the portal
    const minInterval = (diveWrap > 0.005 && diveIris < 0.99) ? 14 : 32;
    if (now - lastHeroTick >= minInterval || lastHeroTick === 0) {
      lastHeroTick = now;
      if (heroActive) drawHeroTerminalPortal(heroCanvas, t, diveWrap, diveIris);
      if (retActive) drawReturnVortex(returnVortex, t);
    }
    if (!reduce && (heroActive || retActive)) heroRaf = requestAnimationFrame(tickHero);
  };
  const ensureHero = () => { if (!heroRaf) heroRaf = requestAnimationFrame(tickHero); };

  if (heroCanvas) {
    new IntersectionObserver((es) => { heroVisible = es[0].isIntersecting; if (heroVisible) ensureHero(); }, { rootMargin: '120px 0px' }).observe(heroCanvas);
  }
  if (returnVortex) {
    new IntersectionObserver((es) => { retVisible = es[0].isIntersecting; if (retVisible) ensureHero(); }, { rootMargin: '120px 0px' }).observe(returnVortex);
  }
  updateDiveScroll();
  ensureHero();
  addEventListener('scroll', () => {
    const prevIris = diveIris;
    updateDiveScroll();
    if (heroVisible && (diveIris < 0.99 || prevIris < 0.99)) ensureHero();
  }, { passive: true });
  addEventListener('resize', () => { updateDiveScroll(); lastHeroTick = 0; ensureHero(); });

  /* 5. Room 5: Dedicated CLI & SDK Workbench Quick-Select Rail Sync */
  const wbRailBtns = [...document.querySelectorAll('[data-wb-jump]')];
  const wbDots = [...document.querySelectorAll('[data-wb-dot]')];
  if (wbRailBtns.length && wbDots.length) {
    const syncWbRail = () => {
      const activeDot = wbDots.find((d) => d.classList.contains('active'));
      const key = activeDot ? activeDot.dataset.wbDot : 'create';
      wbRailBtns.forEach((b) => {
        const on = b.dataset.wbJump === key;
        b.classList.toggle('active', on);
        b.setAttribute('aria-selected', String(on));
      });
    };
    wbRailBtns.forEach((b) => {
      b.addEventListener('click', () => {
        const targetDot = wbDots.find((d) => d.dataset.wbDot === b.dataset.wbJump);
        if (targetDot) targetDot.click();
        syncWbRail();
      });
    });
    const wbMo = new MutationObserver(syncWbRail);
    wbDots.forEach((d) => wbMo.observe(d, { attributes: true, attributeFilter: ['class'] }));
    syncWbRail();
  }

  /* 6. Room 6: REAL DANCING AMP, ORCA, REX & PI LOGOS IN LIVE ASCII HALFTONE ART */
  const halftones = [...document.querySelectorAll('.ca-halftone-canvas')];
  if (halftones.length) {
    const RAMP_BG = ' .:-=';
    const RAMP_FG = '=+*#%@';

    // Exact logo SVG paths + real Rex PNG sampled 1:1 with the real icon layered underneath
    const buildLogoMask = (seed, cols, rows, W, H, cw, ch, cardEl, onReady) => {
      const off = document.createElement('canvas');
      off.width = cols;
      off.height = rows;
      const octx = off.getContext('2d');
      if (!octx) return;

      const sample = () => {
        const data = octx.getImageData(0, 0, cols, rows).data;
        const mask = new Float32Array(cols * rows);
        for (let i = 0; i < cols * rows; i++) {
          const r = data[i * 4] / 255;
          const g = data[i * 4 + 1] / 255;
          const b = data[i * 4 + 2] / 255;
          const a = data[i * 4 + 3] / 255;
          if (seed === 'rex') {
            // Isolate Rex's pale spiked dinosaur silhouette and cleanly punch out the dark eye & mouth
            const mxC = Math.max(r, g, b);
            const mnC = Math.min(r, g, b);
            const sat = mxC > 0 ? (mxC - mnC) / mxC : 0;
            const lum = r * 0.299 + g * 0.587 + b * 0.114;
            const isEyeOrMouth = lum < 0.48 && a > 0.4;
            const isDino = a > 0.4 && !isEyeOrMouth && lum > 0.68 && sat < 0.34;
            mask[i] = isDino ? a : 0;
          } else {
            mask[i] = a;
          }
        }
        onReady(mask);
      };

      // Convert pixel dimensions to grid cell coordinates so the ASCII halftone aligns 1:1 with .ca-eco-real-layer
      const fitBox = (pxW, pxH) => {
        const rw = Math.min(pxW, W * 0.78);
        const rh = Math.min(pxH, H * 0.74);
        const sc = Math.min(rw / pxW, rh / pxH);
        return { gw: (pxW * sc) / cw, gh: (pxH * sc) / ch };
      };

      if (seed === 'rex') {
        const cvEl = cardEl ? cardEl.querySelector('.ca-halftone-canvas') : null;
        const imgEl = cardEl ? cardEl.querySelector('.ca-eco-real-img') : null;
        const drawRex = (srcImg) => {
          const { gw, gh } = fitBox(148, 148);
          octx.drawImage(srcImg, (cols - gw) * 0.5, (rows - gh) * 0.5, gw, gh);
          sample();
        };
        if (imgEl && imgEl.complete && imgEl.naturalWidth > 0) {
          drawRex(imgEl);
          return;
        }
        const img = new Image();
        img.onload = () => drawRex(img);
        img.src = (cvEl && cvEl.dataset.rexSrc) || (imgEl && imgEl.getAttribute('src')) || '/assets/codewire/tools/rex-v1.png';
        return;
      }

      octx.fillStyle = '#FFFFFF';
      if (seed === 'amp') {
        const { gw, gh } = fitBox(144, 144);
        octx.save();
        octx.translate((cols - gw) * 0.5, (rows - gh) * 0.5);
        octx.scale(gw / 24, gh / 24);
        [
          'M15.087 23.18L12.03 24l-2.097-7.823-5.738 5.738-2.251-2.251 5.718-5.719-7.769-2.082.82-3.057 11.294 3.08 3.08 11.295z',
          'M19.505 18.762l-3.057.82-2.564-9.573-9.572-2.564.819-3.057 11.295 3.079 3.08 11.295z',
          'M23.893 14.374l-3.057.82-2.565-9.572L8.7 3.057 9.52 0l11.295 3.08 3.079 11.294z',
        ].forEach((d) => octx.fill(new Path2D(d)));
        octx.restore();
      } else if (seed === 'orca') {
        const { gw, gh } = fitBox(204, 130);
        octx.save();
        octx.translate((cols - gw) * 0.5, (rows - gh) * 0.5);
        octx.scale(gw / 318.6, gh / 202.7);
        octx.translate(-6.6667, -70.6667);
        octx.fill(new Path2D('m 177.81311,248.33334 c 23.82304,-41.29793 40.54045,-66.84626 49.51207,-75.66667 6.81685,-6.70196 10.07373,-8.7374 20.07265,-12.54475 34.57822,-13.16655 61.04674,-26.78733 72.37222,-37.24295 9.62924,-8.88966 9.34286,-9.01142 -23.43671,-9.964 -35.71756,-1.03796 -43.72989,0.42119 -62.17546,11.323 -16.72118,9.88265 -34.20103,30.11225 -42.74704,49.47157 -2.57353,5.82985 -14.81294,44.3056 -27.96399,87.90747 -2.86036,9.48343 -3.02466,11.71633 -0.86213,11.71633 0.44382,0 7.29659,-11.25 15.22839,-25 z m -65.14644,-8.32267 C 120,239.3326 130.5,237.50979 136,235.95998 c 5.5,-1.5498 12.25,-3.13783 15,-3.52895 2.75,-0.39111 5,-0.95485 5,-1.25275 0,-0.29789 2.15135,-7.58487 4.78078,-16.19328 8.49209,-27.80201 12.21334,-40.41629 21.13747,-71.65166 4.81891,-16.86667 11.23502,-39.185 14.25802,-49.596301 5.12803,-17.66103 5.74763,-23.07037 2.64253,-23.07037 -1.84887,0 -4.07048,6.908293 -16.72243,52.000001 -21.78975,77.65896 -20.80806,74.74393 -26.84794,79.72251 -7.5925,6.25838 -25.03916,14.82524 -36.10856,17.73044 -17.0947,4.48656 -33.410599,3.86724 -53.116765,-2.01622 -18.569242,-5.54403 -23.142662,-5.80284 -33.639754,-1.9037 -5.875424,2.18242 -9.864152,5.04363 -16.716684,11.99127 -4.95,5.0187 -9.0000001,10.02884 -9.0000001,11.13364 0,1.75174 5.9276921,2.00299 46.3333351,1.96383 25.483334,-0.0247 52.333338,-0.59969 59.666668,-1.27777 z M 252.69513,104.63708 c 12.18267,-3.48651 15.77304,-7.895503 9.63821,-11.835773 -10.19296,-6.546726 -36.19849,-1.77301 -41.19436,7.561863 -1.2556,2.3461 -0.98698,3.2037 1.68353,5.375 2.69471,2.19098 4.59991,2.47691 12.53928,1.88189 5.14899,-0.3859 12.94899,-1.72824 17.33334,-2.98298 z'));
        octx.restore();
      } else {
        const { gw, gh } = fitBox(132, 132);
        octx.save();
        octx.translate((cols - gw) * 0.5, (rows - gh) * 0.5);
        octx.scale(gw / 4, gh / 4);
        octx.fillRect(0, 0, 3, 1);
        octx.fillRect(2, 1, 1, 1);
        octx.fillRect(0, 1, 1, 3);
        octx.fillRect(1, 2, 1, 1);
        octx.fillRect(3, 2, 1, 2);
        octx.restore();
      }
      sample();
    };

    const cellNoise = (c, r) => {
      const n = Math.sin(c * 91.7 + r * 213.3) * 43758.5453;
      return n - Math.floor(n);
    };

    const states = halftones.map((cv) => ({
      cv,
      wrap: cv.closest('.ca-halftone-wrap'),
      seed: cv.dataset.halftone || 'amp',
      card: cv.closest('.ca-eco-card'),
      cols: 0,
      rows: 0,
      mask: null,
      loading: false,
      visible: false,
      hover: false,
      reveal: 0,
      px: 0.5,
      py: 0.5,
    }));

    const ensureMask = (st, cols, rows, W, H, cw, ch) => {
      if (st.cols === cols && st.rows === rows && (st.mask || st.loading)) return;
      st.cols = cols;
      st.rows = rows;
      st.loading = true;
      buildLogoMask(st.seed, cols, rows, W, H, cw, ch, st.card, (m) => {
        st.mask = m;
        st.loading = false;
        ensureHt();
      });
    };

    const renderLogoHalftone = (st, now, dt) => {
      const rect = st.cv.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return;
      const dpr = 1;
      const W = Math.round(rect.width * dpr);
      const H = Math.round(rect.height * dpr);
      if (st.cv.width !== W || st.cv.height !== H) { st.cv.width = W; st.cv.height = H; }
      const ctx = st.cv.getContext('2d');
      if (!ctx) return;

      // Smoothly dissolve the ASCII overlay outward from the pointer on graphic hover
      const targetReveal = st.hover ? 1 : 0;
      if (reduce) st.reveal = targetReveal;
      else st.reveal += (targetReveal - st.reveal) * clamp(dt * 8.5, 0.12, 1);
      if (Math.abs(st.reveal - targetReveal) < 0.008) st.reveal = targetReveal;

      ctx.clearRect(0, 0, W, H);
      if (st.reveal >= 0.995) return;

      const ink = cssVar('--ca-void-ink', '#F5F5F4');
      const amber = cssVar('--ca-void-signal', '#4D9BFF');

      const cw = Math.round(7.5 * dpr);
      const ch = Math.round(9.5 * dpr);
      const cols = Math.max(16, Math.floor(W / cw));
      const rows = Math.max(12, Math.floor(H / ch));
      ensureMask(st, cols, rows, W, H, cw, ch);

      ctx.font = `600 ${Math.round(9 * dpr)}px "Geist Mono", ui-monospace, monospace`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';

      const t = reduce ? 0 : now * 0.0018;
      const ox = (W - cols * cw) * 0.5;
      const oy = (H - rows * ch) * 0.5;
      const fadeAll = 1 - st.reveal;

      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols; c++) {
          const m = st.mask ? st.mask[r * cols + c] : 0;
          const nx = (c + 0.5) / cols;
          const ny = (r + 0.5) / rows;
          const distP = Math.hypot(nx - st.px, ny - st.py);
          const n = cellNoise(c, r);
          // Radial dissolve expanding outward from the pointer across the graphic
          const wave = distP * 0.65 + n * 0.25;
          const cellKeep = st.reveal <= 0.005 ? 1 : clamp((wave - st.reveal * 1.12 + 0.34) / 0.34, 0, 1);
          if (cellKeep <= 0.02) continue;

          const dance = Math.sin(c * 0.32 + r * 0.24 - t * 2.1) * 0.5 + 0.5;
          const shimmer = Math.cos(c * 0.65 - r * 0.45 + t * 1.6) * 0.5 + 0.5;
          const x = ox + (c + 0.5) * cw;
          const y = oy + (r + 0.5) * ch;

          if (m > 0.18) {
            const level = clamp(m * 0.65 + dance * 0.28 + shimmer * 0.14, 0, 1);
            const gi = clamp(Math.floor(level * (RAMP_FG.length - 1)), 0, RAMP_FG.length - 1);
            ctx.fillStyle = (st.reveal > 0.05 && dance > 0.78) ? amber : ink;
            ctx.globalAlpha = clamp(0.62 + level * 0.38, 0.5, 1) * cellKeep * fadeAll;
            ctx.fillText(RAMP_FG[gi], x, y);
          } else {
            const bgVal = dance * 0.55 + shimmer * 0.45;
            if (bgVal < 0.34) continue;
            const bi = clamp(Math.floor((bgVal - 0.34) * 1.5 * (RAMP_BG.length - 1)), 0, RAMP_BG.length - 1);
            const glyph = RAMP_BG[bi];
            if (glyph === ' ') continue;
            ctx.fillStyle = ink;
            ctx.globalAlpha = (0.09 + bgVal * 0.11) * cellKeep * fadeAll;
            ctx.fillText(glyph, x, y);
          }
        }
      }
      ctx.globalAlpha = 1;
    };

    let htRaf = 0, lastHt = 0;
    const tickHalftones = (now) => {
      htRaf = 0;
      if (document.hidden) return;
      let any = false;
      const dt = lastHt ? Math.min(0.1, (now - lastHt) * 0.001) : 0.05;
      const fastDissolve = states.some((st) => st.visible && ((st.hover && st.reveal < 0.99) || (!st.hover && st.reveal > 0.01)));
      const shouldDraw = (now - lastHt >= (fastDissolve ? 24 : 55)) || lastHt === 0;
      states.forEach((st) => {
        if (st.visible) {
          any = true;
          if (shouldDraw) renderLogoHalftone(st, now, dt);
        }
      });
      if (shouldDraw) lastHt = now;
      if (!reduce && any) htRaf = requestAnimationFrame(tickHalftones);
    };
    const ensureHt = () => { if (!htRaf) htRaf = requestAnimationFrame(tickHalftones); };

    const htIo = new IntersectionObserver((es) => {
      es.forEach((e) => {
        const st = states.find((x) => x.cv === e.target);
        if (st) st.visible = e.isIntersecting;
      });
      ensureHt();
    }, { rootMargin: '120px 0px' });

    states.forEach((st) => {
      htIo.observe(st.cv);
      const setPtr = (e) => {
        const r = st.cv.getBoundingClientRect();
        if (r.width > 1 && r.height > 1) {
          st.px = clamp((e.clientX - r.left) / r.width, 0, 1);
          st.py = clamp((e.clientY - r.top) / r.height, 0, 1);
        }
      };
      if (st.wrap) {
        st.wrap.addEventListener('pointerenter', (e) => { setPtr(e); st.hover = true; ensureHt(); });
        st.wrap.addEventListener('pointermove', setPtr, { passive: true });
        st.wrap.addEventListener('pointerleave', (e) => { setPtr(e); st.hover = false; ensureHt(); });
      }
      if (st.card) {
        st.card.addEventListener('focusin', () => { st.px = 0.5; st.py = 0.5; st.hover = true; ensureHt(); });
        st.card.addEventListener('focusout', () => { st.hover = false; ensureHt(); });
      }
    });
    addEventListener('resize', () => {
      states.forEach((st) => { st.cols = 0; st.rows = 0; st.mask = null; });
      ensureHt();
    });
    document.addEventListener('codewire:themechange', () => { lastHt = 0; ensureHt(); });
  }

  /* 6B. Room 5: Frameless Full-Mesh WireGuard Tailnet Canvas with Full MagicDNS URLs */
  let redrawTailnetMesh = () => {};
  const tailnetCanvas = document.getElementById('tailnetMesh');
  if (tailnetCanvas) {
    const PEERS = [
      { host: 'api-vm.acme.ts.net', primary: true, ang: -112 },
      { host: 'postgres.acme.ts.net', primary: false, ang: -68 },
      { host: 'staging.acme.ts.net', primary: false, ang: -24 },
      { host: 'k8s-prod.acme.ts.net', primary: false, ang: 24 },
      { host: 'vault.acme.ts.net', primary: false, ang: 68 },
      { host: 'registry.acme.ts.net', primary: false, ang: 112 },
      { host: 'build-01.acme.ts.net', primary: false, ang: 156 },
      { host: 'laptop.acme.ts.net', primary: false, ang: -156 },
    ];
    const EDGES = [];
    for (let i = 0; i < PEERS.length; i++) {
      for (let j = i + 1; j < PEERS.length; j++) EDGES.push([i, j]);
    }
    const PULSES = [
      { a: 0, b: 1, spd: 0.24, off: 0.0 },
      { a: 0, b: 2, spd: 0.19, off: 0.35 },
      { a: 0, b: 4, spd: 0.21, off: 0.68 },
      { a: 7, b: 0, spd: 0.26, off: 0.18 },
      { a: 3, b: 5, spd: 0.17, off: 0.52 },
    ];
    let tmVis = false, tmRaf = 0, tmLast = 0;

    const roundPill = (ctx, x, y, w, h, r) => {
      const rr = Math.min(r, w * 0.5, h * 0.5);
      ctx.beginPath();
      ctx.moveTo(x + rr, y);
      ctx.lineTo(x + w - rr, y);
      ctx.quadraticCurveTo(x + w, y, x + w, y + rr);
      ctx.lineTo(x + w, y + h - rr);
      ctx.quadraticCurveTo(x + w, y + h, x + w - rr, y + h);
      ctx.lineTo(x + rr, y + h);
      ctx.quadraticCurveTo(x, y + h, x, y + h - rr);
      ctx.lineTo(x, y + rr);
      ctx.quadraticCurveTo(x, y, x + rr, y);
      ctx.closePath();
    };

    const drawTailnetMesh = (now) => {
      const rect = tailnetCanvas.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return;
      const dpr = Math.min(2, devicePixelRatio || 1);
      const W = Math.round(rect.width * dpr);
      const H = Math.round(rect.height * dpr);
      if (tailnetCanvas.width !== W || tailnetCanvas.height !== H) {
        tailnetCanvas.width = W;
        tailnetCanvas.height = H;
      }
      const ctx = tailnetCanvas.getContext('2d');
      if (!ctx) return;

      const lineCol = cssVar('--ca-ts-mesh-line', 'rgba(96, 150, 255, .64)');
      const pillBg = cssVar('--ca-ts-mesh-pill', '#1C1C22');
      const pillHiBg = cssVar('--ca-ts-mesh-pill-hi', '#223557');
      const pillBorder = cssVar('--ca-ts-mesh-pill-border', 'rgba(255, 255, 255, .18)');
      const pillHiBorder = cssVar('--ca-ts-mesh-pill-hi-border', 'rgba(77, 155, 255, .65)');
      const textCol = cssVar('--ca-ts-mesh-text', '#F5F5F4');
      const sigCol = cssVar('--ca-void-signal', '#4D9BFF');
      const okCol = cssVar('--ca-void-ok', '#7EE787');

      ctx.clearRect(0, 0, W, H);

      let fs = Math.round(clamp(rect.width * 0.0175, 8.8, 12) * dpr);
      let padX = Math.round(clamp(rect.width * 0.015, 6.5, 10.5) * dpr);
      const minGap = Math.round(clamp(rect.width * 0.032, 10, 26) * dpr);

      const measurePills = () => {
        ctx.font = `500 ${fs}px "Geist Mono", ui-monospace, monospace`;
        const pillH = Math.round(fs * 2.2);
        return PEERS.map((p) => {
          const tw = ctx.measureText(p.host).width;
          const dotSpace = p.primary ? Math.round(10 * dpr) : 0;
          const w = Math.ceil(tw + padX * 2 + dotSpace);
          return { ...p, w, h: pillH, dotSpace };
        });
      };

      let pills = measurePills();
      // Ensure paired top/bottom rows never touch or clip even on narrow mobile viewports
      const pairMax = Math.max(pills[0].w + pills[1].w, pills[4].w + pills[5].w) + minGap + 12 * dpr;
      if (pairMax > W) {
        const shrink = (W - 12 * dpr - minGap) / Math.max(1, pairMax - 12 * dpr - minGap);
        fs = Math.max(7.5 * dpr, Math.floor(fs * shrink));
        padX = Math.max(5 * dpr, Math.floor(padX * shrink));
        pills = measurePills();
      }

      const rad = Math.round(7 * dpr);
      const pillH = pills[0].h;
      const cx = W * 0.5;
      const cy = H * 0.5;
      const ry = Math.max(40 * dpr, H * 0.5 - pillH * 0.5 - 12 * dpr);
      const margin = 6 * dpr;
      const innerGap = Math.round(clamp(W * 0.05, minGap, 44 * dpr));

      // Symmetric K_8 layout: guaranteed non-overlapping top/bottom pairs + wide outer flanks
      const placePair = (leftP, rightP, yPos) => {
        const halfSpread = Math.max((leftP.w + rightP.w) * 0.25 + innerGap * 0.5, W * 0.16);
        const lx = clamp(cx - Math.max(halfSpread, leftP.w * 0.5 + innerGap * 0.5), leftP.w * 0.5 + margin, cx - leftP.w * 0.5 - innerGap * 0.5);
        const rx2 = clamp(cx + Math.max(halfSpread, rightP.w * 0.5 + innerGap * 0.5), cx + rightP.w * 0.5 + innerGap * 0.5, W - rightP.w * 0.5 - margin);
        return [
          { ...leftP, x: lx, y: yPos },
          { ...rightP, x: rx2, y: yPos },
        ];
      };
      const placeFlank = (leftP, rightP, yPos) => [
        { ...leftP, x: leftP.w * 0.5 + margin, y: yPos },
        { ...rightP, x: W - rightP.w * 0.5 - margin, y: yPos },
      ];

      const [pTopL, pTopR] = placePair(pills[0], pills[1], cy - ry);
      const [pMidUL, pMidUR] = placeFlank(pills[7], pills[2], cy - ry * 0.35);
      const [pMidLL, pMidLR] = placeFlank(pills[6], pills[3], cy + ry * 0.35);
      const [pBotL, pBotR] = placePair(pills[5], pills[4], cy + ry);
      const pts = [pTopL, pTopR, pMidUR, pMidLR, pBotR, pBotL, pMidLL, pMidUL];

      // Full-mesh K_8 WireGuard chords connecting every peer to every peer
      ctx.lineWidth = Math.max(1.1, 1.35 * dpr);
      ctx.strokeStyle = lineCol;
      ctx.beginPath();
      for (let i = 0; i < EDGES.length; i++) {
        const A = pts[EDGES[i][0]];
        const B = pts[EDGES[i][1]];
        ctx.moveTo(A.x, A.y);
        ctx.lineTo(B.x, B.y);
      }
      ctx.stroke();

      // Subtle animated WireGuard packets moving along active peer edges
      if (!reduce) {
        const t = now * 0.001;
        for (let i = 0; i < PULSES.length; i++) {
          const P = PULSES[i];
          const A = pts[P.a], B = pts[P.b];
          const f = (t * P.spd + P.off) % 1;
          const px = A.x + (B.x - A.x) * f;
          const py = A.y + (B.y - A.y) * f;
          ctx.fillStyle = sigCol;
          ctx.beginPath();
          ctx.arc(px, py, 2.7 * dpr, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // Crisp rounded peer pills displaying each node's full Tailscale MagicDNS URL
      ctx.textAlign = 'left';
      ctx.textBaseline = 'middle';
      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];
        const x0 = Math.round(p.x - p.w * 0.5);
        const y0 = Math.round(p.y - p.h * 0.5);

        roundPill(ctx, x0, y0, p.w, p.h, rad);
        ctx.fillStyle = p.primary ? pillHiBg : pillBg;
        ctx.fill();
        ctx.lineWidth = Math.max(1, dpr);
        ctx.strokeStyle = p.primary ? pillHiBorder : pillBorder;
        ctx.stroke();

        let tx = x0 + padX;
        if (p.primary) {
          ctx.fillStyle = okCol;
          ctx.beginPath();
          ctx.arc(tx + 3 * dpr, p.y, 2.8 * dpr, 0, Math.PI * 2);
          ctx.fill();
          tx += p.dotSpace;
        }
        ctx.fillStyle = textCol;
        ctx.fillText(p.host, tx, p.y + 0.5 * dpr);
      }
    };

    const tickTm = (now) => {
      tmRaf = 0;
      if (document.hidden || !tmVis) return;
      if (now - tmLast >= 32 || tmLast === 0) {
        tmLast = now;
        drawTailnetMesh(now);
      }
      if (!reduce && tmVis) tmRaf = requestAnimationFrame(tickTm);
    };
    const ensureTm = () => {
      if (!tmRaf && tmVis) tmRaf = requestAnimationFrame(tickTm);
      else if (reduce) drawTailnetMesh(0);
    };
    redrawTailnetMesh = () => { tmLast = 0; drawTailnetMesh(performance.now()); };

    new IntersectionObserver((es) => {
      tmVis = es[0].isIntersecting;
      if (tmVis) ensureTm();
    }, { rootMargin: '120px 0px' }).observe(tailnetCanvas);
    addEventListener('resize', redrawTailnetMesh);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(redrawTailnetMesh);
    document.addEventListener('codewire:themechange', redrawTailnetMesh);
  }

  /* 7. Room 4B: Interactive SPIFFE + OIDC Audience Claim Switcher */
  const spiffeCard = document.querySelector('[data-spiffe-card]');
  if (spiffeCard) {
    const audBtns = [...spiffeCard.querySelectorAll('[data-id-aud]')];
    const cmdAud = spiffeCard.querySelector('[data-id-cmd-aud]');
    const audVal = spiffeCard.querySelector('[data-id-aud-val]');
    const grpVal = spiffeCard.querySelector('[data-id-group-val]');
    const verifierEl = spiffeCard.querySelector('[data-id-verifier]');
    const AUDS = {
      aws: {
        aud: 'https://sts.amazonaws.com',
        group: 'org_acme:deploy-staging',
        verifier: 'Verified by AWS STS · /.well-known/openid-configuration',
      },
      k8s: {
        aud: 'https://k8s.prod.acme.internal',
        group: 'org_acme:k8s-readonly',
        verifier: 'Verified by Kubernetes OIDC · /.well-known/openid-configuration',
      },
      vault: {
        aud: 'https://vault.acme.internal/v1/auth/jwt',
        group: 'org_acme:ci-builders',
        verifier: 'Verified by OpenBao / Vault · /.well-known/openid-configuration',
      },
    };
    audBtns.forEach((b) => {
      b.addEventListener('click', () => {
        const cfg = AUDS[b.dataset.idAud] || AUDS.aws;
        audBtns.forEach((x) => {
          const on = x === b;
          x.classList.toggle('active', on);
          x.setAttribute('aria-selected', String(on));
        });
        if (cmdAud) cmdAud.textContent = cfg.aud;
        if (audVal) audVal.textContent = '"' + cfg.aud + '"';
        if (grpVal) grpVal.textContent = '"' + cfg.group + '"';
        if (verifierEl) verifierEl.textContent = cfg.verifier;
      });
    });
  }

  /* 8. White Cutout 4: Embedded Cloud & Coding Plan Picker */
  const pricingWrap = document.querySelector('[data-ca-pricing]');
  if (pricingWrap) {
    const planBtns = [...pricingWrap.querySelectorAll('[data-plan-key]')];
    const multBox = pricingWrap.querySelector('[data-plan-mult]');
    const paidEl = pricingWrap.querySelector('[data-plan-paid]');
    const allowEl = pricingWrap.querySelector('[data-plan-allowance]');
    const paygNote = pricingWrap.querySelector('[data-plan-payg-note]');
    const specItems = [...pricingWrap.querySelectorAll('[data-plan-specs] li')];
    const ctaLink = pricingWrap.querySelector('[data-plan-cta]');
    const ctaLabel = pricingWrap.querySelector('[data-plan-cta-label]');
    const PLANS = {
      payg: {
        mult: false,
        specs: [
          'Up to 10 concurrent sandboxes',
          'Up to 8 vCPU · 16 GB RAM · 120 GB disk',
          '20 creates/min · 200/hr burst rate',
          'No monthly fee & instant HTTPS previews',
        ],
        href: '/signup?plan=payg',
        cta: 'Start with Pay as you go',
      },
      pro: {
        mult: true,
        paid: '$40 paid',
        allowance: '$100 cloud compute · 2.5× allowance',
        specs: [
          'Up to 50 concurrent sandboxes',
          'Up to 8 vCPU · 16 GB RAM · 120 GB disk',
          '120 creates/min · 1,200/hr burst rate',
          'Up to 5 teammates & instant HTTPS previews',
        ],
        href: '/signup?plan=pro',
        cta: 'Choose Pro ($40/mo)',
      },
      max: {
        mult: true,
        paid: '$100 paid',
        allowance: '$250 cloud compute · 2.5× allowance',
        specs: [
          'Unlimited concurrent sandboxes',
          'Up to 16 vCPU · 32 GB RAM · 200 GB disk',
          '360 creates/min · 4,500/hr burst rate',
          'Unlimited teammates & instant HTTPS previews',
        ],
        href: '/signup?plan=max',
        cta: 'Choose Max ($100/mo)',
      },
      ultra: {
        mult: true,
        paid: '$500 paid',
        allowance: '$1,250 cloud compute · 2.5× allowance',
        specs: [
          'Unlimited concurrent sandboxes',
          'Up to 16 vCPU · 32 GB RAM · 200 GB disk',
          '720 creates/min · 15,000/hr burst rate',
          'Unlimited teammates & instant HTTPS previews',
        ],
        href: '/signup?plan=ultra',
        cta: 'Choose Ultra ($500/mo)',
      },
    };
    planBtns.forEach((b) => {
      b.addEventListener('click', () => {
        const key = b.dataset.planKey;
        const cfg = PLANS[key] || PLANS.max;
        planBtns.forEach((x) => {
          const on = x === b;
          x.classList.toggle('is-active', on);
          x.setAttribute('aria-selected', String(on));
        });
        if (multBox) multBox.hidden = !cfg.mult;
        if (paygNote) paygNote.hidden = cfg.mult;
        if (cfg.mult) {
          if (paidEl) paidEl.textContent = cfg.paid;
          if (allowEl) allowEl.textContent = cfg.allowance;
        }
        specItems.forEach((li, idx) => {
          if (cfg.specs[idx]) li.textContent = cfg.specs[idx];
        });
        if (ctaLink) {
          ctaLink.setAttribute('href', cfg.href);
          ctaLink.setAttribute('data-umami-event-plan', key);
        }
        if (ctaLabel) ctaLabel.textContent = cfg.cta;
      });
    });
  }

  /* 8. Image-3 Upgraded Fractured ASCII Skyline Seams (204px tall, faint dark phrase matrix + floating sky glyphs) */
  const seams = [...document.querySelectorAll('.ca-seam-canvas')];
  if (seams.length) {
    const PHRASES = 'DEDICATED KVM MICROVM · CREDENTIAL PROXY OUTSIDE THE VM · EXACT EGRESS ALLOWLISTS · 1080P DESKTOP · AGENT MESH · LIVE FORK · 1.4MS WAKE · LOCAL & CLOUD · ';
    const hash = (x, y) => {
      const n = Math.sin(x * 127.1 + y * 311.7) * 43758.5453123;
      return n - Math.floor(n);
    };

    const drawSeam = (canvas) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return;
      const dpr = Math.min(1.5, devicePixelRatio || 1);
      const W = Math.round(rect.width * dpr);
      const H = Math.round(rect.height * dpr);
      if (canvas.width !== W || canvas.height !== H) { canvas.width = W; canvas.height = H; }
      const ctx = canvas.getContext('2d');
      if (!ctx) return;

      const flashGlass = cssVar('--ca-flash-glass', 'rgba(255, 255, 255, .74)');
      const flashSolid = cssVar('--ca-flash', '#FFFFFF');
      const voidInk = cssVar('--ca-void', '#09090B');
      const wireVeil = cssVar('--ca-void-wire-veil', 'rgba(9, 9, 11, .54)');
      const toDark = canvas.dataset.seam === 'to-dark';
      const seamHost = canvas.parentElement;
      const fromOpenHero = !toDark && Boolean(seamHost?.previousElementSibling?.classList.contains('ca-open-hero'));

      ctx.clearRect(0, 0, W, H);

      const cellW = Math.round(10.5 * dpr);
      const cellH = Math.round(14 * dpr);
      const cols = Math.ceil(W / cellW);
      const rows = Math.ceil(H / cellH);
      const scrollPhase = clamp((innerHeight - rect.top) / (innerHeight + rect.height), 0, 1);
      const shift = reduce ? 0 : scrollPhase * 5.2;

      ctx.font = `500 ${Math.round(9.5 * dpr)}px "Geist Mono", ui-monospace, monospace`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';

      for (let c = 0; c < cols; c++) {
        const nx = c / Math.max(1, cols);
        const ridge = 0.52
          + 0.18 * Math.sin(nx * 9.5 + shift)
          + 0.11 * Math.cos(nx * 23.0 - shift * 0.65)
          + 0.06 * Math.sin(nx * 47.0 + shift * 0.4)
          + (hash(Math.floor(c / 2), 7) - 0.5) * 0.16;
        const cutRow = ridge * rows;

        const colH = hash(c, 19);
        const dripWave = 0.5 + 0.3 * Math.sin(nx * 19.0 + 1.2) + 0.2 * Math.cos(nx * 53.0 - 0.7);
        const dripLen = 2.0 + dripWave * 3.5 + (colH > 0.72 ? (colH - 0.72) * 26.0 : 0);

        for (let r = 0; r < rows; r++) {
          const dist = r - cutRow;
          const x = c * cellW;
          const y = r * cellH;
          const ch = PHRASES[(r * 29 + c) % PHRASES.length];
          const inFlash = toDark ? (dist < 0) : (dist >= 0);

          if (inFlash) {
            ctx.fillStyle = flashGlass;
            ctx.fillRect(x, y, cellW, cellH);
          } else {
            if (!fromOpenHero) {
              ctx.fillStyle = wireVeil;
              ctx.fillRect(x, y, cellW, cellH);
            }
            if (ch !== ' ') {
              const wireDist = Math.abs(dist);
              const edgeSafety = toDark ? clamp((rows - 1 - r) / 2.2, 0, 1) : clamp(r / 2.2, 0, 1);
              let a = 0;
              if (wireDist < dripLen) {
                const tD = 1 - wireDist / dripLen;
                const tipBoost = Math.abs(wireDist - dripLen) < 1.15 && colH > 0.72 ? 0.22 : 0;
                a = (tD * tD * 0.42 + tipBoost) * edgeSafety;
              } else if (wireDist < dripLen + 3.4 && hash(c * 7, r * 11) > 0.93) {
                a = 0.34 * edgeSafety;
              }
              if (a > 0.01) {
                ctx.fillStyle = flashSolid;
                ctx.globalAlpha = clamp(a, 0, 0.56);
                ctx.fillText(ch, x + cellW * 0.5, y + cellH * 0.52);
                ctx.globalAlpha = 1;
              }
            }
          }

          // Jagged ridge crackle: inverted code blocks right along the skyline
          const near = Math.abs(dist);
          if (near < 1.85) {
            const h = hash(c + Math.floor(shift * 0.5), r);
            if (h > 0.64) {
              ctx.clearRect(x, y, cellW, cellH);
              ctx.fillStyle = inFlash ? voidInk : flashGlass;
              ctx.fillRect(x, y, cellW, cellH);
              if (ch !== ' ') {
                ctx.fillStyle = inFlash ? flashSolid : voidInk;
                ctx.globalAlpha = 0.95;
                ctx.fillText(ch, x + cellW * 0.5, y + cellH * 0.52);
                ctx.globalAlpha = 1;
              }
            }
          } else if (inFlash && near < 6.4) {
            const hf = hash(c * 3 + Math.floor(shift * 0.3), r * 5);
            if (hf > 0.945 && ch !== ' ') {
              ctx.fillStyle = voidInk;
              ctx.globalAlpha = clamp((1 - near / 7) * 0.72, 0.16, 0.72);
              ctx.fillText(ch, x + cellW * 0.5, y + cellH * 0.52);
              ctx.globalAlpha = 1;
            }
          }
        }
      }
    };

    const visible = new Set();
    let seamRaf = 0, lastSeamY = -999;
    const scheduleSeams = () => {
      if (Math.abs(scrollY - lastSeamY) < 4) return;
      if (!seamRaf && visible.size) {
        seamRaf = requestAnimationFrame(() => {
          seamRaf = 0;
          lastSeamY = scrollY;
          visible.forEach(drawSeam);
        });
      }
    };
    const io = new IntersectionObserver((es) => {
      es.forEach((e) => {
        if (e.isIntersecting) { visible.add(e.target); drawSeam(e.target); }
        else visible.delete(e.target);
      });
    }, { rootMargin: '120px 0px' });
    seams.forEach((c) => io.observe(c));

    addEventListener('scroll', scheduleSeams, { passive: true });
    addEventListener('resize', () => { lastSeamY = -999; seams.forEach(drawSeam); });
    const redrawAllTheme = () => {
      lastSeamY = -999;
      seams.forEach(drawSeam);
      ensureHero();
      redrawTailnetMesh();
    };
    new MutationObserver(redrawAllTheme).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    document.addEventListener('codewire:themechange', redrawAllTheme);
    matchMedia('(prefers-color-scheme: light)').addEventListener('change', redrawAllTheme);
  }

  // Homepage brand mark: fixed 3:4 pi/4 Lissajous SVG at rest; swaps to live WebGL oscilloscope on hover/focus.
  const brandMarkHost = document.querySelector('[data-brand-lissajous]');
  if (brandMarkHost) {
    const brandLink = brandMarkHost.closest('.nav-brand') || brandMarkHost;
    const cv = brandMarkHost.querySelector('.nav-brand-mark-gl');
    const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
    let glState = null;
    let rafId = 0;
    let simTime = 0;
    let beamHead = 0;
    let lastTs = 0;

    const parseRgb = (el) => {
      const m = getComputedStyle(el).color.match(/\d+/g);
      return m && m.length >= 3 ? [+m[0] / 255, +m[1] / 255, +m[2] / 255] : [0.98, 0.98, 0.98];
    };

    const initBrandGL = () => {
      if (glState !== null) return glState;
      if (!cv) return (glState = false);
      const gl = cv.getContext('webgl', { alpha: true, antialias: true, premultipliedAlpha: true });
      if (!gl) return (glState = false);
      const vsSrc = `
        attribute vec2 aPos;
        attribute float aDepth;
        attribute float aEdge;
        attribute float aT;
        varying float vDepth;
        varying float vEdge;
        varying float vT;
        void main() {
          gl_Position = vec4(aPos, -aDepth * 0.45, 1.0);
          vDepth = aDepth;
          vEdge = aEdge;
          vT = aT;
        }
      `;
      const fsSrc = `
        precision mediump float;
        uniform vec3 uColor;
        uniform float uHead;
        varying float vDepth;
        varying float vEdge;
        varying float vT;
        void main() {
          float aa = 1.0 - smoothstep(0.76, 1.0, abs(vEdge));
          if (aa <= 0.002) discard;
          float dist = fract(uHead - vT);
          float tail = exp(-dist * 2.6);
          float d = vDepth * 0.5 + 0.5;
          float shade = mix(0.45, 1.12, tail) * mix(0.75, 1.0, d);
          float alpha = aa * mix(0.38, 1.0, tail);
          vec3 col = uColor * shade;
          gl_FragColor = vec4(col * alpha, alpha);
        }
      `;
      const compile = (type, src) => {
        const s = gl.createShader(type);
        gl.shaderSource(s, src);
        gl.compileShader(s);
        return s;
      };
      const prog = gl.createProgram();
      gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
      gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
      gl.linkProgram(prog);
      gl.useProgram(prog);
      const N = 360;
      glState = {
        gl,
        prog,
        buf: gl.createBuffer(),
        N,
        verts: new Float32Array((N + 1) * 2 * 5),
        locPos: gl.getAttribLocation(prog, 'aPos'),
        locDepth: gl.getAttribLocation(prog, 'aDepth'),
        locEdge: gl.getAttribLocation(prog, 'aEdge'),
        locT: gl.getAttribLocation(prog, 'aT'),
        uColor: gl.getUniformLocation(prog, 'uColor'),
        uHead: gl.getUniformLocation(prog, 'uHead'),
      };
      return glState;
    };

    const renderFrame = (st) => {
      const { gl, prog, buf, N, verts } = st;
      const a = 3, b = 4, cFreq = 2, modAmt = 0.24, halfW = 0.065;
      const pX = Math.PI / 4 + simTime * 0.85;
      const pY = simTime * 0.52;
      const pM1 = simTime * 0.37;
      const pM2 = simTime * 0.61;
      const pZ = simTime * 0.73;
      const m1 = modAmt * (0.5 - 0.5 * Math.cos(simTime * 0.43));
      const m2 = modAmt * (0.5 - 0.5 * Math.cos(simTime * 0.29));
      const pts = new Array(N);
      let maxAbs = 0.001;
      for (let i = 0; i < N; i++) {
        const s = (i / N) * Math.PI * 2;
        const x = Math.sin(a * s + pX) + m1 * Math.sin((a + 1) * s - pM1);
        const y = Math.sin(b * s + pY) + m2 * Math.sin((b + 1) * s + pM2);
        const z = Math.sin(cFreq * s + pZ);
        maxAbs = Math.max(maxAbs, Math.abs(x), Math.abs(y));
        pts[i] = [x, y, z];
      }
      const scale = 0.80 / maxAbs;
      for (let i = 0; i < N; i++) { pts[i][0] *= scale; pts[i][1] *= scale; }
      let o = 0;
      for (let i = 0; i <= N; i++) {
        const idx = i % N;
        const pPrev = pts[(idx - 1 + N) % N];
        const pCur = pts[idx];
        const pNext = pts[(idx + 1) % N];
        const tx = pNext[0] - pPrev[0];
        const ty = pNext[1] - pPrev[1];
        const len = Math.hypot(tx, ty) || 1;
        const nx = -ty / len, ny = tx / len;
        const w = halfW * (0.86 + 0.18 * pCur[2]);
        const tVal = i / N;
        verts[o++] = pCur[0] + nx * w; verts[o++] = pCur[1] + ny * w; verts[o++] = pCur[2]; verts[o++] = -1; verts[o++] = tVal;
        verts[o++] = pCur[0] - nx * w; verts[o++] = pCur[1] - ny * w; verts[o++] = pCur[2]; verts[o++] = 1; verts[o++] = tVal;
      }

      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = cv.getBoundingClientRect();
      const cw = Math.max(2, Math.round(rect.width * dpr));
      const ch = Math.max(2, Math.round(rect.height * dpr));
      if (cv.width !== cw || cv.height !== ch) { cv.width = cw; cv.height = ch; }
      gl.viewport(0, 0, cw, ch);
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
      gl.disable(gl.DEPTH_TEST);
      gl.useProgram(prog);
      gl.bindBuffer(gl.ARRAY_BUFFER, buf);
      gl.bufferData(gl.ARRAY_BUFFER, verts, gl.DYNAMIC_DRAW);
      const stride = 20;
      gl.enableVertexAttribArray(st.locPos); gl.vertexAttribPointer(st.locPos, 2, gl.FLOAT, false, stride, 0);
      gl.enableVertexAttribArray(st.locDepth); gl.vertexAttribPointer(st.locDepth, 1, gl.FLOAT, false, stride, 8);
      gl.enableVertexAttribArray(st.locEdge); gl.vertexAttribPointer(st.locEdge, 1, gl.FLOAT, false, stride, 12);
      gl.enableVertexAttribArray(st.locT); gl.vertexAttribPointer(st.locT, 1, gl.FLOAT, false, stride, 16);
      gl.uniform3fv(st.uColor, parseRgb(brandMarkHost));
      gl.uniform1f(st.uHead, beamHead);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, (N + 1) * 2);
    };

    const tickBrand = (ts) => {
      if (!rafId) return;
      const dt = Math.min(0.05, (ts - lastTs) / 1000);
      lastTs = ts;
      simTime += dt * 0.80;
      beamHead = (beamHead + dt * 0.50 * 0.55) % 1;
      renderFrame(glState);
      rafId = requestAnimationFrame(tickBrand);
    };

    const startBrand = () => {
      if (reducedMotion.matches || rafId) return;
      const st = initBrandGL();
      if (!st) return;
      simTime = 0;
      beamHead = 0;
      lastTs = performance.now();
      renderFrame(st);
      brandLink.classList.add('is-animating');
      rafId = requestAnimationFrame(tickBrand);
    };

    const stopBrand = () => {
      if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
      brandLink.classList.remove('is-animating');
    };

    brandLink.addEventListener('pointerenter', startBrand);
    brandLink.addEventListener('pointerleave', stopBrand);
    brandLink.addEventListener('focusin', startBrand);
    brandLink.addEventListener('focusout', stopBrand);
  }

  // Homepage background: Photorealistic Macro Silicon Wafer (Warm Gold Grazing, WebGL).
  const bgCv = document.getElementById('bgLissajous');
  if (bgCv) {
    const gl = bgCv.getContext('webgl', { alpha: false, antialias: false, powerPreference: 'high-performance' });
    if (gl) {
      gl.getExtension('OES_standard_derivatives');
      const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

      const compile = (type, code) => {
        const s = gl.createShader(type);
        gl.shaderSource(s, code);
        gl.compileShader(s);
        return s;
      };

      const vsSrc = `
        attribute vec2 aPos;
        varying vec2 vUv;
        void main() {
          vUv = aPos * 0.5 + 0.5;
          gl_Position = vec4(aPos, 0.0, 1.0);
        }
      `;

      const fsSrc = `
        #extension GL_OES_standard_derivatives : enable
        precision highp float;
        varying vec2 vUv;
        uniform vec2 uRes;
        uniform float uTime;
        uniform float uLight;
        uniform vec3 uCamPos;
        uniform vec3 uCamFwd;
        uniform vec3 uCamRight;
        uniform vec3 uCamUp;
        uniform vec2 uDieScale;
        uniform vec4 uPulseDie; // xy = integer die (ix, iz), z = pulse strength, w = unused

        vec3 spectral(float x) {
          vec3 c = clamp(abs(mod(x * 6.0 + vec3(0.0, 4.0, 2.0), 6.0) - 3.0) - 1.0, 0.0, 1.0);
          c = c * c * (3.0 - 2.0 * c);
          c.g *= 0.82;
          return mix(vec3(dot(c, vec3(0.299, 0.587, 0.114))), c, 0.72);
        }

        float fresnelSi(float ndotv, float f0) {
          return f0 + (1.0 - f0) * pow(1.0 - clamp(ndotv, 0.0, 1.0), 5.0);
        }

        float filteredSin(float phase, float blurBoost) {
          float fw = max(fwidth(phase), 0.001) * (1.0 + blurBoost * 3.8);
          return sin(phase) * exp(-0.18 * fw * fw);
        }

        float boxMask(vec2 p, vec2 c, vec2 b, float aa) {
          vec2 d = abs(p - c) - b;
          float sd = length(max(d, 0.0)) + min(max(d.x, d.y), 0.0);
          return smoothstep(aa, -aa, sd);
        }

        struct DieSample {
          float inDie;
          float bevel;
          float goldPad;
          float copperRail;
          float gratingAmt;
          float gratingAxis;
          float gratingPitch;
          float height;
          float blockTone;
        };

        DieSample sampleDie(vec2 u, float blur) {
          DieSample s;
          float aa = max(0.0018, (fwidth(u.x) + fwidth(u.y)) * (0.75 + blur * 2.2));
          vec2 ad = abs(u);
          float dieSD = max(ad.x - 0.462, ad.y - 0.462);
          s.inDie = smoothstep(aa * 1.4, -aa * 1.4, dieSD);
          s.bevel = smoothstep(0.011 + aa, 0.0, abs(dieSD + 0.003));

          float sealSD = abs(max(ad.x - 0.448, ad.y - 0.448));
          float sealRing = smoothstep(0.0035 + aa, 0.0005, sealSD) * s.inDie;

          float padBand = smoothstep(0.014, 0.006, abs(max(ad.x, ad.y) - 0.428)) * s.inDie;
          float along = (ad.x > ad.y) ? u.y : u.x;
          float padCell = fract((along + 0.5) * 26.0) - 0.5;
          float padMask = smoothstep(0.28 + aa * 10.0, 0.16, abs(padCell)) * padBand;
          padMask *= smoothstep(0.41, 0.38, min(ad.x, ad.y));

          float inner = smoothstep(0.405 + aa, 0.400 - aa, max(ad.x, ad.y));

          float sramL  = boxMask(u, vec2(-0.315,  0.00), vec2(0.072, 0.365), aa);
          float sramR  = boxMask(u, vec2( 0.315,  0.00), vec2(0.072, 0.365), aa);
          float phyTop = boxMask(u, vec2( 0.000,  0.32), vec2(0.215, 0.052), aa);
          float phyBot = boxMask(u, vec2( 0.000, -0.32), vec2(0.215, 0.052), aa);

          vec2 cu = abs(u) - vec2(0.112, 0.125);
          float coreCluster = boxMask(cu, vec2(0.0), vec2(0.092, 0.105), aa);
          vec2 subCore = fract((u + 0.5) * vec2(12.0, 10.0)) - 0.5;
          float subBus = smoothstep(0.055, 0.015, min(0.5 - abs(subCore.x), 0.5 - abs(subCore.y)));

          vec2 sramSub = fract((u + 0.5) * vec2(16.0, 24.0)) - 0.5;
          float sramDiv = smoothstep(0.06, 0.015, min(0.5 - abs(sramSub.x), 0.5 - abs(sramSub.y)));

          float busX = smoothstep(0.009 + aa, 0.002, abs(u.x))
                     + smoothstep(0.008 + aa, 0.002, abs(abs(u.x) - 0.228));
          float busY = smoothstep(0.009 + aa, 0.002, abs(u.y))
                     + smoothstep(0.008 + aa, 0.002, abs(abs(u.y) - 0.252));
          float powerBus = clamp(max(busX, busY), 0.0, 1.0) * inner;

          float gAxis = 0.25;
          float gPitch = 1.08;
          float gAmt = 0.28 * inner;
          float tone = 0.35;

          if (coreCluster > 0.01) {
            float quad = step(0.0, u.x * u.y);
            gAxis = mix(gAxis, quad, coreCluster);
            gPitch = mix(gPitch, 1.24 + 0.14 * quad, coreCluster);
            gAmt = mix(gAmt, 0.72 * (1.0 - subBus * 0.65), coreCluster);
            tone = mix(tone, 0.68, coreCluster);
          }
          float sram = max(sramL, sramR);
          if (sram > 0.01) {
            gAxis = mix(gAxis, 0.0, sram);
            gPitch = mix(gPitch, 0.86, sram);
            gAmt = mix(gAmt, 0.95 * (1.0 - sramDiv * 0.55), sram);
            tone = mix(tone, 0.85, sram);
          }
          float phy = max(phyTop, phyBot);
          if (phy > 0.01) {
            gAxis = mix(gAxis, 1.0, phy);
            gPitch = mix(gPitch, 1.48, phy);
            gAmt = mix(gAmt, 0.64, phy);
            tone = mix(tone, 0.58, phy);
          }

          float ridgeX = filteredSin(u.x * 420.0, blur);
          float ridgeY = filteredSin(u.y * 420.0, blur);
          float microRidge = mix(ridgeX, ridgeY, gAxis) * gAmt;
          float fineTrace = filteredSin(u.x * 130.0, blur) * filteredSin(u.y * 130.0, blur) * 0.35;

          float inStreet = 1.0 - s.inDie;
          float streetTick = step(0.45, fract((abs(u.x) > abs(u.y) ? u.y : u.x) * 32.0))
                           * smoothstep(0.008, 0.002, abs(max(ad.x, ad.y) - 0.484)) * inStreet;

          s.goldPad = clamp(padMask + sealRing * 0.55 + streetTick * 0.38, 0.0, 1.0);
          s.copperRail = clamp(powerBus * 0.85 + subBus * coreCluster * 0.35, 0.0, 1.0);
          s.gratingAmt = gAmt * (1.0 - powerBus * 0.85);
          s.gratingAxis = gAxis;
          s.gratingPitch = gPitch;
          s.blockTone = tone;
          s.height = s.inDie * 0.012
                   + s.goldPad * 0.005
                   + s.copperRail * 0.003
                   + microRidge * 0.0018
                   + fineTrace * 0.0012 * inner;
          return s;
        }

        // Warm Gold Grazing cleanroom studio environment
        vec3 cleanroomEnv(vec3 R, float lightMode) {
          float ry = max(0.0, R.y);
          float panel1 = smoothstep(0.55, 0.92, R.y) * smoothstep(0.52, 0.08, abs(R.x - 0.22));
          float panel2 = smoothstep(0.28, 0.72, R.y) * smoothstep(0.44, 0.06, abs(R.x + 0.52));
          float panel3 = smoothstep(0.10, 0.42, R.y) * smoothstep(0.32, 0.04, abs(R.z + 0.65)) * 0.55;
          float horizon = pow(1.0 - abs(R.y), 5.0) * 0.35;

          vec3 tint1 = vec3(1.00, 0.91, 0.78);
          vec3 tint2 = vec3(0.62, 0.76, 0.98);

          if (lightMode < 0.5) {
            vec3 bg = mix(vec3(0.010, 0.012, 0.017), vec3(0.055, 0.064, 0.088), ry);
            bg += tint1 * panel1 * 1.55;
            bg += tint2 * panel2 * 0.95;
            bg += tint1 * panel3 * 0.65;
            bg += vec3(0.28, 0.38, 0.58) * horizon;
            return bg;
          } else {
            vec3 bg = mix(vec3(0.74, 0.77, 0.83), vec3(0.97, 0.97, 0.98), ry);
            bg += vec3(1.0, 0.98, 0.94) * panel1 * 0.58;
            bg += tint2 * panel2 * 0.32;
            bg -= vec3(0.14, 0.16, 0.20) * horizon;
            return clamp(bg, 0.0, 1.3);
          }
        }

        void main() {
          vec2 ndc = (vUv - 0.5) * 2.0;
          float aspect = uRes.x / uRes.y;
          vec3 rd = normalize(uCamFwd + uCamRight * (ndc.x * aspect * 0.56) + uCamUp * (ndc.y * 0.56));

          float tHit = -uCamPos.y / min(-0.001, rd.y);
          vec3 hit = uCamPos + rd * tHit;
          vec2 wp = hit.xz;

          float focalDist = abs(hit.z - 0.25) * 0.32 + abs(hit.x) * 0.06;
          float dofBlur = smoothstep(0.18, 1.35, focalDist);

          vec2 gridP = wp / uDieScale;
          vec2 dieId = floor(gridP);
          vec2 localU = fract(gridP) - 0.5;

          DieSample s = sampleDie(localU, dofBlur);
          float eps = 0.0016 * (1.0 + dofBlur * 2.5);
          DieSample sx = sampleDie(localU + vec2(eps, 0.0), dofBlur);
          DieSample sz = sampleDie(localU + vec2(0.0, eps), dofBlur);

          vec3 N = normalize(vec3(
            (s.height - sx.height) / eps * 0.38,
            1.0,
            (s.height - sz.height) / eps * 0.38
          ));
          vec3 V = normalize(-rd);
          vec3 R = reflect(-V, N);
          float ndotv = clamp(dot(N, V), 0.0, 1.0);

          float lt = uTime * 0.22;
          vec3 L1 = normalize(vec3(sin(lt) * 0.65 + 0.25, 0.82, cos(lt * 0.72) * 0.55 - 0.22));
          vec3 L2 = normalize(vec3(-0.62, 0.74, 0.42));

          vec3 axisVec = mix(vec3(1.0, 0.0, 0.0), vec3(0.0, 0.0, 1.0), s.gratingAxis);
          float gProj1 = abs(dot(L1, axisVec) + dot(V, axisVec));
          float gProj2 = abs(dot(L2, axisVec) + dot(V, axisVec));

          float lam1 = fract(s.gratingPitch * gProj1 * 0.78 + 0.14);
          float lam2 = fract(s.gratingPitch * gProj2 * 0.72 + 0.58);

          float lobe1 = pow(clamp(dot(N, normalize(L1 + V)), 0.0, 1.0), 6.0);
          float lobe2 = pow(clamp(dot(N, normalize(L2 + V)), 0.0, 1.0), 8.0) * 0.65;

          vec3 diffCol = spectral(lam1) * lobe1 + spectral(lam2) * lobe2;
          // Warm Gold Grazing spectral grading
          diffCol = mix(diffCol, diffCol * vec3(1.18, 0.94, 0.74), 0.52);

          vec3 env = cleanroomEnv(R, uLight);
          float F = fresnelSi(ndotv, 0.34);

          vec3 bareSi = mix(vec3(0.018, 0.021, 0.028), vec3(0.78, 0.80, 0.84), uLight);
          vec3 scribeCol = mix(vec3(0.008, 0.009, 0.013), vec3(0.58, 0.61, 0.66), uLight);
          vec3 goldCol = mix(vec3(0.96, 0.77, 0.38), vec3(0.78, 0.58, 0.22), uLight);
          vec3 copperCol = mix(vec3(0.82, 0.55, 0.36), vec3(0.64, 0.44, 0.28), uLight);

          vec3 dieCol = bareSi * (0.45 + 0.55 * s.blockTone) + env * F * mix(0.92, 0.68, uLight);
          float diffStrength = s.gratingAmt * mix(0.56, 0.42, uLight) * (1.0 - dofBlur * 0.38);
          dieCol += diffCol * diffStrength;

          vec3 H1 = normalize(L1 + V);
          float specSi = pow(max(0.0, dot(N, H1)), 96.0);
          dieCol += vec3(1.0, 0.93, 0.80) * specSi * 0.95;

          float specMetal = pow(max(0.0, dot(N, H1)), 36.0);
          vec3 railShade = copperCol * (0.35 + 0.65 * env.b + specMetal * 0.9);
          vec3 padShade  = goldCol   * (0.45 + 0.70 * env.b + specMetal * 1.2);
          dieCol = mix(dieCol, railShade, s.copperRail * 0.78);
          dieCol = mix(dieCol, padShade,  s.goldPad * 0.92);

          // Subtle physical warm-gold electrical wake pulse on clicked die
          if (uPulseDie.z > 0.01) {
            vec2 dd = abs(dieId - uPulseDie.xy);
            if (dd.x < 0.1 && dd.y < 0.1) {
              float ring = smoothstep(0.46, 0.36, max(abs(localU.x), abs(localU.y)));
              dieCol += vec3(1.0, 0.80, 0.42) * uPulseDie.z * (0.30 + 0.65 * s.copperRail + 0.45 * s.goldPad) * ring * mix(0.45, 0.28, uLight);
            }
          }

          vec3 col = mix(scribeCol + env * 0.12, dieCol, s.inDie);
          col += mix(vec3(0.95, 0.82, 0.58), vec3(1.0), uLight) * s.bevel * (0.20 + 0.45 * specMetal);

          float distFog = smoothstep(5.8, 1.2, tHit);
          vec3 fogCol = mix(vec3(0.015, 0.018, 0.024), vec3(0.89, 0.91, 0.94), uLight);
          col = mix(fogCol, col, mix(0.35, 1.0, distFog));

          float vig = smoothstep(1.55, 0.35, length(ndc * vec2(0.85, 1.0)));
          col *= mix(0.76, 1.0, vig);

          // Filmic ACES-like specular rolloff
          col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
          col = pow(clamp(col, 0.0, 1.0), vec3(1.0 / 1.04));

          // Post-tonemap smooth dark-mode dimming across the lower half so foreground speculars stay velvety behind hero copy & bottom strip (zero DOM seam)
          float lowerDim = mix(1.0, mix(0.22, 1.0, smoothstep(0.0, 0.68, vUv.y)), 1.0 - uLight);
          col *= lowerDim;

          gl_FragColor = vec4(col, 1.0);
        }
      `;

      let prog = null;
      let buf = null;
      let U = null;
      let contextLost = false;

      const buildWaferResources = () => {
        gl.getExtension('OES_standard_derivatives');
        prog = gl.createProgram();
        gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
        gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
        gl.linkProgram(prog);
        gl.useProgram(prog);

        buf = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, buf);
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]), gl.STATIC_DRAW);
        const aPos = gl.getAttribLocation(prog, 'aPos');
        gl.enableVertexAttribArray(aPos);
        gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0);

        U = {
          res: gl.getUniformLocation(prog, 'uRes'),
          time: gl.getUniformLocation(prog, 'uTime'),
          light: gl.getUniformLocation(prog, 'uLight'),
          camPos: gl.getUniformLocation(prog, 'uCamPos'),
          camFwd: gl.getUniformLocation(prog, 'uCamFwd'),
          camRight: gl.getUniformLocation(prog, 'uCamRight'),
          camUp: gl.getUniformLocation(prog, 'uCamUp'),
          dieScale: gl.getUniformLocation(prog, 'uDieScale'),
          pulseDie: gl.getUniformLocation(prog, 'uPulseDie')
        };
      };
      buildWaferResources();

      const DIE_SX = 0.68, DIE_SZ = 0.54;
      const vNorm = (v) => { const l = Math.hypot(v[0], v[1], v[2]) || 1; return [v[0] / l, v[1] / l, v[2] / l]; };
      const vSub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
      const vCross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];

      const getCamera = (t) => {
        const pos = [Math.sin(t * 0.08) * 0.14, 1.52, -1.05 + Math.cos(t * 0.06) * 0.08];
        const target = [0.04, 0.0, 0.22];
        const fwd = vNorm(vSub(target, pos));
        const upRef = [-0.14, 1.0, 0.0];
        const right = vNorm(vCross(upRef, fwd));
        const up = vNorm(vCross(fwd, right));
        return { pos, fwd, right, up };
      };

      const screenToDie = (sx, sy, cam) => {
        const aspect = Math.max(1, innerWidth) / Math.max(1, innerHeight);
        const ndcX = (sx / Math.max(1, innerWidth) - 0.5) * 2.0;
        const ndcY = (0.5 - sy / Math.max(1, innerHeight)) * 2.0;
        const rd = vNorm([
          cam.fwd[0] + cam.right[0] * ndcX * aspect * 0.56 + cam.up[0] * ndcY * 0.56,
          cam.fwd[1] + cam.right[1] * ndcX * aspect * 0.56 + cam.up[1] * ndcY * 0.56,
          cam.fwd[2] + cam.right[2] * ndcX * aspect * 0.56 + cam.up[2] * ndcY * 0.56
        ]);
        const tHit = -cam.pos[1] / Math.min(-0.001, rd[1]);
        const wx = cam.pos[0] + rd[0] * tHit;
        const wz = cam.pos[2] + rd[2] * tHit;
        return [Math.floor(wx / DIE_SX), Math.floor(wz / DIE_SZ)];
      };

      const isLightMode = () => {
        const theme = document.documentElement.getAttribute('data-theme');
        if (theme === 'light') return true;
        if (theme === 'dark') return false;
        return matchMedia('(prefers-color-scheme: light)').matches;
      };

      let bgRaf = 0;
      let simTime = 0;
      let lastTs = performance.now();
      let pulseDieX = 0, pulseDieZ = 0, pulseStrength = 0;
      let lastBlurPx = -1;

      // Rack the fixed wafer smoothly out of focus once scrolled past the hero so lower translucent sections sit over soft glass with zero per-section seam.
      const syncScrollBlur = () => {
        const vh = Math.max(1, innerHeight);
        const raw = Math.max(0, Math.min(1, (scrollY - vh * 0.32) / (vh * 0.56)));
        const eased = raw * raw * (3 - 2 * raw);
        const px = Math.round(eased * 140) / 10; // 0..14px in 0.1px steps
        if (px === lastBlurPx) return;
        lastBlurPx = px;
        if (px <= 0.05) {
          bgCv.style.filter = '';
          bgCv.style.transform = '';
        } else {
          const sc = (1 + eased * 0.05).toFixed(4);
          bgCv.style.filter = `blur(${px}px)`;
          bgCv.style.transform = `scale(${sc})`;
        }
      };

      const resizeWafer = () => {
        const dpr = Math.min(devicePixelRatio || 1, 2);
        const w = Math.max(1, Math.round(innerWidth * dpr));
        const h = Math.max(1, Math.round(innerHeight * dpr));
        if (bgCv.width !== w || bgCv.height !== h) {
          bgCv.width = w;
          bgCv.height = h;
          gl.viewport(0, 0, w, h);
        }
      };

      const renderFrame = () => {
        if (contextLost || !prog || !U || gl.isContextLost()) return;
        resizeWafer();
        const cam = getCamera(simTime);
        gl.useProgram(prog);
        gl.uniform2f(U.res, bgCv.width, bgCv.height);
        gl.uniform1f(U.time, simTime);
        gl.uniform1f(U.light, isLightMode() ? 1.0 : 0.0);
        gl.uniform3fv(U.camPos, cam.pos);
        gl.uniform3fv(U.camFwd, cam.fwd);
        gl.uniform3fv(U.camRight, cam.right);
        gl.uniform3fv(U.camUp, cam.up);
        gl.uniform2f(U.dieScale, DIE_SX, DIE_SZ);
        gl.uniform4f(U.pulseDie, pulseDieX, pulseDieZ, pulseStrength, 0.0);
        gl.drawArrays(gl.TRIANGLES, 0, 6);
      };

      const tickBg = (ts) => {
        bgRaf = 0;
        if (document.hidden || contextLost) return;
        const dt = Math.min(0.05, Math.max(0, (ts - lastTs) / 1000));
        lastTs = ts;
        if (!reducedMotion.matches) {
          simTime += dt;
          pulseStrength *= Math.exp(-dt * 2.4);
          if (pulseStrength < 0.004) pulseStrength = 0;
        }
        renderFrame();
        if (!reducedMotion.matches && !document.hidden && !contextLost) bgRaf = requestAnimationFrame(tickBg);
      };

      const syncBg = () => {
        if (bgRaf) { cancelAnimationFrame(bgRaf); bgRaf = 0; }
        if (document.hidden || contextLost) return;
        lastTs = performance.now();
        renderFrame();
        if (!reducedMotion.matches) bgRaf = requestAnimationFrame(tickBg);
      };

      bgCv.addEventListener('webglcontextlost', (e) => {
        e.preventDefault();
        contextLost = true;
        if (bgRaf) { cancelAnimationFrame(bgRaf); bgRaf = 0; }
        bgCv.hidden = true;
      });
      bgCv.addEventListener('webglcontextrestored', () => {
        contextLost = false;
        buildWaferResources();
        bgCv.hidden = false;
        syncBg();
      });

      document.addEventListener('pointerdown', (e) => {
        if (reducedMotion.matches || e.button !== 0) return;
        if (scrollY > innerHeight * 0.65) return;
        if (e.target && e.target.closest('a,button,input,textarea,select,summary,.ca-open-hero-term,.ca-nav,.ca-room--flash')) return;
        const [ix, iz] = screenToDie(e.clientX, e.clientY, getCamera(simTime));
        pulseDieX = ix;
        pulseDieZ = iz;
        pulseStrength = 1.25;
      });

      addEventListener('resize', () => { renderFrame(); syncScrollBlur(); }, { passive: true });
      addEventListener('scroll', syncScrollBlur, { passive: true });
      document.addEventListener('visibilitychange', syncBg);
      document.addEventListener('codewire:themechange', renderFrame);
      new MutationObserver(renderFrame).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
      matchMedia('(prefers-color-scheme: dark)').addEventListener('change', renderFrame);
      syncScrollBlur();
      syncBg();
    }
  }
})();
