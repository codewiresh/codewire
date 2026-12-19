// The clusters page: isometric cluster architecture canvas, scroll-driven bare-metal reveal, phone menu, footer wordmark, and cluster estimator.
(() => {
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  document.documentElement.classList.add('js');

  /* ---------- monumental footer wordmark ---------- */
  const footMark = $('.footer-wordmark');
  if (footMark) {
    if (reduce.matches) {
      footMark.classList.add('in');
    } else {
      new IntersectionObserver((es) => {
        const entry = es[0];
        if (entry.isIntersecting) footMark.classList.add('in');
        else if (entry.boundingClientRect.top > innerHeight) footMark.classList.remove('in');
      }, { threshold: 0.1 }).observe(footMark);
    }
  }

  /* ---------- menu (phones) ---------- */
  const menu = $('#menu'), menuBtn = $('#menuBtn');
  if (menu && menuBtn && !menuBtn.dataset.cwBound) {
    menuBtn.dataset.cwBound = '1';
    const closeMenu = () => { menu.classList.remove('open'); menuBtn.setAttribute('aria-expanded', 'false'); };
    menuBtn.addEventListener('click', () => {
      const open = !menu.classList.contains('open');
      menu.classList.toggle('open', open);
      menuBtn.setAttribute('aria-expanded', String(open));
    });
    $$('#menu a').forEach((a) => a.addEventListener('click', closeMenu));
  }

  /* ---------- isometric cluster architecture diagram (#clusterIso) ---------- */
  const isoCv = $('#clusterIso');
  if (isoCv) {
    const isoBox = isoCv.parentNode;
    const ig = isoCv.getContext('2d');
    const IT = {};
    const readTok = () => {
      const cs = getComputedStyle(document.body);
      IT.paper = cs.getPropertyValue('--ca-void').trim() || cs.getPropertyValue('--bento-card-solid').trim() || cs.getPropertyValue('--paper').trim() || '#09090B';
      IT.ink = cs.getPropertyValue('--ca-void-ink').trim() || cs.getPropertyValue('--ink').trim() || '#F5F5F4';
      IT.grey = cs.getPropertyValue('--ca-void-grey').trim() || cs.getPropertyValue('--grey').trim() || '#B2B2BA';
      IT.signal = cs.getPropertyValue('--ca-void-signal').trim() || cs.getPropertyValue('--signal').trim() || '#4D9BFF';
      IT.sans = cs.getPropertyValue('--f-sans').trim() || 'sans-serif';
      IT.mono = cs.getPropertyValue('--f-mono').trim() || 'monospace';
    };
    readTok();

    const rgbT = (c) => {
      c = String(c).trim();
      if (c[0] === '#') {
        const hex = c.length === 4 ? c[1] + c[1] + c[2] + c[2] + c[3] + c[3] : c.slice(1, 7);
        const n = parseInt(hex, 16);
        return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
      }
      const m = c.match(/[\d.]+/g);
      return m ? m.slice(0, 3).map(Number) : [12, 13, 14];
    };
    const mixT = (a, b, t) => {
      const A = rgbT(a), B = rgbT(b);
      return `rgb(${A.map((v, i) => Math.round(v + (B[i] - v) * t)).join(',')})`;
    };
    const easeT = (x) => (x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x));

    const ISOC = { w: 0, h: 0, t0: null, hover: -1, rects: [], keys: [], vis: false, last: 0 };
    let isoW = 0, isoH = 0, isoRaf = 0;

    const isoDraw = (now) => {
      const g = ig, { w, h } = ISOC;
      if (!w || !h || !g) return;
      const isRed = reduce.matches;
      const t = isRed ? 0 : now / 1000;
      ISOC.last = now;
      const Cc = Math.cos(Math.PI / 6), Sn = Math.sin(Math.PI / 6);
      const bt = isRed || ISOC.t0 == null ? 99 : Math.max(0, t - ISOC.t0);
      const breathe = isRed || ISOC.hover >= 0 ? 0 : 0.065 * Math.sin(t * 1.15);

      const fs = Math.max(11, Math.min(15, Math.round(w / 50)));
      const subFs = Math.round(fs * 0.82);
      const clearance = 16;

      const callouts = [
        { key: 'vms', title: 'Isolated microVMs', sub: 'Own kernel · Docker · systemd', accent: false },
        { key: 'proxy', title: 'Managed control plane', sub: 'Credential proxy · Egress policy', accent: true },
        { key: 'kvm', title: 'KVM + Kubernetes', sub: 'Hardware isolation per VM', accent: false },
        { key: 'nodes', title: 'Dedicated nodes', sub: 'On-prem · AWS · Codewire Metal', accent: false },
      ];

      g.font = `500 ${fs}px ${IT.sans}`;
      let lw = Math.max(...callouts.map((c) => g.measureText(c.title).width));
      g.font = `400 ${subFs}px ${IT.mono}`;
      callouts.forEach((c) => { lw = Math.max(lw, g.measureText(c.sub).width); });

      const showLabels = w >= 460;
      const colW = showLabels ? Math.ceil(lw + 12) : 0;
      const pad = Math.max(14, 0.04 * w);
      const lead = showLabels ? Math.min(76, w * 0.08) : 0;
      const availW = Math.max(120, w - 2 * pad - colW - lead);
      const availH = Math.max(160, h - clearance - 36);
      const u = Math.min(availW / (17.5 * Cc), availH / 20.5);

      const R = 8.4 * Cc * u;
      const ox = showLabels ? (w - lead - colW) / 2 : w / 2;
      const colX = ox + R + lead;

      const gap = 2.65 + breathe;
      const zNodes = 0, dzNodes = 0.85;
      const zKvm = zNodes + dzNodes + gap, dzKvm = 0.48;
      const zProxy = zKvm + dzKvm + gap, dzProxy = 0.42;
      const zVms = zProxy + dzProxy + gap * 0.92, dzVms = 0.92;
      const zTop = zVms + dzVms;

      const oy = (h + clearance) / 2 + ((zTop - 2.2) * u) / 2;
      const P = (x, y, z) => [ox + (x - y) * Cc * u, oy + (x + y) * Sn * u - z * u];

      g.clearRect(0, 0, w, h);
      const hoverKey = ISOC.hover >= 0 ? ISOC.keys[ISOC.hover] : null;

      const drawBox = (x, y, dx, dy, z0, dz, opts) => {
        const cc = (i, j, k) => P(x + i * dx, y + j * dy, z0 + k * dz);
        const { stroke, lineW, rightFill, leftFill, topFill, topCb, vents } = opts;
        const poly = (pts, fill) => {
          g.beginPath();
          pts.forEach((p, idx) => (idx ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])));
          g.closePath();
          g.fillStyle = fill;
          g.fill();
          g.strokeStyle = stroke;
          g.lineWidth = lineW;
          g.stroke();
        };
        poly([cc(1, 0, 0), cc(1, 1, 0), cc(1, 1, 1), cc(1, 0, 1)], rightFill);
        poly([cc(1, 1, 0), cc(0, 1, 0), cc(0, 1, 1), cc(1, 1, 1)], leftFill);
        if (vents) {
          const o = cc(0, 1, 1);
          g.save();
          g.transform(Cc, Sn, 0, 1, o[0], o[1]);
          g.strokeStyle = mixT(IT.paper, IT.ink, 0.45);
          g.lineWidth = 1;
          for (let vx = u * 0.45; vx < dx * u - u * 0.35; vx += Math.max(4, u * 0.34)) {
            g.beginPath();
            g.moveTo(vx, dz * u * 0.25);
            g.lineTo(vx, dz * u * 0.75);
            g.stroke();
          }
          g.restore();
        }
        const top = [cc(0, 0, 1), cc(1, 0, 1), cc(1, 1, 1), cc(0, 1, 1)];
        poly(top, topFill);
        if (topCb) {
          const o = cc(0, 0, 1);
          g.save();
          g.beginPath();
          top.forEach((p, idx) => (idx ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])));
          g.closePath();
          g.clip();
          g.transform(Cc, Sn, -Cc, Sn, o[0], o[1]);
          topCb(dx * u, dy * u);
          g.restore();
        }
      };

      // Subtle architectural floor shadow grid under the cluster
      g.save();
      g.globalAlpha = 0.25;
      g.strokeStyle = mixT(IT.paper, IT.ink, 0.24);
      g.lineWidth = 1;
      g.setLineDash([3, 4]);
      const gPts = [P(-5.6, -4.1, -0.35), P(5.6, -4.1, -0.35), P(5.6, 4.1, -0.35), P(-5.6, 4.1, -0.35)];
      g.beginPath();
      gPts.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])));
      g.closePath();
      g.stroke();
      g.restore();

      const layerAlpha = (orderIdx, key) => {
        const a = easeT((bt - orderIdx * 0.38) / 0.55);
        const dim = hoverKey && hoverKey !== key;
        return a * (dim ? 0.24 : 1);
      };
      const layerDrop = (orderIdx) => (1 - easeT((bt - orderIdx * 0.38) / 0.55)) * 2.4;

      // 1. Bottom layer: 3 dedicated bare-metal / K8s nodes side by side
      {
        const a = layerAlpha(0, 'nodes'), drop = layerDrop(0), hi = hoverKey === 'nodes';
        const stroke = hi ? IT.signal : IT.ink, lw2 = hi ? 1.6 : 1;
        g.save();
        g.globalAlpha = a;
        const nodeDx = 3.1, nodeGap = 0.45, startX = -5.1;
        ['NODE-01', 'NODE-02', 'NODE-03'].forEach((label, idx) => {
          const nx = startX + idx * (nodeDx + nodeGap);
          drawBox(nx, -3.5, nodeDx, 7.0, zNodes + drop, dzNodes, {
            stroke,
            lineW: lw2,
            rightFill: mixT(IT.paper, IT.ink, 0.14),
            leftFill: mixT(IT.paper, IT.ink, 0.07),
            topFill: IT.paper,
            vents: true,
            topCb: (W, D) => {
              const faint = mixT(IT.paper, IT.ink, 0.18);
              g.strokeStyle = faint;
              g.lineWidth = 1;
              for (let i = -D; i < W; i += Math.max(5, u * 0.42)) {
                g.beginPath(); g.moveTo(i, D); g.lineTo(i + D, 0); g.stroke();
              }
              const fpx = Math.max(7, u * 0.38);
              g.fillStyle = IT.paper;
              g.fillRect(u * 0.45, u * 0.65, u * 2.2, u * 2.1);
              g.strokeStyle = hi ? IT.signal : IT.ink;
              g.strokeRect(u * 0.45, u * 0.65, u * 2.2, u * 2.1);
              g.fillStyle = hi ? IT.signal : IT.ink;
              g.font = `500 ${fpx * 0.9}px ${IT.mono}`;
              g.fillText('EPYC', u * 0.68, u * 2.4);
              for (let r = 0; r < 3; r++) {
                g.fillStyle = IT.paper;
                g.fillRect(u * 0.45 + r * u * 0.78, u * 3.25, u * 0.52, u * 1.75);
                g.strokeStyle = mixT(IT.paper, IT.ink, 0.55);
                g.strokeRect(u * 0.45 + r * u * 0.78, u * 3.25, u * 0.52, u * 1.75);
              }
              g.fillStyle = IT.grey;
              g.font = `500 ${fpx * 0.85}px ${IT.mono}`;
              g.fillText(label, u * 0.45, D - u * 0.55);
            },
          });
        });
        g.restore();
      }

      // 2. KVM + Kubernetes plane
      {
        const a = layerAlpha(1, 'kvm'), drop = layerDrop(1), hi = hoverKey === 'kvm';
        const stroke = hi ? IT.signal : IT.ink, lw2 = hi ? 1.6 : 1;
        g.save();
        g.globalAlpha = a;
        drawBox(-5.1, -3.5, 10.2, 7.0, zKvm + drop, dzKvm, {
          stroke,
          lineW: lw2,
          rightFill: mixT(IT.paper, IT.ink, 0.14),
          leftFill: mixT(IT.paper, IT.ink, 0.07),
          topFill: IT.paper,
          topCb: (W, D) => {
            g.strokeStyle = mixT(IT.paper, IT.ink, 0.16);
            g.lineWidth = 1;
            for (let gx = W / 3; gx < W - 2; gx += W / 3) {
              g.beginPath(); g.moveTo(gx, 0); g.lineTo(gx, D); g.stroke();
            }
            const fpx = Math.max(7, u * 0.4);
            g.fillStyle = hi ? IT.signal : IT.grey;
            g.font = `500 ${fpx}px ${IT.mono}`;
            g.fillText('KVM HYPERVISOR · KUBERNETES', u * 0.55, D - u * 0.55);
          },
        });
        g.restore();
      }

      // 3. Managed control plane + host credential proxy & egress policy (signal-accented)
      {
        const a = layerAlpha(2, 'proxy'), drop = layerDrop(2), hi = hoverKey === 'proxy';
        const stroke = IT.signal, lw2 = hi ? 1.8 : 1.15;
        g.save();
        g.globalAlpha = a;
        drawBox(-4.4, -2.9, 8.8, 5.8, zProxy + drop, dzProxy, {
          stroke,
          lineW: lw2,
          rightFill: mixT(IT.paper, IT.signal, 0.34),
          leftFill: mixT(IT.paper, IT.signal, 0.2),
          topFill: mixT(IT.paper, IT.signal, 0.1),
          topCb: (W, D) => {
            g.strokeStyle = mixT(IT.paper, IT.signal, 0.35);
            g.lineWidth = 1;
            g.setLineDash([4, 4]);
            g.beginPath(); g.moveTo(u * 0.5, D * 0.5); g.lineTo(W - u * 0.5, D * 0.5); g.stroke();
            g.setLineDash([]);
            const fpx = Math.max(6.5, u * 0.34);
            g.fillStyle = IT.signal;
            g.font = `500 ${fpx}px ${IT.mono}`;
            g.fillText('CREDENTIAL PROXY · EGRESS POLICY', u * 0.5, D - u * 0.52);
            // Subtle moving signal pulse along the proxy bus
            if (!isRed) {
              const px = u * 0.6 + ((t * 0.35) % 1) * (W - u * 1.2);
              g.fillStyle = IT.signal;
              g.beginPath(); g.arc(px, D * 0.5, Math.max(2, u * 0.14), 0, Math.PI * 2); g.fill();
            }
          },
        });
        g.restore();
      }

      // 4. Top layer: 4 isolated dark-ink microVMs inside your private cluster boundary
      {
        const a = layerAlpha(3, 'vms'), drop = layerDrop(3), hi = hoverKey === 'vms';
        const stroke = hi ? IT.signal : IT.ink, lw2 = hi ? 1.6 : 1;
        g.save();
        g.globalAlpha = a;

        // Back boundary edges of your private cluster cage
        const bz0 = zProxy - 0.15 + drop * 0.5, bz1 = zTop + 0.35 + drop;
        const bc = (x, y, z) => P(x, y, z);
        g.strokeStyle = mixT(IT.paper, IT.signal, 0.65);
        g.lineWidth = 1;
        g.setLineDash([3, 3]);
        const bx = 4.6, by = 3.1;
        [
          [bc(-bx, -by, bz0), bc(bx, -by, bz0)],
          [bc(-bx, -by, bz0), bc(-bx, by, bz0)],
          [bc(-bx, -by, bz0), bc(-bx, -by, bz1)],
          [bc(bx, -by, bz0), bc(bx, -by, bz1)],
          [bc(-bx, by, bz0), bc(-bx, by, bz1)],
        ].forEach(([p0, p1]) => { g.beginPath(); g.moveTo(p0[0], p0[1]); g.lineTo(p1[0], p1[1]); g.stroke(); });
        g.setLineDash([]);

        const vms = [
          { x: -3.7, y: -2.35, label: 'agent-01' },
          { x: 0.35, y: -2.35, label: 'agent-02' },
          { x: -3.7, y: 0.35, label: 'eval-03' },
          { x: 0.35, y: 0.35, label: 'dev-04' },
        ];
        vms.forEach((vm, idx) => {
          const lift = isRed ? 0 : 0.05 * Math.sin(t * 1.6 + idx * 1.4);
          drawBox(vm.x, vm.y, 3.35, 2.0, zVms + drop + lift, dzVms, {
            stroke,
            lineW: lw2,
            rightFill: mixT(IT.ink, IT.paper, 0.34),
            leftFill: mixT(IT.ink, IT.paper, 0.2),
            topFill: IT.ink,
            topCb: (W, D) => {
              const fpx = Math.max(7.5, u * 0.42);
              g.fillStyle = IT.paper;
              g.font = `500 ${fpx}px ${IT.mono}`;
              g.fillText(vm.label, u * 0.38, u * 0.95);
              g.fillStyle = mixT(IT.ink, IT.paper, 0.55);
              g.font = `400 ${fpx * 0.78}px ${IT.mono}`;
              g.fillText('KVM · LINUX', u * 0.38, D - u * 0.35);
            },
          });
        });

        // Front top dashed rim of your private cluster boundary
        g.strokeStyle = mixT(IT.paper, IT.signal, 0.72);
        g.lineWidth = 1;
        g.setLineDash([3, 3]);
        [
          [bc(-bx, -by, bz1), bc(bx, -by, bz1)],
          [bc(bx, -by, bz1), bc(bx, by, bz1)],
          [bc(bx, by, bz1), bc(-bx, by, bz1)],
          [bc(-bx, by, bz1), bc(-bx, -by, bz1)],
          [bc(bx, by, bz0), bc(bx, by, bz1)],
        ].forEach(([p0, p1]) => { g.beginPath(); g.moveTo(p0[0], p0[1]); g.lineTo(p1[0], p1[1]); g.stroke(); });
        g.setLineDash([]);
        g.restore();
      }

      // Right-column architectural callouts & leader lines
      ISOC.rects = [];
      ISOC.keys = [];
      if (showLabels) {
        const anchors = {
          vms: P(3.7, 0.35, zVms + dzVms * 0.6),
          proxy: P(4.4, -0.2, zProxy + dzProxy * 0.6),
          kvm: P(5.1, 0.2, zKvm + dzKvm * 0.6),
          nodes: P(5.1, 0.6, zNodes + dzNodes * 0.5),
        };
        callouts.forEach((c, idx) => {
          const a = easeT((bt - idx * 0.38) / 0.55);
          if (a <= 0.01) return;
          const pt = anchors[c.key];
          const hi = hoverKey === c.key;
          const dim = hoverKey && !hi;
          const col = hi || c.accent ? IT.signal : IT.ink;
          const ly = pt[1];
          g.save();
          g.globalAlpha = a * (dim ? 0.3 : 1);

          // Leader line + endpoint dot
          g.strokeStyle = hi || c.accent ? IT.signal : mixT(IT.paper, IT.ink, 0.35);
          g.lineWidth = hi ? 1.4 : 1;
          g.beginPath();
          g.moveTo(pt[0] + 4, ly);
          g.lineTo(colX - 8, ly);
          g.stroke();
          g.fillStyle = col;
          g.beginPath();
          g.arc(pt[0] + 4, ly, 2.2, 0, Math.PI * 2);
          g.fill();

          // Title + mono subtitle
          g.font = `500 ${fs}px ${IT.sans}`;
          g.fillStyle = col;
          g.textAlign = 'left';
          g.textBaseline = 'middle';
          g.fillText(c.title, colX, ly - subFs * 0.55);

          g.font = `400 ${subFs}px ${IT.mono}`;
          g.fillStyle = hi || c.accent ? IT.signal : IT.grey;
          g.fillText(c.sub, colX, ly + fs * 0.68);
          g.restore();

          ISOC.rects.push([colX - 8, ly - fs * 1.1, colX + colW, ly + fs * 1.3]);
          ISOC.keys.push(c.key);
        });
      }
    };

    const isoFit = (force) => {
      const w = isoBox.clientWidth, h = isoBox.clientHeight;
      if (!w || !h || (force !== true && w === isoW && h === isoH)) return;
      isoW = w; isoH = h;
      const d = Math.min(devicePixelRatio || 1, 2);
      isoCv.width = Math.round(w * d);
      isoCv.height = Math.round(h * d);
      ISOC.w = w; ISOC.h = h;
      ig.setTransform(d, 0, 0, d, 0, 0);
      isoDraw(performance.now());
    };

    const isoLoop = (now) => {
      isoRaf = 0;
      if (!ISOC.w || !ISOC.h) return;
      isoDraw(now);
      if (!reduce.matches && ISOC.vis && !document.hidden) {
        isoRaf = requestAnimationFrame(isoLoop);
      }
    };

    const syncIso = () => {
      if (isoRaf) { cancelAnimationFrame(isoRaf); isoRaf = 0; }
      if (reduce.matches) {
        if (ISOC.w && ISOC.h) isoDraw(performance.now());
      } else if (ISOC.vis && !document.hidden) {
        isoRaf = requestAnimationFrame(isoLoop);
      }
    };

    new ResizeObserver(() => isoFit()).observe(isoBox);
    new IntersectionObserver((es) => {
      const e = es[es.length - 1];
      ISOC.vis = e.isIntersecting;
      if (ISOC.vis && ISOC.t0 == null) ISOC.t0 = performance.now() / 1000 - 3.5;
      syncIso();
    }, { threshold: 0 }).observe(isoCv);

    const redrawTheme = () => requestAnimationFrame((now) => { readTok(); isoDraw(now); });
    new MutationObserver(redrawTheme).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    matchMedia('(prefers-color-scheme: dark)').addEventListener('change', redrawTheme);
    reduce.addEventListener('change', syncIso);
    document.addEventListener('visibilitychange', syncIso);

    isoCv.addEventListener('pointermove', (e) => {
      const r = isoCv.getBoundingClientRect();
      const x = e.clientX - r.left, y = e.clientY - r.top;
      const prev = ISOC.hover;
      ISOC.hover = ISOC.rects.findIndex((q) => x >= q[0] - 4 && x <= q[2] + 4 && y >= q[1] - 4 && y <= q[3] + 4);
      isoCv.style.cursor = ISOC.hover >= 0 ? 'pointer' : 'default';
      if (prev !== ISOC.hover && reduce.matches) isoDraw(performance.now());
    });
    isoCv.addEventListener('pointerleave', () => {
      ISOC.hover = -1;
      isoCv.style.cursor = 'default';
      if (reduce.matches) isoDraw(performance.now());
    });

    isoFit(true);
  }

  /* ---------- scroll-driven bare-metal hardware reveal ---------- */
  const section = $('.metal');
  if (section) {
    const stage = $('.metal-stage', section);
    const art = $('.metal-art', section);
    const video = $('video', art);
    const last = 96;
    const fps = 30;
    let target = 0, current = 0, painted = 0, tick = 0, previous = 0;

    const display = (frame) => {
      const open = Math.min(1, Math.max(0, (frame / last - 0.13) / 0.79));
      stage.style.setProperty('--open', open * open * (3 - 2 * open));
    };

    const seek = () => {
      const next = Math.round(current);
      if (!video.seeking && video.readyState >= 1 && next !== painted) {
        video.currentTime = (next + 0.25) / fps;
        painted = next;
      }
    };
    video.addEventListener('seeked', () => {
      if (!section.classList.contains('active')) return;
      section.classList.add('ready');
      display(painted);
      seek();
    });

    const advance = (time) => {
      const dt = Math.min(64, time - previous);
      previous = time;
      current += (target - current) * (1 - Math.exp(-dt / 75));
      if (Math.abs(current - target) < 0.15) current = target;
      seek();
      tick = current === target ? 0 : requestAnimationFrame(advance);
    };

    const update = () => {
      if (!section.classList.contains('active')) return;
      const top = stage.getBoundingClientRect().top;
      const startY = innerHeight * 0.62;
      const endY = innerHeight * 0.1;
      const progress = Math.max(0, Math.min(1, (startY - top) / Math.max(1, startY - endY)));
      target = Math.round(progress * last);
      if (!tick && current !== target) {
        previous = performance.now();
        tick = requestAnimationFrame(advance);
      }
    };

    addEventListener('scroll', update, { passive: true });
    addEventListener('resize', update);

    const reset = () => {
      section.classList.remove('active', 'ready');
      cancelAnimationFrame(tick);
      tick = target = painted = current = 0;
      display(0);
    };
    const load = () => {
      reset();
      if (reduce.matches || !video.canPlayType('video/mp4')) {
        video.removeAttribute('src');
        video.load();
        return;
      }
      video.preload = 'auto';
      video.src = matchMedia('(max-width: 640px)').matches
        ? (section.dataset.videoMobile || '')
        : (section.dataset.videoDesktop || '');
    };
    video.addEventListener('loadeddata', () => {
      if (reduce.matches) return;
      section.classList.add('active', 'ready');
      update();
    });
    video.addEventListener('error', reset);
    reduce.addEventListener('change', load);
    load();
  }

  /* ---------- managed Kubernetes cluster estimator (BYOC vs Codewire metal, 5–100 nodes) ---------- */
  const clusterForm = $('[data-cluster-estimator]');
  if (clusterForm) {
    const modes = {
      byoc: {
        base: Number(clusterForm.dataset.byocBase || '4000'),
        t1: Number(clusterForm.dataset.byocT1 || '600'),
        t2: Number(clusterForm.dataset.byocT2 || '400'),
        from: clusterForm.dataset.byocFrom || 'From $7,000 / month',
      },
      metal: {
        base: Number(clusterForm.dataset.metalBase || '4000'),
        t1: Number(clusterForm.dataset.metalT1 || '3000'),
        t2: Number(clusterForm.dataset.metalT2 || '2600'),
        from: clusterForm.dataset.metalFrom || 'From $19,000 / month',
      },
    };
    let mode = 'byoc';
    const tier1Cap = Number(clusterForm.dataset.tier1Cap || '10');
    const nodeInput = $('[data-cluster-input="nodes"]', clusterForm);
    const minNodes = Number(nodeInput.min || '5');
    const maxNodes = Number(nodeInput.max || '100');
    const nodeOutput = $('[data-cluster-value="nodes"]', clusterForm);
    const totalEl = $('[data-cluster-cost="total"]', clusterForm);
    const cpEl = $('[data-cluster-cost="control-plane"]', clusterForm);
    const t1El = $('[data-cluster-cost="tier1"]', clusterForm);
    const t2El = $('[data-cluster-cost="tier2"]', clusterForm);
    const t1RateEl = $('[data-cluster-rate="tier1"]', clusterForm);
    const t2RateEl = $('[data-cluster-rate="tier2"]', clusterForm);
    const t1Label = $('[data-cluster-label="tier1"]', clusterForm);
    const t2Label = $('[data-cluster-label="tier2"]', clusterForm);
    const summaryEl = $('[data-cluster-summary]', clusterForm);
    const fromPriceEl = $('[data-cluster-from-price]');
    const modeBtns = $$('[data-cluster-mode]', clusterForm);
    const presets = $$('[data-cluster-preset]', clusterForm);
    const t1Base = (t1Label?.textContent || 'Nodes 1–10').replace(/\s*\(\d+\)\s*$/, '');
    const t2Base = (t2Label?.textContent || 'Nodes 11–100').replace(/\s*\(\d+\)\s*$/, '');
    $$('[data-cluster-controls]', clusterForm).forEach((el) => { el.hidden = false; });

    const dollars = (v) => '$' + Math.round(v).toLocaleString('en-US');
    const renderCluster = () => {
      const m = modes[mode] || modes.byoc;
      const nodes = Math.max(minNodes, Math.min(maxNodes, Number(nodeInput.value) || 5));
      const t1 = Math.min(nodes, tier1Cap);
      const t2 = Math.max(0, nodes - tier1Cap);
      const t1Cost = t1 * m.t1;
      const t2Cost = t2 * m.t2;
      const total = m.base + t1Cost + t2Cost;
      const label = `${nodes} nodes`;
      nodeOutput.textContent = label;
      nodeInput.setAttribute('aria-valuetext', label);
      totalEl.textContent = dollars(total);
      cpEl.textContent = dollars(m.base);
      t1El.textContent = dollars(t1Cost);
      t2El.textContent = dollars(t2Cost);
      if (t1RateEl) t1RateEl.textContent = `${dollars(m.t1)} / node / mo`;
      if (t2RateEl) t2RateEl.textContent = `${dollars(m.t2)} / node / mo`;
      if (t1Label) t1Label.textContent = `${t1Base} (${t1})`;
      if (t2Label) t2Label.textContent = `${t2Base} (${t2})`;
      if (fromPriceEl) fromPriceEl.textContent = m.from;
      summaryEl.textContent = `${label} · ${dollars(total / nodes)}/node effective · ${dollars(total * 12)}/yr`;
      presets.forEach((b) => b.setAttribute('aria-pressed', String(Number(b.dataset.clusterPreset) === nodes)));
      modeBtns.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.clusterMode === mode)));
    };
    modeBtns.forEach((b) => b.addEventListener('click', () => { mode = b.dataset.clusterMode || 'byoc'; renderCluster(); }));
    presets.forEach((b) => b.addEventListener('click', () => { nodeInput.value = b.dataset.clusterPreset; renderCluster(); }));
    nodeInput.addEventListener('input', renderCluster);
    renderCluster();
  }
})();
