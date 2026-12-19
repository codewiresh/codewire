// Agent Mesh Inbox live SSE morph updates and Orbit gravity canvas (#7478).
// Zero polling: re-fetches only on `codewire:live:mesh_message` or `resync`.
(function () {
  "use strict";

  const reducedMotion = () =>
    Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  function readToken(name, fallback) {
    const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return value || fallback;
  }

  function initOrbit(canvas) {
    if (!canvas || canvas.dataset.orbitBound === "1") return;
    canvas.dataset.orbitBound = "1";
    let payload;
    try {
      payload = JSON.parse(canvas.dataset.orbitData || "{}");
    } catch {
      payload = {};
    }
    const peers = Array.isArray(payload.peers) ? payload.peers : [];
    const links = Array.isArray(payload.links) ? payload.links : [];
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId = 0;
    let phase = 0;
    let hoveredId = null;

    function layout(width, height) {
      const cx = width / 2;
      const cy = height / 2;
      const maxR = Math.max(64, Math.min(cx, cy) - 54);
      const count = Math.max(peers.length, 1);
      return peers.map((peer, idx) => {
        const weight = Math.min(1, (peer.unread || 0) * 0.28 + (peer.attention || 0) * 0.42);
        const radius = maxR * (0.9 - weight * 0.42);
        const baseAngle = (idx / count) * Math.PI * 2 - Math.PI / 2;
        const speed = peer.online ? 0.0022 + weight * 0.0025 : 0;
        const angle = baseAngle + (reducedMotion() ? 0 : phase * speed);
        return {
          ...peer,
          x: cx + Math.cos(angle) * radius,
          y: cy + Math.sin(angle) * radius,
          r: peer.attention > 0 ? 11 : peer.unread > 0 ? 9 : 7,
        };
      });
    }

    function render() {
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.round(rect.width);
      const h = Math.round(rect.height);
      if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
        canvas.width = Math.round(w * dpr);
        canvas.height = Math.round(h * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      const borderSubtle = readToken("--border", "#27272a");
      const fgHeading = readToken("--fg-heading", "#f4f4f5");
      const fgTertiary = readToken("--fg-tertiary", "#8a8a93");
      const accent = readToken("--accent", "#ebe6d6");
      const destructive = readToken("--destructive", "#e06c65");
      const success = readToken("--success", "#6ee79d");

      const cx = w / 2;
      const cy = h / 2;
      const maxR = Math.max(64, Math.min(cx, cy) - 54);

      ctx.save();
      ctx.strokeStyle = borderSubtle;
      ctx.lineWidth = 1;
      for (const ring of [0.46, 0.72, 0.96]) {
        ctx.beginPath();
        ctx.arc(cx, cy, maxR * ring, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.restore();

      const nodes = layout(w, h);
      const byName = new Map();
      for (const n of nodes) {
        byName.set(n.name, n);
        byName.set(n.id, n);
      }

      // Gravity filaments between communicating peers
      for (const link of links) {
        const from = byName.get(link.from);
        const to = byName.get(link.to);
        if (!from || !to || from === to) continue;
        ctx.save();
        ctx.strokeStyle = link.attention ? destructive : accent;
        ctx.globalAlpha = link.attention ? 0.55 : 0.25;
        ctx.lineWidth = link.attention ? 1.5 : 1;
        ctx.beginPath();
        ctx.moveTo(from.x, from.y);
        ctx.quadraticCurveTo(cx, cy, to.x, to.y);
        ctx.stroke();
        ctx.restore();
      }

      // Center gravity anchor
      ctx.save();
      ctx.fillStyle = fgTertiary;
      ctx.globalAlpha = 0.6;
      ctx.beginPath();
      ctx.arc(cx, cy, 3, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();

      // Peer nodes
      ctx.font = '500 12px -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif';
      ctx.textAlign = "center";
      for (const n of nodes) {
        const color = n.attention > 0 ? destructive : n.online ? success : fgTertiary;
        ctx.save();
        if (n.attention > 0 || n.id === hoveredId) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.r + 6, 0, Math.PI * 2);
          ctx.fillStyle = color;
          ctx.globalAlpha = 0.14;
          ctx.fill();
        }
        ctx.globalAlpha = n.online ? 1 : 0.5;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();

        ctx.globalAlpha = 1;
        ctx.fillStyle = n.id === hoveredId ? fgHeading : fgTertiary;
        ctx.fillText(n.name, n.x, n.y + n.r + 15);
        ctx.restore();
      }
    }

    function tick() {
      const stage = canvas.closest("[data-orbit-stage]");
      if (stage && !stage.hidden) {
        phase += 1;
        render();
      }
      if (!reducedMotion()) {
        rafId = window.requestAnimationFrame(tick);
      }
    }

    canvas.addEventListener("pointermove", (ev) => {
      const rect = canvas.getBoundingClientRect();
      const px = ev.clientX - rect.left;
      const py = ev.clientY - rect.top;
      const nodes = layout(rect.width, rect.height);
      const hit = nodes.find((n) => Math.hypot(n.x - px, n.y - py) <= n.r + 8);
      const next = hit ? hit.id : null;
      if (next !== hoveredId) {
        hoveredId = next;
        render();
      }
    });

    canvas.addEventListener("pointerleave", () => {
      if (hoveredId !== null) {
        hoveredId = null;
        render();
      }
    });

    render();
    if (!reducedMotion()) {
      rafId = window.requestAnimationFrame(tick);
    }

    canvas._cwOrbitStop = () => {
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }

  function bindMessagesPage() {
    const page = document.querySelector("[data-messages-page]");
    if (!page) return;

    const toggle = page.querySelector("[data-messages-view-toggle]");
    const feedShell = page.querySelector("[data-messages-feed-shell]");
    const orbitStage = page.querySelector("[data-orbit-stage]");
    const canvas = page.querySelector("[data-orbit-canvas]");

    if (canvas) {
      initOrbit(canvas);
    }

    if (toggle && feedShell && orbitStage && toggle.dataset.bound !== "1") {
      toggle.dataset.bound = "1";
      toggle.addEventListener("click", () => {
        const showingOrbit = toggle.getAttribute("aria-pressed") === "true";
        const nextOrbit = !showingOrbit;
        toggle.setAttribute("aria-pressed", nextOrbit ? "true" : "false");
        feedShell.hidden = nextOrbit;
        orbitStage.hidden = !nextOrbit;
        try {
          const url = new URL(window.location.href);
          if (nextOrbit) url.searchParams.set("view", "orbit");
          else url.searchParams.delete("view");
          window.history.replaceState(null, "", url.toString());
        } catch {
          // Ignore history errors in restricted origins.
        }
      });
    }

    const feedRegion = page.querySelector("[data-mesh-messages-region]");
    if (feedRegion && document.body.dataset.meshMessagesLiveBound !== "1") {
      document.body.dataset.meshMessagesLiveBound = "1";
      const onLive = (event) => {
        const region = document.querySelector("[data-mesh-messages-region]");
        if (!region || !window.htmx) return;
        const orgId = region.dataset.orgId || "";
        const detail = event && event.detail ? event.detail : null;
        if (detail && detail.organization && orgId && detail.organization !== orgId) {
          return;
        }
        window.htmx.trigger(region, "mesh-messages-refresh");
      };
      document.body.addEventListener("codewire:live:mesh_message", onLive);
      document.body.addEventListener("codewire:live:resync", onLive);
    }
  }

  document.addEventListener("DOMContentLoaded", bindMessagesPage);
  document.addEventListener("htmx:afterSwap", bindMessagesPage);
  document.addEventListener("cw:shell:navigated", bindMessagesPage);
  if (document.readyState !== "loading") {
    bindMessagesPage();
  }
})();
