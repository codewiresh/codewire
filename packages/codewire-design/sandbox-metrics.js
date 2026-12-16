(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const WINDOWS = ["15m", "1h", "6h"];
  const WINDOW_LABELS = { "15m": "-15m", "1h": "-1h", "6h": "-6h" };
  const WARN_THRESHOLD = 80;
  const DANGER_THRESHOLD = 92;

  function toneForPercent(pct) {
    if (pct >= DANGER_THRESHOLD) return "danger";
    if (pct >= WARN_THRESHOLD) return "warning";
    return "normal";
  }

  function formatGiB(bytes) {
    const gib = bytes / (1024 * 1024 * 1024);
    if (gib >= 10) return gib.toFixed(1);
    return gib.toFixed(gib < 1 ? 2 : 1);
  }

  function formatGiBPair(usedBytes, totalBytes) {
    const totalGib = totalBytes / (1024 * 1024 * 1024);
    const totalLabel = Number.isInteger(totalGib) ? String(totalGib) : totalGib.toFixed(1);
    return `${formatGiB(usedBytes)}/${totalLabel} GiB`;
  }

  function formatRate(bytesPerSec) {
    if (!Number.isFinite(bytesPerSec) || bytesPerSec < 0) return "0 B/s";
    if (bytesPerSec < 1024) return `${Math.round(bytesPerSec)} B/s`;
    const kb = bytesPerSec / 1024;
    if (kb < 1024) return `${kb >= 100 ? Math.round(kb) : kb.toFixed(1)} KB/s`;
    const mb = kb / 1024;
    if (mb < 1024) return `${mb >= 100 ? Math.round(mb) : mb.toFixed(1)} MB/s`;
    return `${(mb / 1024).toFixed(2)} GB/s`;
  }

  function formatRateCompact(bytesPerSec) {
    if (!Number.isFinite(bytesPerSec) || bytesPerSec < 0) return "0B/s";
    if (bytesPerSec < 1024) return `${Math.round(bytesPerSec)}B/s`;
    const kb = bytesPerSec / 1024;
    if (kb < 1024) return `${kb >= 10 ? Math.round(kb) : kb.toFixed(1)}K/s`;
    const mb = kb / 1024;
    return `${mb >= 10 ? Math.round(mb) : mb.toFixed(1)}M/s`;
  }

  function formatClock(epochMs) {
    const date = new Date(epochMs);
    const pad = (value) => String(value).padStart(2, "0");
    return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) {
      node.setAttribute(key, String(value));
    }
    return node;
  }

  function clamp(value, min, max) {
    return Math.max(min, Math.min(max, value));
  }

  function seriesPath(points, width, height, padTop, padBottom) {
    if (points.length === 0) return { line: "", area: "", coords: [] };
    const plotHeight = Math.max(1, height - padTop - padBottom);
    const baseline = height - padBottom;
    const step = points.length > 1 ? width / (points.length - 1) : 0;
    const coords = points.map((ratio, index) => {
      const x = points.length > 1 ? index * step : width;
      const y = baseline - clamp(ratio, 0, 1) * plotHeight;
      return [Number(x.toFixed(2)), Number(y.toFixed(2))];
    });
    const line = coords
      .map(([x, y], index) => `${index === 0 ? "M" : "L"}${x} ${y}`)
      .join(" ");
    const first = coords[0];
    const last = coords[coords.length - 1];
    const area = `${line} L${last[0]} ${baseline} L${first[0]} ${baseline} Z`;
    return { line, area, coords };
  }

  function metricValueRatio(sample, metric, netPeak) {
    if (metric === "cpu") return clamp(sample.cpuPct / 100, 0, 1);
    if (metric === "memory") {
      return sample.memTotalBytes > 0 ? clamp(sample.memUsedBytes / sample.memTotalBytes, 0, 1) : 0;
    }
    if (metric === "disk") {
      return sample.diskTotalBytes > 0 ? clamp(sample.diskUsedBytes / sample.diskTotalBytes, 0, 1) : 0;
    }
    if (metric === "network-rx") return netPeak > 0 ? clamp(sample.netRxBps / netPeak, 0, 1) : 0;
    if (metric === "network-tx") return netPeak > 0 ? clamp(sample.netTxBps / netPeak, 0, 1) : 0;
    return 0;
  }

  function formatMetricHeadline(sample, metric) {
    if (metric === "cpu") return `${Math.round(sample.cpuPct)}%`;
    if (metric === "memory") return formatGiBPair(sample.memUsedBytes, sample.memTotalBytes);
    if (metric === "disk") return formatGiBPair(sample.diskUsedBytes, sample.diskTotalBytes);
    if (metric === "network") {
      return `↓${formatRateCompact(sample.netRxBps)} ↑${formatRateCompact(sample.netTxBps)}`;
    }
    return "—";
  }

  function formatMetricSummaryStats(samples, metric) {
    if (!samples.length) return "";
    if (metric === "cpu") {
      const values = samples.map((s) => s.cpuPct);
      const avg = values.reduce((a, b) => a + b, 0) / values.length;
      const peak = Math.max(...values);
      return `avg ${Math.round(avg)}% · peak ${Math.round(peak)}%`;
    }
    if (metric === "memory") {
      const peakBytes = Math.max(...samples.map((s) => s.memUsedBytes));
      const total = samples[samples.length - 1].memTotalBytes;
      const peakPct = total > 0 ? Math.round((peakBytes / total) * 100) : 0;
      return `peak ${formatGiB(peakBytes)} GiB (${peakPct}%)`;
    }
    if (metric === "disk") {
      const first = samples[0].diskUsedBytes;
      const last = samples[samples.length - 1].diskUsedBytes;
      const deltaMb = Math.round((last - first) / (1024 * 1024));
      const sign = deltaMb > 0 ? "+" : "";
      const pct = samples[samples.length - 1].diskTotalBytes > 0
        ? Math.round((last / samples[samples.length - 1].diskTotalBytes) * 100)
        : 0;
      return `${pct}% used · ${sign}${deltaMb} MiB`;
    }
    if (metric === "network") {
      const peakRx = Math.max(...samples.map((s) => s.netRxBps));
      const peakTx = Math.max(...samples.map((s) => s.netTxBps));
      return `peak ↓${formatRate(peakRx)} · ↑${formatRate(peakTx)}`;
    }
    return "";
  }

  function metricTone(sample, metric) {
    if (metric === "cpu") return toneForPercent(sample.cpuPct);
    if (metric === "memory") {
      const pct = sample.memTotalBytes > 0 ? (sample.memUsedBytes / sample.memTotalBytes) * 100 : 0;
      return toneForPercent(pct);
    }
    if (metric === "disk") {
      const pct = sample.diskTotalBytes > 0 ? (sample.diskUsedBytes / sample.diskTotalBytes) * 100 : 0;
      return toneForPercent(pct);
    }
    return "normal";
  }

  const mountedMetrics = new WeakMap();

  function createController(root) {
    if (root && mountedMetrics.has(root)) return mountedMetrics.get(root);
    const workspace = root?.closest?.(".cw-workspace") || document;
    const disposeController = new AbortController();
    const { signal: mountSignal } = disposeController;
    let disposed = false;
    let workspaceActive = !(workspace instanceof HTMLElement && workspace.hidden);
    let activeWindow = "15m";
    let paused = root.dataset.terminalSuspended === "true";
    let running = root.dataset.terminalRunning === "true";
    let unsupported = false;
    let datasets = { "15m": [], "1h": [], "6h": [] };
    let limits = { cpuMillicores: 1000, memBytes: 0, diskBytes: 0 };
    let scrubIndex = null;
    let scrubMetric = null;
    let source = null;

    const streamEnabled = root.dataset.metricsStream === "true";
    const envId = root.dataset.terminalEnvironmentId || "";
    const orgSlug = root.dataset.terminalOrgSlug || "";

    function latestSample() {
      const list = datasets[activeWindow]?.length
        ? datasets[activeWindow]
        : datasets["15m"] || [];
      return list.length ? list[list.length - 1] : null;
    }

    function setMetricsChromeVisible(visible) {
      workspace.querySelectorAll("[data-metrics-title-section], [data-metrics-title-sep], [data-metrics-summary-row], [data-metrics-menu-open]").forEach((el) => {
        el.hidden = !visible;
      });
    }

    function normalizeWireSample(raw) {
      if (!raw || typeof raw !== "object") return null;
      const t = Number(raw.t);
      const cpuMillicores = Number(raw.cpuMillicores);
      const memUsedBytes = Number(raw.memUsedBytes);
      const memTotalBytes = Number(raw.memTotalBytes) || limits.memBytes;
      const diskUsedBytes = Number(raw.diskUsedBytes);
      const diskTotalBytes = Number(raw.diskTotalBytes) || limits.diskBytes;
      const netRxBps = Number(raw.netRxBps);
      const netTxBps = Number(raw.netTxBps);
      if (![t, cpuMillicores, memUsedBytes, memTotalBytes, diskUsedBytes, diskTotalBytes, netRxBps, netTxBps].every(Number.isFinite)) {
        return null;
      }
      const denom = limits.cpuMillicores > 0 ? limits.cpuMillicores : 1000;
      const cpuPct = clamp((cpuMillicores / denom) * 100, 0, 100);
      return {
        t,
        cpuPct,
        memUsedBytes,
        memTotalBytes,
        diskUsedBytes,
        diskTotalBytes,
        netRxBps,
        netTxBps,
      };
    }

    function closeStream() {
      if (source) {
        source.close();
        source = null;
      }
    }

    function openStream() {
      if (!streamEnabled || typeof window.EventSource !== "function") return;
      if (!running || paused || unsupported || document.visibilityState !== "visible") {
        closeStream();
        return;
      }
      if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(orgSlug) || !/^[0-9a-f-]{36}$/.test(envId)) return;
      closeStream();
      const url = `/${encodeURIComponent(orgSlug)}/${envId}/_events/metrics?window=${encodeURIComponent(activeWindow)}`;
      const es = new EventSource(url);
      source = es;

      es.addEventListener("snapshot", (event) => {
        if (source !== es) return;
        let data;
        try { data = JSON.parse(event.data || "{}"); } catch { return; }
        if (!data || !Array.isArray(data.samples)) return;
        if (Number.isFinite(data.cpuLimitMillicores) && data.cpuLimitMillicores > 0) {
          limits.cpuMillicores = data.cpuLimitMillicores;
        }
        if (Number.isFinite(data.memLimitBytes) && data.memLimitBytes > 0) {
          limits.memBytes = data.memLimitBytes;
        }
        if (Number.isFinite(data.diskLimitBytes) && data.diskLimitBytes > 0) {
          limits.diskBytes = data.diskLimitBytes;
        }
        const win = WINDOWS.includes(data.window) ? data.window : activeWindow;
        const normalized = data.samples.map(normalizeWireSample).filter(Boolean);
        datasets[win] = normalized;
        scrubIndex = null;
        scrubMetric = null;
        renderAll();
      });

      es.addEventListener("sample", (event) => {
        if (source !== es || paused) return;
        let raw;
        try { raw = JSON.parse(event.data || "{}"); } catch { return; }
        const sample = normalizeWireSample(raw);
        if (!sample) return;
        const list = datasets[activeWindow] || (datasets[activeWindow] = []);
        list.push(sample);
        if (list.length > 450) list.shift();
        renderAll();
      });

      es.addEventListener("status", (event) => {
        if (source !== es) return;
        let data;
        try { data = JSON.parse(event.data || "{}"); } catch { return; }
        closeStream();
        if (data.state === "paused") {
          paused = true;
          renderAll();
        } else if (data.state === "unsupported") {
          unsupported = true;
          renderAll();
        } else if (data.state === "stopped") {
          running = false;
          renderAll();
        }
      });

      es.addEventListener("error", () => {
        if (source !== es) return;
        if (es.readyState === EventSource.CLOSED) {
          closeStream();
        }
      });
    }

    function updateFooterAndDetails() {
      const sample = latestSample();
      const hasData = Boolean(sample) && !unsupported;
      const showMetrics = hasData && (running || paused);
      setMetricsChromeVisible(showMetrics);

      const strips = workspace.querySelectorAll("[data-metrics-strip]");
      const pausedLabels = workspace.querySelectorAll("[data-metrics-paused]");
      const summaries = workspace.querySelectorAll("[data-metrics-summary]");

      strips.forEach((strip) => {
        strip.hidden = paused || !hasData || !running;
        if (strip.hidden) return;

        const cpuPct = Math.round(clamp(sample.cpuPct, 0, 100));
        const memPct = sample.memTotalBytes > 0
          ? Math.round(clamp((sample.memUsedBytes / sample.memTotalBytes) * 100, 0, 100))
          : 0;
        const diskPct = sample.diskTotalBytes > 0
          ? Math.round(clamp((sample.diskUsedBytes / sample.diskTotalBytes) * 100, 0, 100))
          : 0;

        const setMetric = (name, pct, fullText, compactText) => {
          const item = strip.querySelector(`[data-metric-item="${name}"]`);
          if (!item) return;
          item.dataset.tone = toneForPercent(pct);
          const meter = item.querySelector("progress");
          if (meter) meter.value = pct;
          const full = item.querySelector("[data-metric-full]");
          if (full) full.textContent = fullText;
          const compact = item.querySelector("[data-metric-compact]");
          if (compact) compact.textContent = compactText;
        };

        setMetric("cpu", cpuPct, `${cpuPct}%`, `${cpuPct}%`);
        setMetric("memory", memPct, formatGiBPair(sample.memUsedBytes, sample.memTotalBytes), `${memPct}%`);
        setMetric("disk", diskPct, formatGiBPair(sample.diskUsedBytes, sample.diskTotalBytes), `${diskPct}%`);

        const netFull = strip.querySelector('[data-metric-item="network"] [data-metric-full]');
        if (netFull) {
          netFull.textContent = `↓${formatRateCompact(sample.netRxBps)} ↑${formatRateCompact(sample.netTxBps)}`;
        }
      });

      pausedLabels.forEach((node) => {
        node.hidden = !paused || unsupported;
      });

      summaries.forEach((node) => {
        if (paused) {
          node.textContent = "Paused (suspended)";
        } else if (!sample) {
          node.textContent = "Unavailable";
        } else {
          node.textContent = `${Math.round(sample.cpuPct)}% CPU · ${formatGiBPair(sample.memUsedBytes, sample.memTotalBytes)} · ${formatGiBPair(sample.diskUsedBytes, sample.diskTotalBytes)}`;
        }
      });
    }

    function renderCard(card, samples, netPeak) {
      const metric = card.dataset.metricCard;
      const svg = card.querySelector("svg[data-metric-chart]");
      const valueEl = card.querySelector("[data-metric-card-value]");
      const startEl = card.querySelector("[data-metric-card-start]");
      const endEl = card.querySelector("[data-metric-card-end]");
      const statsEl = card.querySelector("[data-metric-card-stats]");
      if (!svg || !samples.length) return;

      const idx = scrubIndex !== null && scrubIndex < samples.length
        ? scrubIndex
        : samples.length - 1;
      const activeSample = samples[idx];

      card.dataset.tone = metricTone(activeSample, metric);
      if (valueEl) valueEl.textContent = formatMetricHeadline(activeSample, metric);
      if (startEl) startEl.textContent = WINDOW_LABELS[activeWindow] || "-15m";
      if (endEl) {
        endEl.textContent = scrubIndex !== null ? formatClock(activeSample.t) : (paused ? "paused" : "now");
      }
      if (statsEl) statsEl.textContent = formatMetricSummaryStats(samples, metric);

      const rect = svg.getBoundingClientRect();
      const width = Math.max(140, Math.round(rect.width || 180));
      const height = Math.max(44, Math.round(rect.height || 52));
      const padTop = 4;
      const padBottom = 4;
      svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
      svg.setAttribute("preserveAspectRatio", "none");

      const children = [];
      const baselineY = height - padBottom;
      const midY = Number((padTop + (baselineY - padTop) / 2).toFixed(2));
      const topY = padTop;
      children.push(svgEl("line", { x1: 0, y1: topY, x2: width, y2: topY, class: "cw-metric-chart-grid" }));
      children.push(svgEl("line", { x1: 0, y1: midY, x2: width, y2: midY, class: "cw-metric-chart-grid" }));
      children.push(svgEl("line", { x1: 0, y1: baselineY, x2: width, y2: baselineY, class: "cw-metric-chart-baseline", "data-metric-chart-baseline": "true" }));

      if (metric === "network") {
        const rxPoints = samples.map((s) => metricValueRatio(s, "network-rx", netPeak));
        const txPoints = samples.map((s) => metricValueRatio(s, "network-tx", netPeak));
        const rx = seriesPath(rxPoints, width, height, padTop, padBottom);
        const tx = seriesPath(txPoints, width, height, padTop, padBottom);
        children.push(svgEl("path", { d: rx.area, class: "cw-metric-chart-area--rx" }));
        children.push(svgEl("path", { d: tx.area, class: "cw-metric-chart-area--tx" }));
        children.push(svgEl("path", { d: rx.line, class: "cw-metric-chart-line--rx" }));
        children.push(svgEl("path", { d: tx.line, class: "cw-metric-chart-line--tx" }));

        if (scrubIndex !== null && rx.coords[idx] && tx.coords[idx]) {
          const [cx, cyRx] = rx.coords[idx];
          const [, cyTx] = tx.coords[idx];
          children.push(svgEl("line", { x1: cx, y1: 0, x2: cx, y2: height, class: "cw-metric-chart-cursor" }));
          children.push(svgEl("circle", { cx, cy: cyRx, r: 3, class: "cw-metric-chart-dot--rx" }));
          children.push(svgEl("circle", { cx, cy: cyTx, r: 3, class: "cw-metric-chart-dot--tx" }));
        }
      } else {
        const points = samples.map((s) => metricValueRatio(s, metric, netPeak));
        const shape = seriesPath(points, width, height, padTop, padBottom);
        children.push(svgEl("path", { d: shape.area, class: "cw-metric-chart-area" }));
        children.push(svgEl("path", { d: shape.line, class: "cw-metric-chart-line" }));

        if (scrubIndex !== null && shape.coords[idx]) {
          const [cx, cy] = shape.coords[idx];
          children.push(svgEl("line", { x1: cx, y1: 0, x2: cx, y2: height, class: "cw-metric-chart-cursor" }));
          children.push(svgEl("circle", { cx, cy, r: 3, class: "cw-metric-chart-dot" }));
        }
      }

      svg.replaceChildren(...children);
    }

    function renderViews() {
      const samples = datasets[activeWindow] || [];
      const netPeak = Math.max(
        1024 * 64,
        ...samples.map((s) => Math.max(s.netRxBps, s.netTxBps))
      ) * 1.15;

      workspace.querySelectorAll("[data-metrics-view]").forEach((view) => {
        view.querySelectorAll("[data-metrics-range]").forEach((btn) => {
          btn.setAttribute("aria-pressed", btn.dataset.metricsRange === activeWindow ? "true" : "false");
        });
        const statusEl = view.querySelector("[data-metrics-view-status]");
        if (statusEl) {
          const latest = samples[scrubIndex ?? samples.length - 1];
          const clock = latest ? formatClock(latest.t) : "—";
          if (statusEl.dataset.metricsStatusCompact === "true") {
            statusEl.textContent = paused ? `Paused · ${clock}` : clock;
          } else {
            statusEl.textContent = paused
              ? "Paused while suspended · showing last captured samples"
              : scrubMetric
                ? `Inspecting ${clock}`
                : `Live · ${clock}`;
          }
        }
        view.querySelectorAll("[data-metric-card]").forEach((card) => {
          renderCard(card, samples, netPeak);
        });
      });
      const floatWin = workspace.querySelector("[data-metrics-float]");
      if (floatWin) floatWin.dataset.paused = paused ? "true" : "false";
    }

    function renderAll() {
      updateFooterAndDetails();
      renderViews();
    }

    // Floating non-modal usage window: opens docked bottom-right, drags cleanly
    // within the Sandbox viewport, resizes from top-left or bottom-right, and
    // redraws all 4 SVG charts fluidly via ResizeObserver.
    const floatWin = root.querySelector("[data-metrics-float]");
    const floatBar = floatWin?.querySelector("[data-metrics-float-bar]");
    let floatResizeRaf = 0;

    function floatBounds() {
      const parent = floatWin?.offsetParent;
      if (!(parent instanceof HTMLElement)) return null;
      const parentRect = parent.getBoundingClientRect();
      const tabBar = root.querySelector(".cw-terminal-tabs-bar");
      const statusBar = root.querySelector(".cw-workspace-statusbar");
      const pad = 8;
      const minTop = (tabBar ? tabBar.getBoundingClientRect().height : 0) + pad;
      const maxBottom = parentRect.height - (statusBar ? statusBar.getBoundingClientRect().height : 0) - pad;
      return {
        parentRect,
        minLeft: pad,
        maxRight: parentRect.width - pad,
        minTop,
        maxBottom: Math.max(minTop + 180, maxBottom),
        minWidth: Math.min(320, Math.max(220, parentRect.width - pad * 2)),
        minHeight: 216,
        maxWidth: Math.min(768, parentRect.width - pad * 2),
      };
    }

    function clampFloatToViewport() {
      if (!floatWin || floatWin.hidden || !floatWin.style.left) return;
      const b = floatBounds();
      if (!b) return;
      const rect = floatWin.getBoundingClientRect();
      const width = clamp(rect.width, b.minWidth, b.maxWidth);
      const height = clamp(rect.height, b.minHeight, Math.max(b.minHeight, b.maxBottom - b.minTop));
      const curLeft = rect.left - b.parentRect.left;
      const curTop = rect.top - b.parentRect.top;
      const left = clamp(curLeft, b.minLeft, Math.max(b.minLeft, b.maxRight - width));
      const top = clamp(curTop, b.minTop, Math.max(b.minTop, b.maxBottom - height));
      floatWin.style.width = `${Math.round(width)}px`;
      floatWin.style.height = `${Math.round(height)}px`;
      floatWin.style.left = `${Math.round(left)}px`;
      floatWin.style.top = `${Math.round(top)}px`;
    }

    function resetFloatPosition() {
      if (!floatWin) return;
      floatWin.style.left = "";
      floatWin.style.top = "";
      floatWin.style.right = "";
      floatWin.style.bottom = "";
      floatWin.style.width = "";
      floatWin.style.height = "";
      window.requestAnimationFrame(renderViews);
    }

    function syncFloatInfo() {
      const slot = floatWin?.querySelector("[data-metrics-float-info]");
      if (!slot) return;
      const details = workspace.querySelector("#sandbox-details-card > .cw-workspace-details, [data-cw-stashed-id='sandbox-details-card'] > .cw-workspace-details");
      if (details) {
        const clone = details.cloneNode(true);
        clone.querySelectorAll("[data-sandbox-resources], [data-sandbox-mesh-network], [data-sandbox-latency], [data-sandbox-network-policy]").forEach((el) => {
          if (el.hasAttribute("data-sandbox-resources")) el.closest("div")?.setAttribute("data-info-wide", "");
          el.removeAttribute("data-sandbox-resources");
          el.removeAttribute("data-sandbox-mesh-network");
          el.removeAttribute("data-sandbox-latency");
          el.removeAttribute("data-sandbox-network-policy");
        });
        slot.replaceChildren(clone);
        slot.hidden = false;
      } else {
        slot.replaceChildren();
        slot.hidden = true;
      }
    }

    function openFloat() {
      if (!floatWin) return;
      workspace.querySelectorAll("[data-field-help-popover]:popover-open").forEach((pop) => {
        if (typeof pop.hidePopover === "function") pop.hidePopover();
      });
      syncFloatInfo();
      floatWin.hidden = false;
      clampFloatToViewport();
      window.requestAnimationFrame(renderViews);
    }

    function closeFloat() {
      if (!floatWin || floatWin.hidden) return;
      floatWin.hidden = true;
    }

    if (floatWin) {
      if (typeof ResizeObserver === "function") {
        const ro = new ResizeObserver(() => {
          if (floatWin.hidden || floatResizeRaf) return;
          floatResizeRaf = window.requestAnimationFrame(() => {
            floatResizeRaf = 0;
            renderViews();
          });
        });
        ro.observe(floatWin);
      }

      if (floatBar) {
        floatBar.addEventListener("dblclick", (event) => {
          if (event.target instanceof Element && event.target.closest("button")) return;
          resetFloatPosition();
        });

        floatBar.addEventListener("pointerdown", (event) => {
          if (event.button !== 0) return;
          if (event.target instanceof Element && event.target.closest("button")) return;
          const b = floatBounds();
          if (!b) return;
          const winRect = floatWin.getBoundingClientRect();
          const startX = event.clientX;
          const startY = event.clientY;
          const startLeft = winRect.left - b.parentRect.left;
          const startTop = winRect.top - b.parentRect.top;
          const width = winRect.width;
          const height = winRect.height;

          floatWin.style.right = "auto";
          floatWin.style.bottom = "auto";
          floatWin.style.left = `${Math.round(startLeft)}px`;
          floatWin.style.top = `${Math.round(startTop)}px`;
          floatWin.style.width = `${Math.round(width)}px`;
          floatWin.style.height = `${Math.round(height)}px`;
          floatWin.dataset.dragging = "true";
          floatBar.setPointerCapture(event.pointerId);

          const onMove = (moveEvent) => {
            const nextLeft = clamp(
              startLeft + (moveEvent.clientX - startX),
              b.minLeft,
              Math.max(b.minLeft, b.maxRight - width)
            );
            const nextTop = clamp(
              startTop + (moveEvent.clientY - startY),
              b.minTop,
              Math.max(b.minTop, b.maxBottom - height)
            );
            floatWin.style.left = `${Math.round(nextLeft)}px`;
            floatWin.style.top = `${Math.round(nextTop)}px`;
          };

          const onEnd = () => {
            delete floatWin.dataset.dragging;
            floatBar.removeEventListener("pointermove", onMove);
            floatBar.removeEventListener("pointerup", onEnd);
            floatBar.removeEventListener("pointercancel", onEnd);
          };

          floatBar.addEventListener("pointermove", onMove);
          floatBar.addEventListener("pointerup", onEnd);
          floatBar.addEventListener("pointercancel", onEnd);
        });
      }

      floatWin.querySelectorAll("[data-metrics-float-resize]").forEach((handle) => {
        handle.addEventListener("pointerdown", (event) => {
          if (event.button !== 0) return;
          event.stopPropagation();
          const corner = handle.dataset.metricsFloatResize;
          const b = floatBounds();
          if (!b) return;
          const winRect = floatWin.getBoundingClientRect();
          const startX = event.clientX;
          const startY = event.clientY;
          const startLeft = winRect.left - b.parentRect.left;
          const startTop = winRect.top - b.parentRect.top;
          const startWidth = winRect.width;
          const startHeight = winRect.height;
          const anchorRight = startLeft + startWidth;
          const anchorBottom = startTop + startHeight;

          floatWin.style.right = "auto";
          floatWin.style.bottom = "auto";
          floatWin.style.left = `${Math.round(startLeft)}px`;
          floatWin.style.top = `${Math.round(startTop)}px`;
          floatWin.style.width = `${Math.round(startWidth)}px`;
          floatWin.style.height = `${Math.round(startHeight)}px`;
          floatWin.dataset.dragging = "true";
          handle.setPointerCapture(event.pointerId);

          const onMove = (moveEvent) => {
            const dx = moveEvent.clientX - startX;
            const dy = moveEvent.clientY - startY;
            if (corner === "nw") {
              const maxW = Math.min(b.maxWidth, anchorRight - b.minLeft);
              const maxH = anchorBottom - b.minTop;
              const nextW = clamp(startWidth - dx, b.minWidth, Math.max(b.minWidth, maxW));
              const nextH = clamp(startHeight - dy, b.minHeight, Math.max(b.minHeight, maxH));
              floatWin.style.width = `${Math.round(nextW)}px`;
              floatWin.style.height = `${Math.round(nextH)}px`;
              floatWin.style.left = `${Math.round(anchorRight - nextW)}px`;
              floatWin.style.top = `${Math.round(anchorBottom - nextH)}px`;
            } else {
              const maxW = Math.min(b.maxWidth, b.maxRight - startLeft);
              const maxH = b.maxBottom - startTop;
              const nextW = clamp(startWidth + dx, b.minWidth, Math.max(b.minWidth, maxW));
              const nextH = clamp(startHeight + dy, b.minHeight, Math.max(b.minHeight, maxH));
              floatWin.style.width = `${Math.round(nextW)}px`;
              floatWin.style.height = `${Math.round(nextH)}px`;
            }
          };

          const onEnd = () => {
            delete floatWin.dataset.dragging;
            handle.removeEventListener("pointermove", onMove);
            handle.removeEventListener("pointerup", onEnd);
            handle.removeEventListener("pointercancel", onEnd);
          };

          handle.addEventListener("pointermove", onMove);
          handle.addEventListener("pointerup", onEnd);
          handle.addEventListener("pointercancel", onEnd);
        });
      });

      floatWin.addEventListener("keydown", (event) => {
        if (event.key === "Escape") closeFloat();
      });
    }

    document.addEventListener("click", (event) => {
      if (!(event.target instanceof Element) || (workspace !== document && !workspace.contains(event.target))) return;
      const openBtn = event.target.closest("[data-metrics-float-open]");
      if (openBtn) {
        openFloat();
        return;
      }
      const closeBtn = event.target.closest("[data-metrics-float-close]");
      if (closeBtn) {
        closeFloat();
        return;
      }
      const rangeBtn = event.target.closest("[data-metrics-range]");
      if (rangeBtn && WINDOWS.includes(rangeBtn.dataset.metricsRange || "")) {
        activeWindow = rangeBtn.dataset.metricsRange;
        scrubIndex = null;
        scrubMetric = null;
        renderViews();
        if (streamEnabled && workspaceActive) openStream();
      }
    }, { signal: mountSignal });

    if (streamEnabled) {
      document.addEventListener("codewire:sandbox-status", (event) => {
        const detail = event.detail;
        if (!detail || detail.environmentId !== envId) return;
        const nextRunning = detail.running === true;
        const nextPaused = detail.suspended === true;
        const changed = nextRunning !== running || nextPaused !== paused;
        running = nextRunning;
        paused = nextPaused;
        if (nextPaused || !nextRunning || !workspaceActive) {
          closeStream();
          renderAll();
        } else if (changed || !source) {
          unsupported = false;
          renderAll();
          openStream();
        }
      }, { signal: mountSignal });

      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible" && workspaceActive) openStream();
        else closeStream();
      }, { signal: mountSignal });

      window.addEventListener("pagehide", closeStream, { signal: mountSignal });
      window.addEventListener("pageshow", (event) => {
        if (event.persisted && workspaceActive) openStream();
      }, { signal: mountSignal });

      renderAll();
      if (workspaceActive) openStream();
    }

    document.addEventListener("pointermove", (event) => {
      if (!(event.target instanceof Element) || (workspace !== document && !workspace.contains(event.target))) return;
      const svg = event.target.closest("svg[data-metric-chart]");
      if (!svg) return;
      const samples = datasets[activeWindow] || [];
      if (samples.length < 2) return;
      const rect = svg.getBoundingClientRect();
      if (rect.width <= 0) return;
      const ratio = clamp((event.clientX - rect.left) / rect.width, 0, 1);
      const nextIndex = Math.round(ratio * (samples.length - 1));
      const card = svg.closest("[data-metric-card]");
      const nextMetric = card?.dataset.metricCard || null;
      if (nextIndex !== scrubIndex || nextMetric !== scrubMetric) {
        scrubIndex = nextIndex;
        scrubMetric = nextMetric;
        renderViews();
      }
    }, { signal: mountSignal });

    document.addEventListener("pointerleave", (event) => {
      if (!(event.target instanceof Element) || (workspace !== document && !workspace.contains(event.target))) return;
      if (event.target.matches("svg[data-metric-chart]") && scrubIndex !== null) {
        scrubIndex = null;
        scrubMetric = null;
        renderViews();
      }
    }, { capture: true, signal: mountSignal });

    // Re-render SVG viewBoxes cleanly when a popover or dialog opens so
    // non-stretched dimensions match the revealed container width.
    document.addEventListener("toggle", (event) => {
      if (event.target instanceof HTMLElement && (workspace === document || workspace.contains(event.target)) && event.target.querySelector("[data-metrics-view]")) {
        window.requestAnimationFrame(renderViews);
      }
    }, { capture: true, signal: mountSignal });

    document.addEventListener("codewire:dialog-open", (event) => {
      if (workspace === document || (event.target instanceof Node && workspace.contains(event.target))) {
        window.requestAnimationFrame(renderViews);
      }
    }, { signal: mountSignal });

    window.addEventListener("resize", () => {
      if (!workspaceActive) return;
      window.requestAnimationFrame(() => {
        if (disposed || !workspaceActive) return;
        clampFloatToViewport();
        renderViews();
      });
    }, { signal: mountSignal });

    const handle = {
      setData(nextDatasets) {
        datasets = nextDatasets;
        scrubIndex = null;
        scrubMetric = null;
        renderAll();
      },
      pushSample(sample) {
        if (paused) return;
        for (const key of WINDOWS) {
          const list = datasets[key];
          if (!list || !list.length) continue;
          list.push(sample);
          if (list.length > 90) list.shift();
        }
        renderAll();
      },
      setPaused(nextPaused) {
        paused = Boolean(nextPaused);
        renderAll();
      },
      setWindow(nextWindow) {
        if (!WINDOWS.includes(nextWindow)) return;
        activeWindow = nextWindow;
        scrubIndex = null;
        renderViews();
      },
      setActive(nextActive) {
        workspaceActive = Boolean(nextActive);
        if (!streamEnabled || disposed) return;
        if (workspaceActive && running && !paused && document.visibilityState === "visible") {
          openStream();
          window.requestAnimationFrame(renderViews);
        } else {
          closeStream();
        }
      },
      dispose() {
        if (disposed) return;
        disposed = true;
        workspaceActive = false;
        closeStream();
        disposeController.abort();
        if (root) mountedMetrics.delete(root);
      },
      render: renderAll,
    };
    if (root) mountedMetrics.set(root, handle);
    return handle;
  }

  globalThis.CodewireSandboxMetrics = { mount: createController };

  const autoRoot = document.querySelector('[data-durable-terminal][data-metrics-stream="true"]');
  if (autoRoot) createController(autoRoot);
})();
