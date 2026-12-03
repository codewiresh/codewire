(() => {
  "use strict";

  const GIB = 1024 * 1024 * 1024;
  const MEM_TOTAL = 4 * GIB;
  const DISK_TOTAL = 20 * GIB;

  function buildSeries(scenario, count, stepMs) {
    const now = Date.now();
    const samples = [];
    for (let i = 0; i < count; i += 1) {
      const ratio = i / Math.max(1, count - 1);
      const t = now - (count - 1 - i) * stepMs;
      const waveA = Math.sin(i * 0.37) * 0.5 + 0.5;
      const waveB = Math.cos(i * 0.19) * 0.5 + 0.5;
      const burst = Math.exp(-Math.pow((ratio - 0.68) * 7.5, 2));
      const earlyBurst = Math.exp(-Math.pow((ratio - 0.24) * 9, 2));

      let cpuPct;
      let memUsedBytes;
      let diskUsedBytes;
      let netRxBps;
      let netTxBps;

      if (scenario === "spike") {
        cpuPct = Math.min(98, 54 + waveA * 18 + burst * 40 + (ratio > 0.82 ? 22 : 0));
        memUsedBytes = Math.min(
          MEM_TOTAL * 0.96,
          (2.4 + ratio * 1.15 + waveB * 0.18 + burst * 0.25) * GIB
        );
        diskUsedBytes = (15.8 + ratio * 1.45) * GIB;
        netRxBps = (1.6 + burst * 14.5 + earlyBurst * 4.2 + waveA * 1.1) * 1024 * 1024;
        netTxBps = (0.45 + burst * 3.8 + waveB * 0.4) * 1024 * 1024;
      } else {
        cpuPct = Math.min(95, 11 + waveA * 14 + burst * 44 + earlyBurst * 22);
        memUsedBytes = (1.35 + ratio * 0.45 + waveB * 0.12 + burst * 0.32) * GIB;
        diskUsedBytes = (6.45 + ratio * 0.48) * GIB;
        netRxBps = (0.12 + earlyBurst * 8.4 + burst * 2.1 + waveA * 0.28) * 1024 * 1024;
        netTxBps = (0.04 + burst * 1.4 + waveB * 0.14) * 1024 * 1024;
      }

      samples.push({
        t,
        cpuPct,
        memUsedBytes,
        memTotalBytes: MEM_TOTAL,
        diskUsedBytes,
        diskTotalBytes: DISK_TOTAL,
        netRxBps,
        netTxBps,
      });
    }
    return samples;
  }

  function buildDatasets(scenario) {
    return {
      "15m": buildSeries(scenario, 60, 15 * 1000),
      "1h": buildSeries(scenario, 60, 60 * 1000),
      "6h": buildSeries(scenario, 72, 5 * 60 * 1000),
    };
  }

  const root = document.querySelector("[data-durable-terminal]");
  if (!root || !globalThis.CodewireSandboxMetrics) return;

  const controller = globalThis.CodewireSandboxMetrics.mount(root);
  let scenario = "normal";
  let stepTick = 0;

  function applyScenario(next) {
    scenario = next;
    const isSuspended = next === "suspended";
    const statusPill = document.querySelector("[data-sandbox-state]");
    if (statusPill) {
      statusPill.textContent = isSuspended ? "suspended" : "running";
      statusPill.dataset.tone = isSuspended ? "warning" : "success";
    }
    controller.setData(buildDatasets(isSuspended ? "normal" : next));
    controller.setPaused(isSuspended);
    document.querySelectorAll("[data-preview-scenario]").forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.previewScenario === next ? "true" : "false");
    });
  }

  applyScenario("normal");

  document.addEventListener("click", (event) => {
    const scenarioBtn = event.target instanceof Element ? event.target.closest("[data-preview-scenario]") : null;
    if (scenarioBtn) {
      applyScenario(scenarioBtn.dataset.previewScenario);
      return;
    }
    const stepBtn = event.target instanceof Element ? event.target.closest("[data-preview-step]") : null;
    if (stepBtn && scenario !== "suspended") {
      stepTick += 1;
      const base = scenario === "spike" ? 84 : 26;
      const cpuPct = Math.max(4, Math.min(97, base + Math.sin(stepTick * 1.1) * 14));
      const memUsedBytes = (scenario === "spike" ? 3.55 : 1.92) * GIB + Math.cos(stepTick * 0.7) * 0.14 * GIB;
      const diskUsedBytes = (scenario === "spike" ? 17.3 : 6.95) * GIB + stepTick * 0.015 * GIB;
      const netRxBps = (0.35 + Math.abs(Math.sin(stepTick * 0.9)) * (scenario === "spike" ? 12 : 3.2)) * 1024 * 1024;
      const netTxBps = (0.12 + Math.abs(Math.cos(stepTick * 1.3)) * (scenario === "spike" ? 3.1 : 0.9)) * 1024 * 1024;
      controller.pushSample({
        t: Date.now(),
        cpuPct,
        memUsedBytes,
        memTotalBytes: MEM_TOTAL,
        diskUsedBytes,
        diskTotalBytes: DISK_TOTAL,
        netRxBps,
        netTxBps,
      });
    }
  });
})();
