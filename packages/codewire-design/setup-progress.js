// Live setup stages on the Sandbox page (Program #2238, A5c). A native
// EventSource reads the page's own setup-progress events; the server resumes
// a reconnect after the last event through Last-Event-ID. Every value shown
// is set as text, never as markup. The terminal stays gated by the separate
// readiness status, which alone decides when New terminal is enabled.
//
// A starting Sandbox shows the same list (#3772): one running "Starting the
// Sandbox" row until project setup begins, then the setup stages. A restart,
// whose setup finished on an earlier run, shows only that row and follows no
// stream, so an earlier run is never replayed.
//
// A Sandbox whose setup failed keeps the list hidden under its failure banner
// (#4767). It holds the failed run's steps, and once a Retry's setup runs it
// follows that run, which resumes at the failed step: the steps before it
// stay done and the failed one runs again.
(() => {
  "use strict";
  const mountedSetup = new WeakMap();

  function ensureSetupSection(scope = document) {
    const existing = scope.querySelector("[data-setup-progress]");
    if (existing instanceof HTMLElement) return existing;
    const root = scope.querySelector("[data-terminal-readiness]");
    const notice = root?.querySelector("[data-sandbox-notice]");
    if (!(root instanceof HTMLElement) || !(notice instanceof HTMLElement)) return null;
    const envId = root.dataset.terminalEnvironmentId || "";
    const orgSlug = root.dataset.terminalOrgSlug || "";
    if (!envId || !orgSlug) return null;
    const sec = document.createElement("section");
    sec.className = "cw-setup-progress";
    sec.setAttribute("aria-labelledby", "setup-progress-title");
    sec.hidden = true;
    sec.dataset.setupProgress = "";
    sec.dataset.setupStarting = "";
    if (root.dataset.terminalConfidential === "true") sec.dataset.setupConfidential = "";
    sec.dataset.setupEnvironmentId = envId;
    sec.dataset.setupOrgSlug = orgSlug;
    const h2 = document.createElement("h2");
    h2.id = "setup-progress-title";
    h2.textContent = "Starting your Sandbox";
    const sr = document.createElement("p");
    sr.className = "cw-sr-only";
    sr.setAttribute("role", "status");
    sr.dataset.setupAnnounce = "";
    sr.textContent = "Waiting for setup progress…";
    const statusP = document.createElement("p");
    statusP.className = "cw-setup-progress-status";
    statusP.setAttribute("role", "status");
    statusP.dataset.setupStatus = "";
    const failP = document.createElement("p");
    failP.className = "cw-alert cw-alert--error";
    failP.setAttribute("role", "alert");
    failP.dataset.setupFailure = "";
    failP.hidden = true;
    const win = document.createElement("div");
    win.className = "cw-setup-window";
    win.dataset.setupWindow = "";
    win.hidden = true;
    const ol = document.createElement("ol");
    ol.className = "cw-setup-stages";
    ol.dataset.setupStages = "";
    win.append(ol);
    const prog = document.createElement("div");
    prog.className = "cw-setup-bar";
    prog.setAttribute("role", "progressbar");
    prog.setAttribute("aria-labelledby", "setup-progress-title");
    prog.setAttribute("aria-valuemin", "0");
    prog.setAttribute("aria-valuemax", "100");
    prog.setAttribute("aria-valuenow", "0");
    prog.dataset.setupBar = "";
    prog.hidden = true;
    prog.append(document.createElement("span"));
    sec.append(h2, sr, statusP, failP, win, prog);
    const actions = notice.querySelector(".cw-sandbox-notice-actions");
    if (actions) notice.insertBefore(sec, actions);
    else notice.append(sec);
    return sec;
  }

  function mountWorkspace(scope = document) {
    const key = scope instanceof Element ? scope : document.documentElement;
    if (mountedSetup.has(key)) return mountedSetup.get(key);
    const scopeEnvId = scope.querySelector?.("[data-terminal-readiness]")?.dataset.terminalEnvironmentId
      || (scope instanceof HTMLElement ? scope.dataset.sandboxEnvironmentId : "")
      || "";
    let bootedHandle = null;
    const lazyController = new AbortController();
    const section = scope.querySelector("[data-setup-progress]");
    if (section instanceof HTMLElement) {
      bootedHandle = boot(section, { activate: false, waking: false });
    } else {
      // Pages loaded while running omit setup markup at SSR; mount lazily on
      // in-place Start/Wake (#7010).
      document.addEventListener("codewire:setup-start", (event) => {
        if (bootedHandle) return;
        if (scopeEnvId && event.detail?.environmentId && event.detail.environmentId !== scopeEnvId) return;
        const created = ensureSetupSection(scope);
        if (created instanceof HTMLElement) {
          bootedHandle = boot(created, { activate: true, waking: event.detail?.waking === true });
        }
      }, { signal: lazyController.signal });
    }
    const handle = {
      dispose() {
        lazyController.abort();
        bootedHandle?.dispose();
        bootedHandle = null;
        mountedSetup.delete(key);
      },
    };
    mountedSetup.set(key, handle);
    return handle;
  }

  globalThis.CodewireSetupProgress = { mount: mountWorkspace };

  const initialWorkspaces = document.querySelectorAll(".cw-workspace");
  if (initialWorkspaces.length) {
    initialWorkspaces.forEach((ws) => mountWorkspace(ws));
  } else {
    mountWorkspace(document);
  }

  function boot(section, initial) {
  if (typeof EventSource !== "function") return null;
  const disposeController = new AbortController();
  const { signal: mountSignal } = disposeController;
  const environmentId = section.dataset.setupEnvironmentId || "";
  const slug = section.dataset.setupOrgSlug || "";
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(environmentId)
    || !/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug) || slug.length > 64) return;
  const list = section.querySelector("[data-setup-stages]");
  const status = section.querySelector("[data-setup-status]");
  const announce = section.querySelector("[data-setup-announce]");
  const failure = section.querySelector("[data-setup-failure]");
  const view = section.querySelector("[data-setup-window]");
  const bar = section.querySelector("[data-setup-bar]");
  if (!(list instanceof HTMLOListElement) || !(status instanceof HTMLElement)) return;
  const MAX_STAGES = 64;
  const MAX_REPOSITORIES = 64;
  // The project-setup phases the list shows, named by the page (#3772). The
  // dashboard's setup_progress tests hold this list to the phases
  // orchestration's setup worker emits. Every
  // other row in the stream (start, lifecycle and checkpoint marks) is part of
  // "Starting the Sandbox" until the creation stages name them, so a phase not
  // listed here never becomes a step.
  const SETUP_PHASES = new Map([
    ["health_check", "Checking sidecar readiness"],
    ["configure_environment", "Configuring environment"],
    ["git_clone", "Cloning repositories"],
    ["install", "Running install command"],
    ["startup_script", "Running startup script"],
    ["register_ports", "Registering ports"],
  ]);
  // Live confidential SEV-SNP startup sub-steps emitted during VM create and
  // restart (#76, #2321). The dashboard's setup_progress tests hold this list
  // to CONFIDENTIAL_BOOT_PHASES in orchestration's confidential_progress.rs.
  const BOOT_PHASES = new Map([
    ["confidential_capacity", "Checking confidential node capacity"],
    ["confidential_storage_provision", "Provisioning encrypted disk & attestation policy"],
    ["confidential_vm_boot", "Booting AMD SEV-SNP VM"],
    ["confidential_attestation", "Attesting hardware with Trustee KBS"],
    ["confidential_storage_unlock", "Unlocking encrypted workspace disk"],
    ["confidential_storage_format", "Formatting encrypted workspace disk"],
    ["confidential_image_verify", "Verifying workspace rootfs"],
    ["confidential_daemon_start", "Starting workspace daemon"],
  ]);
  const BOOT_STAGE_PARENT = new Map([
    ["confidential_capacity", "volume"],
    ["confidential_storage_provision", "volume"],
    ["confidential_vm_boot", "vm"],
    ["confidential_attestation", "vm"],
    ["confidential_storage_unlock", "vm"],
    ["confidential_storage_format", "vm"],
    ["confidential_image_verify", "vm"],
    ["confidential_daemon_start", "vm"],
  ]);
  const STARTING = "Starting the Sandbox";
  const WAKING = "Restoring memory and processes";
  const SETUP_GROUP = "Setting up your project";
  // Closed cold-start reason tokens emitted by orchestration when a create
  // misses the warm pool, mapped to calm, plain-text explanations.
  const COLD_REASON_COPY = new Map([
    ["no_ready_sandbox", "Cold start — no pre-warmed sandbox available for this size, provisioning a fresh VM"],
    ["image_not_warm", "Cold start — custom images build and boot on demand"],
    ["source_snapshot", "Cold start — restoring disk from snapshot"],
    ["confidential_tier", "Cold start — confidential sandboxes boot a fresh isolated VM"],
    ["warm_pool_disabled", "Cold start — provisioning a fresh VM"],
  ]);
  const COLD_DEFAULT_COPY = "Cold start — provisioning a fresh VM";
  // Real, ordered creation stages shown when a create misses the warm pool.
  // Weights reflect measured Dev/Prod cold-create shares (volume ~45%, host ~10%,
  // VM & daemon boot ~30%, SSH/network binding ~15%) for honest bar progress.
  const COLD_STAGES = [
    { key: "volume", label: "Creating workspace volume", weight: 0.45, typicalMs: 5_000 },
    { key: "host", label: "Placing on a host", weight: 0.10, typicalMs: 1_000 },
    { key: "vm", label: "Booting VM & workspace daemon", weight: 0.30, typicalMs: 3_500 },
    { key: "access", label: "Securing SSH & network access", weight: 0.15, typicalMs: 1_200 },
  ];
  const COLD_START_PHASES = new Set([
    "create_claim",
    "wait_for_ready",
    "workspace_bind",
    "access_ready",
    "daemon_ready",
    "mark_running",
    "pod_created",
    "pod_volume_provisioned",
    "pod_volume_bound",
    "pod_scheduled",
    "pod_initialized",
    "pod_sandbox_ready",
    "pod_workspace_started",
    "pod_dind_started",
    "pod_running",
    "pod_containers_ready",
  ]);
  const VALID_START_PATHS = new Set(["warm", "cold", "resume"]);
  // The running step sits on the third of the window's five rows.
  const RUNNING_ROW = 2;
  // Until the stages' measured medians reach the page, the bar estimates:
  // it moves toward a typical start and fills only when setup completes.
  const TYPICAL_MS = 45_000;
  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)");
  const token = (value, max) => typeof value === "string" && value.length > 0 && value.length <= max && /^[a-z0-9_]+$/.test(value);
  const count = (value, max) => Number.isSafeInteger(value) && value >= 0 && value <= max;
  const words = (value) => value.replace(/_/g, " ");
  const sentence = (value) => words(value).replace(/^./, (first) => first.toUpperCase());
  const seconds = (milliseconds) => milliseconds < 10_000 ? `${(milliseconds / 1000).toFixed(1)} s` : `${Math.round(milliseconds / 1000)} s`;
  const stages = new Map();
  const coldStages = new Map();
  const bootSteps = new Map();
  let isColdStart = false;
  let coldReason = null;
  let confidentialBootOnly = false;
  let maxBarFraction = 0;
  let ended = false;
  let source = null;
  let timer = null;
  let firstSeen = null;
  let done = false;
  let startRow = null;
  const confidential = section.hasAttribute("data-setup-confidential");
  let starting = section.hasAttribute("data-setup-starting");
  let waking = section.hasAttribute("data-setup-waking");
  const retrying = section.hasAttribute("data-setup-retry");
  const heading = section.querySelector("[data-setup-heading]") || section.querySelector("h2");
  // The time a Retry returned with is for this page alone: a reload shows the
  // Sandbox as it is then.
  const address = new URL(window.location.href);
  if (address.searchParams.has("setup_retry")) {
    address.searchParams.delete("setup_retry");
    window.history.replaceState(window.history.state, "", `${address.pathname}${address.search}${address.hash}`);
  }
  let resumed = false;
  // A Retry's page shows the failed run first, then follows the Retry once
  // both its rows are in and the Sandbox reports the Retry (#4767).
  let failedRunIn = false;
  let retryReported = false;
  // The running step is announced to screen readers only: the list shows it.
  // Failures and stream trouble stay in the visible status line.
  const say = (text) => { if (announce instanceof HTMLElement) announce.textContent = text; };

  if (view instanceof HTMLElement) view.hidden = false;
  if (bar instanceof HTMLElement) bar.hidden = false;

  function valid(event) {
    return event && typeof event === "object" && !Array.isArray(event)
      && token(event.phase, 64) && token(event.status, 32) && typeof event.label === "string" && event.label.length <= 300
      && ["repoIndex", "repoCount"].every((key) => event[key] === undefined || (count(event[key], 1000) && event[key] >= 1))
      && (event.stage === undefined || token(event.stage, 40))
      && (event.percent === undefined || count(event.percent, 100))
      && (event.durationMs === undefined || count(event.durationMs, 86_400_000))
      && (event.startPath === undefined || VALID_START_PATHS.has(event.startPath))
      && (event.coldReason === undefined || token(event.coldReason, 40))
      && (event.createdAt === undefined || (typeof event.createdAt === "string" && Number.isFinite(Date.parse(event.createdAt))));
  }

  function mark() {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "cw-setup-mark");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const shape = (tag, className, attributes) => {
      const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
      node.setAttribute("class", className);
      for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
      svg.append(node);
    };
    const circle = { cx: "12", cy: "12", r: "10" };
    shape("circle", "cw-setup-mark-ring", circle);
    shape("circle", "cw-setup-mark-arc", { ...circle, pathLength: "1" });
    shape("circle", "cw-setup-mark-done", { ...circle, pathLength: "1" });
    shape("path", "cw-setup-mark-check", { d: "M7.5 12.5l3 3 6-6.5", pathLength: "1" });
    shape("path", "cw-setup-mark-cross", { d: "M9 9l6 6m0-6l-6 6" });
    shape("path", "cw-setup-mark-warning", { d: "M12 7v6m0 3.5v.5" });
    return svg;
  }

  function row(labelNode) {
    const container = document.createElement("div");
    container.className = "cw-setup-row";
    const detail = document.createElement("span");
    detail.className = "cw-setup-stage-detail";
    container.append(labelNode, detail);
    return { container, detail };
  }

  function item(text) {
    const node = document.createElement("li");
    node.className = "cw-setup-stage";
    const label = document.createElement("span");
    label.className = "cw-setup-stage-label";
    label.textContent = text;
    const { container, detail } = row(label);
    container.prepend(mark());
    node.append(container);
    list.append(node);
    // `local` is this browser's clock, so a live time never shows the
    // server's clock skew.
    return { item: node, label, detail, local: Date.now(), started: null, repositories: new Map(), nested: null };
  }

  function stageFor(event) {
    let stage = stages.get(event.phase);
    if (stage) return stage;
    if (stages.size >= MAX_STAGES) return null;
    if ((startRow || coldStages.size > 0) && !list.querySelector(".cw-setup-group")) {
      const group = document.createElement("li");
      group.className = "cw-setup-group";
      group.textContent = SETUP_GROUP;
      list.append(group);
    }
    stage = item(SETUP_PHASES.get(event.phase) ?? sentence(event.phase));
    stages.set(event.phase, stage);
    return stage;
  }

  function repositoryFor(stage, index, total) {
    let repository = stage.repositories.get(index);
    if (repository) return repository;
    if (stage.repositories.size >= MAX_REPOSITORIES) return null;
    if (!stage.nested) {
      stage.nested = document.createElement("ol");
      stage.nested.className = "cw-setup-repositories";
      stage.item.append(stage.nested);
    }
    const node = document.createElement("li");
    node.className = "cw-setup-stage";
    node.dataset.state = "running";
    // The row's own text names its progress bar.
    const id = `setup-repository-${index}`;
    const label = document.createElement("span");
    label.className = "cw-setup-stage-label";
    label.id = id;
    label.textContent = total > 1 ? `Repository ${index} of ${total}` : "Repository";
    const progress = document.createElement("progress");
    progress.setAttribute("aria-labelledby", id);
    progress.max = 100;
    const { container, detail } = row(label);
    container.insertBefore(progress, detail);
    node.append(container);
    stage.nested.append(node);
    repository = { item: node, progress, detail };
    stage.repositories.set(index, repository);
    return repository;
  }

  function elapsed(stage, event) {
    if (event.durationMs !== undefined) return seconds(event.durationMs);
    const end = Date.parse(event.createdAt || "");
    if (stage.started !== null && Number.isFinite(end) && end >= stage.started) return seconds(end - stage.started);
    return seconds(Math.max(0, Date.now() - stage.local));
  }

  function settleRepositories(stage, state) {
    for (const repository of stage.repositories.values()) {
      if (repository.item.dataset.state !== "running") continue;
      repository.item.dataset.state = state;
      if (state === "completed") {
        repository.progress.value = 100;
        repository.progress.textContent = "100%";
        repository.detail.textContent = "Done";
      }
    }
  }

  function attachBootStep(parent, node) {
    if (!parent) return;
    if (!parent.nested) {
      parent.nested = document.createElement("ol");
      parent.nested.className = "cw-setup-repositories";
      parent.item.append(parent.nested);
    }
    parent.nested.append(node);
  }

  function bootStepParent(phase) {
    if (isColdStart) {
      const coldKey = BOOT_STAGE_PARENT.get(phase);
      if (coldKey === "vm") {
        settleColdStagesUpTo("host", undefined);
        activateColdStage("vm");
      }
      return coldStages.get(coldKey) ?? coldStages.get("vm") ?? startRow;
    }
    return startRow;
  }

  function bootStepFor(phase) {
    const existing = bootSteps.get(phase);
    if (existing) return existing;
    const labelText = BOOT_PHASES.get(phase);
    if (!labelText) return null;
    const parent = bootStepParent(phase);
    if (!parent) return null;
    const node = document.createElement("li");
    node.className = "cw-setup-stage";
    const label = document.createElement("span");
    label.className = "cw-setup-stage-label";
    label.textContent = labelText;
    const { container, detail } = row(label);
    node.append(container);
    attachBootStep(parent, node);
    const step = { item: node, label, detail, local: Date.now(), started: null };
    bootSteps.set(phase, step);
    return step;
  }

  function settleBootSteps(parentKey) {
    for (const [phase, step] of bootSteps.entries()) {
      if (parentKey && BOOT_STAGE_PARENT.get(phase) !== parentKey) continue;
      if (step.item.dataset.state !== "running") continue;
      step.item.dataset.state = "completed";
      step.detail.textContent = seconds(Math.max(0, Date.now() - step.local));
    }
  }

  function handleBootEvent(event) {
    if (retrying || resumed || !starting) return;
    if (confidentialBootOnly) {
      const sinceMs = Date.parse(section.dataset.setupSince || "");
      const eventAt = Date.parse(event.createdAt || "");
      if (Number.isFinite(sinceMs) && Number.isFinite(eventAt) && eventAt < sinceMs - 15_000) return;
    }
    const step = bootStepFor(event.phase);
    if (!step) return;
    if (step.started === null) {
      const at = Date.parse(event.createdAt || "");
      if (Number.isFinite(at)) step.started = event.durationMs !== undefined ? at - event.durationMs : at;
    }
    if (event.status === "started" || event.status === "progress") {
      if (step.item.dataset.state !== "completed") {
        step.item.dataset.state = "running";
        say(`${step.label.textContent}…`);
      }
    } else if (event.status === "completed" || event.status === "warning") {
      step.item.dataset.state = event.status;
      step.detail.textContent = elapsed(step, event);
    }
    progress();
    follow();
  }

  // Hold the running step on its row, clamped so the list starts at the top
  // and ends with its last step on the window's bottom row.
  function follow() {
    if (!(view instanceof HTMLElement)) return;
    const all = [startRow, ...bootSteps.values(), ...coldStages.values(), ...stages.values()].filter(Boolean);
    const target = [...bootSteps.values()].find((step) => step.item.dataset.state === "running")
      ?? all.find((stage) => stage.item.dataset.state === "running")
      ?? all.at(-1);
    if (!target) return;
    const line = target.item.querySelector(".cw-setup-row");
    const height = line instanceof HTMLElement ? line.offsetHeight : 0;
    const last = list.lastElementChild;
    const bottom = last instanceof HTMLElement ? last.offsetTop + last.offsetHeight - list.offsetTop - view.clientHeight : 0;
    const top = Math.max(0, Math.min(target.item.offsetTop - list.offsetTop - RUNNING_ROW * height, bottom));
    view.toggleAttribute("data-scrolled", top > 0);
    if (Math.abs(view.scrollTop - top) > 1) view.scrollTo({ top, behavior: reducedMotion?.matches ? "auto" : "smooth" });
  }

  function coldProgressFraction() {
    let total = 0;
    for (const def of COLD_STAGES) {
      const row = coldStages.get(def.key);
      if (!row) continue;
      if (row.item.dataset.state === "completed") {
        total += def.weight;
      } else if (row.item.dataset.state === "running") {
        const spent = Math.max(0, Date.now() - row.local);
        total += def.weight * 0.85 * (1 - Math.exp(-spent / def.typicalMs));
      }
    }
    return Math.min(0.95, total);
  }

  function progress() {
    if (!(bar instanceof HTMLElement) || (timer === null && !done)) return;
    let fraction;
    if (done) {
      fraction = 1;
    } else if (isColdStart && stages.size === 0 && coldStages.size > 0) {
      fraction = coldProgressFraction();
    } else {
      fraction = firstSeen === null ? 0 : Math.min(0.95, 1 - Math.exp(-(Date.now() - firstSeen) / TYPICAL_MS));
    }
    if (!done) {
      fraction = Math.max(maxBarFraction, fraction);
      maxBarFraction = fraction;
    }
    const fill = bar.firstElementChild;
    if (fill instanceof HTMLElement) fill.style.transform = `scaleX(${fraction.toFixed(4)})`;
    bar.setAttribute("aria-valuenow", String(Math.round(fraction * 100)));
  }

  // A running step's time counts up on this browser's clock.
  // The page's clock: it redraws elapsed times and fetches nothing.
  function startClock() {
    if (timer === null) timer = setInterval(tick, 500);
  }

  function tick() {
    for (const stage of [startRow, ...coldStages.values(), ...bootSteps.values(), ...stages.values()]) {
      if (stage?.item.dataset.state === "running") stage.detail.textContent = seconds(Math.max(0, Date.now() - stage.local));
    }
    progress();
  }

  function enterColdStart(reason) {
    // Cold-start VM stages belong only to an active initial start, never to
    // project-setup retries or a sandbox that is already running.
    if (retrying || resumed || !starting) return;
    if (reason && !coldReason) coldReason = reason;
    if (status instanceof HTMLElement && !ended && (status.textContent === "" || status.textContent === COLD_DEFAULT_COPY || [...COLD_REASON_COPY.values()].includes(status.textContent))) {
      status.textContent = (coldReason && COLD_REASON_COPY.get(coldReason)) || COLD_DEFAULT_COPY;
    }
    if (isColdStart) return;
    isColdStart = true;
    const inheritedLocal = startRow?.local ?? firstSeen ?? Date.now();
    if (startRow) {
      startRow.item.remove();
      startRow = null;
    }
    const firstChild = list.firstChild;
    for (let i = 0; i < COLD_STAGES.length; i += 1) {
      const def = COLD_STAGES[i];
      const stage = item(def.label);
      if (firstChild) list.insertBefore(stage.item, firstChild);
      if (i === 0) {
        stage.local = inheritedLocal;
        stage.item.dataset.state = "running";
        say(`${def.label}…`);
      }
      coldStages.set(def.key, stage);
    }
    for (const [phase, step] of bootSteps.entries()) {
      attachBootStep(coldStages.get(BOOT_STAGE_PARENT.get(phase)) ?? coldStages.get("vm"), step.item);
    }
    progress();
    follow();
  }

  function completeColdStage(key, durationMs) {
    const stage = coldStages.get(key);
    if (!stage || stage.item.dataset.state === "completed") return;
    const wasRunning = stage.item.dataset.state === "running";
    stage.item.dataset.state = "completed";
    settleBootSteps(key);
    if (durationMs !== undefined) {
      stage.detail.textContent = seconds(durationMs);
    } else if (wasRunning || stage.detail.textContent) {
      stage.detail.textContent = seconds(Math.max(0, Date.now() - stage.local));
    }
  }

  function activateColdStage(key) {
    const stage = coldStages.get(key);
    if (!stage || stage.item.dataset.state === "completed" || stage.item.dataset.state === "running") return;
    stage.local = Date.now();
    stage.item.dataset.state = "running";
    say(`${stage.label.textContent}…`);
  }

  function settleColdStagesUpTo(targetKey, durationMs) {
    for (const def of COLD_STAGES) {
      if (def.key === targetKey) {
        completeColdStage(def.key, durationMs);
        break;
      }
      completeColdStage(def.key, undefined);
    }
  }

  function handleColdEvent(event) {
    if (retrying || resumed || !starting) return;
    if (event.startPath === "cold") {
      enterColdStart(event.coldReason);
    }
    if (!isColdStart) return;
    if (event.status === "failed" && (event.phase === "create_claim" || event.phase === "wait_for_ready" || event.phase === "access_ready")) {
      const active = [...coldStages.values()].find((s) => s.item.dataset.state === "running") ?? coldStages.get("volume");
      if (active) {
        active.item.dataset.state = "failed";
        active.detail.textContent = "Failed";
      }
      status.textContent = "Sandbox startup stopped.";
      halt();
      if (failure instanceof HTMLElement && event.label) {
        failure.textContent = event.label;
        failure.hidden = false;
      }
      return;
    }
    if (event.phase === "wait_for_ready" && event.status === "progress") {
      if (event.stage === "pod_scheduled") {
        settleColdStagesUpTo("volume", event.durationMs);
        activateColdStage("host");
      } else if (event.stage === "booting_vm") {
        settleColdStagesUpTo("host", event.durationMs);
        activateColdStage("vm");
      }
    } else if (event.phase === "pod_volume_bound" && event.status === "completed") {
      settleColdStagesUpTo("volume", event.durationMs);
      activateColdStage("host");
    } else if (event.phase === "pod_scheduled" && event.status === "completed") {
      settleColdStagesUpTo("host", event.durationMs);
      activateColdStage("vm");
    } else if (
      (event.phase === "wait_for_ready" && event.status === "completed")
      || (event.phase === "pod_containers_ready" && event.status === "completed")
      || (event.phase === "workspace_bind" && event.status === "completed")
      || (event.phase === "access_ready" && event.status === "started")
    ) {
      settleColdStagesUpTo("vm", event.phase === "pod_containers_ready" ? event.durationMs : undefined);
      activateColdStage("access");
    } else if (
      (event.phase === "access_ready" && event.status === "completed")
      || (event.phase === "mark_running" && event.status === "completed")
      || (event.phase === "daemon_ready" && event.status === "completed")
    ) {
      settleColdStagesUpTo("access", event.phase === "access_ready" ? event.durationMs : undefined);
    }
    progress();
    follow();
  }

  function settleStart() {
    settleBootSteps(null);
    if (startRow && startRow.item.dataset.state === "running") {
      startRow.item.dataset.state = "completed";
      startRow.detail.textContent = seconds(Math.max(0, Date.now() - startRow.local));
    }
    if (isColdStart) {
      settleColdStagesUpTo("access", undefined);
    }
  }

  function show(event) {
    if (BOOT_PHASES.has(event.phase)) {
      handleBootEvent(event);
      return;
    }
    if (confidentialBootOnly) return;
    if (event.phase === "complete") {
      if (event.status === "completed" || event.status === "warning") {
        done = true;
        settleStart();
        for (const stage of stages.values()) {
          if (stage.item.dataset.state !== "running") continue;
          stage.item.dataset.state = "completed";
          stage.detail.textContent = elapsed(stage, event);
        }
        say("Setup complete. The terminal opens when the Sandbox reports it is ready.");
        document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: environmentId } }));
      }
      progress();
      follow();
      return;
    }
    if (COLD_START_PHASES.has(event.phase)) {
      handleColdEvent(event);
      return;
    }
    if (!SETUP_PHASES.has(event.phase)) return;
    settleStart();
    const stage = stageFor(event);
    if (!stage) return;
    if (stage.started === null) {
      const at = Date.parse(event.createdAt || "");
      if (Number.isFinite(at)) stage.started = event.durationMs !== undefined ? at - event.durationMs : at;
    }
    if (event.repoIndex !== undefined) {
      const repository = repositoryFor(stage, event.repoIndex, event.repoCount ?? event.repoIndex);
      if (!repository) return;
      if (event.status === "progress") {
        if (event.percent !== undefined) {
          repository.progress.value = event.percent;
          repository.progress.textContent = `${event.percent}%`;
        }
        repository.detail.textContent = [event.stage && sentence(event.stage), event.percent !== undefined && `${event.percent}%`]
          .filter(Boolean).join(" ");
      } else if (event.status === "completed") {
        repository.item.dataset.state = "completed";
        repository.progress.value = 100;
        repository.progress.textContent = "100%";
        repository.detail.textContent = "Done";
      } else if (event.status === "failed") {
        repository.item.dataset.state = "failed";
        repository.detail.textContent = "Failed";
      }
      if (!stage.item.dataset.state) stage.item.dataset.state = "running";
      follow();
      return;
    }
    switch (event.status) {
      case "started":
      case "progress":
        stage.item.dataset.state = "running";
        say(`${stage.label.textContent}…`);
        break;
      case "completed":
      case "warning": {
        stage.item.dataset.state = event.status;
        settleRepositories(stage, "completed");
        const time = elapsed(stage, event);
        stage.detail.textContent = event.status === "warning" ? [time, event.label].filter(Boolean).join(" · ") : time;
        break;
      }
      case "failed": {
        stage.item.dataset.state = "failed";
        settleRepositories(stage, "failed");
        stage.detail.textContent = "Failed";
        status.textContent = "Setup stopped.";
        halt();
        if (failure instanceof HTMLElement) {
          failure.textContent = `${stage.label.textContent} failed${event.label && event.label !== stage.label.textContent ? `: ${event.label}` : "."}`;
          failure.hidden = false;
        }
        break;
      }
      default:
        stage.detail.textContent = sentence(event.status);
    }
    progress();
    follow();
  }

  // Times and the bar stop where they are: after a failure, nothing runs.
  function halt() {
    if (timer !== null) clearInterval(timer);
    timer = null;
  }

  function finish() {
    ended = true;
    source?.close();
    halt();
  }

  function followStream() {
    if (source || ended) return;
    // A starting page, and a Retry, ask only for the run after the page
    // rendered (or the Retry was asked for), never one that ended before it.
    // A Retry's page first asks for the failed run, the one that ended
    // before.
    const since = section.dataset.setupSince || "";
    const bound = since ? `&since=${encodeURIComponent(since)}` : "";
    const run = starting || resumed ? `?run=next${bound}` : retrying && since ? `?run=before${bound}` : "";
    source = new EventSource(`/${encodeURIComponent(slug)}/${environmentId}/_events/setup-progress${run}`);
    source.addEventListener("stage", (message) => {
      let event;
      try { event = JSON.parse(message.data); } catch { return; }
      if (valid(event)) show(event);
    });
    source.addEventListener("end", () => {
      source?.close();
      // The failed run's steps are in; a Retry follows the next run.
      if (retrying && !resumed) {
        source = null;
        failedRunIn = true;
        if (retryReported) resume();
      } else if (resumed) {
        // The Retry's run has all its rows: the next status may end the list.
        source = null;
      }
    });
    // This account already follows as many live logs as orchestration allows.
    source.addEventListener("busy", () => {
      finish();
      status.textContent = "Too many live setup views are open for this account. Close one, then reload this page to follow setup here.";
    });
    source.addEventListener("error", () => {
      // An open source retries by itself and resumes. A closed one was refused.
      if (!ended && source?.readyState === EventSource.CLOSED) {
        halt();
        status.textContent = "Live setup progress is unavailable. Sandbox status below still updates.";
      }
    });
  }

  function resume() {
    resumed = true;
    const heading = section.querySelector("h2");
    if (heading) heading.textContent = "Retrying setup";
    if (failure instanceof HTMLElement) failure.hidden = true;
    status.textContent = "";
    for (const stage of [...coldStages.values(), ...stages.values()]) {
      if (stage.item.dataset.state === "completed") stage.item.dataset.instant = "";
    }
    source?.close();
    source = null;
    firstSeen = Date.now();
    startClock();
    followStream();
  }

  function activateStart(isWaking) {
    ended = false;
    done = false;
    starting = true;
    waking = isWaking === true;
    source?.close();
    source = null;
    stages.clear();
    coldStages.clear();
    bootSteps.clear();
    isColdStart = false;
    coldReason = null;
    confidentialBootOnly = false;
    maxBarFraction = 0;
    list.replaceChildren();
    if (failure instanceof HTMLElement) { failure.hidden = true; failure.textContent = ""; }
    status.textContent = "";
    if (heading) heading.textContent = waking ? "Waking your Sandbox" : "Starting your Sandbox";
    section.dataset.setupSince = new Date().toISOString();
    firstSeen = Date.now();
    startClock();
    const label = waking ? WAKING : STARTING;
    startRow = item(label);
    startRow.item.dataset.state = "running";
    say(`${label}…`);
    follow();
  }

  if (initial.activate) {
    activateStart(initial.waking);
  } else if (!section.hidden || retrying) {
    firstSeen = Date.now();
    startClock();
    if (starting) {
      const label = waking ? WAKING : STARTING;
      if (heading) heading.textContent = waking ? "Waking your Sandbox" : "Starting your Sandbox";
      startRow = item(label);
      startRow.item.dataset.state = "running";
      say(`${label}…`);
      follow();
    } else {
      followStream();
    }
  }

  document.addEventListener("codewire:setup-start", (event) => {
    if (event.detail?.environmentId !== environmentId) return;
    activateStart(event.detail?.waking === true);
  }, { signal: mountSignal });

  document.addEventListener("codewire:sandbox-status", (message) => {
    const detail = message.detail;
    if (detail?.environmentId !== environmentId) return;
    if (detail.waking === true && !waking && !section.hidden) {
      waking = true;
      if (heading) heading.textContent = "Waking your Sandbox";
      if (startRow && startRow.item.dataset.state === "running") {
        startRow.label.textContent = WAKING;
      }
    }
    if ((detail.starting === true || detail.waking === true) && (ended || (!startRow && !isColdStart)) && !section.hidden && !retrying) {
      activateStart(detail.waking === true);
      return;
    }
    if (ended) return;
    // A Retry's setup owns the Sandbox, or already completed: follow its run
    // under a new heading.
    if (retrying && !resumed && (detail.setupRunning === true || detail.setupComplete === true)) {
      retryReported = true;
      if (failedRunIn) resume();
      return;
    }
    // A start whose setup already completed or failed on an earlier run is a
    // restart: it runs no setup and follows no stream (#4767), except a
    // confidential Sandbox which streams its live VM/attestation boot steps in
    // boot-only mode without replaying earlier setup rows (#76, #2321).
    if (starting && !source) {
      if (detail.setupComplete !== true && detail.setupFailed !== true) {
        followStream();
      } else if (confidential && !waking) {
        confidentialBootOnly = true;
        followStream();
      }
    }
    if (detail.running === true) settleStart();
    // A failed setup leaves the Sandbox usable: the failure becomes a banner
    // over its terminals, and the list stops here (#4767).
    if (!retrying && detail.running === true && detail.setupFailed === true) {
      finish();
      section.hidden = true;
      return;
    }
    if (detail.running !== true || detail.setupComplete !== true || failure?.hidden === false) return;
    // A quick Retry is complete before its run's rows arrive: its open
    // stream's end, not the status, ends the list (#4767). A refused stream
    // ends nothing, so the status does.
    if (resumed && source && source.readyState !== EventSource.CLOSED) return;
    done = true;
    progress();
    finish();
    section.hidden = true;
  }, { signal: mountSignal });
  // Readiness may have reported before this script arrived.
  document.dispatchEvent(new CustomEvent("codewire:sandbox-status-request", { detail: { environmentId } }));
  return {
    dispose() {
      disposeController.abort();
      finish();
    },
  };
  }
})();
