// Sandbox journey preview (design only). Plays a Sandbox from Create to a
// ready terminal from the JSON block at the top of the page, with Replay,
// Pause, Next step, speed, and a jump to every other state.
(() => {
  const config = JSON.parse(document.getElementById("journey-config").textContent);
  const $ = (selector) => document.querySelector(selector);
  const notice = $("[data-sandbox-notice]");
  const noticeText = $("[data-sandbox-notice-text]");
  const action = $("[data-journey-action]");
  const actionLabel = $("[data-journey-action-label]") || action;
  const progress = $("[data-setup-progress]");
  const heading = $("[data-journey-heading]");
  const status = $("[data-setup-status]");
  const failure = $("[data-setup-failure]");
  const list = $("[data-setup-stages]");
  const stepWindow = $("[data-journey-window]");
  const progressBar = $("[data-journey-progress]");
  const setProgress = (fraction) => {
    const clamped = Math.min(1, Math.max(0, fraction));
    progressBar.firstElementChild.style.transform = `scaleX(${clamped.toFixed(4)})`;
    progressBar.setAttribute("aria-valuenow", String(Math.round(clamped * 100)));
  };
  // The running step sits on the third of the window's five rows.
  const RUNNING_ROW = 2;
  const follow = (index) => {
    const item = items[Math.min(index, items.length - 1)]?.item;
    if (!item) return;
    const row = item.offsetHeight;
    const lastRow = list.lastElementChild;
    const bottom = lastRow.offsetTop + lastRow.offsetHeight - list.offsetTop - stepWindow.clientHeight;
    const top = Math.min(Math.max(0, item.offsetTop - list.offsetTop - RUNNING_ROW * row), bottom);
    stepWindow.toggleAttribute("data-scrolled", top > 0);
    if (Math.abs(stepWindow.scrollTop - top) > 1) stepWindow.scrollTo({ top, behavior: "smooth" });
  };
  const terminal = $("[data-journey-terminal]");
  const workspace = $(".cw-durable-terminal");
  const headerActions = $("[data-sandbox-actions]");
  const deletedPanel = $("[data-sandbox-deleted]");
  const deletionProgress = $("[data-deletion-progress]");
  const deletionProgressLabel = $("[data-deletion-progress-label]");
  const deletionProgressMeta = $("[data-deletion-progress-meta]");
  const deletionComplete = $("[data-deletion-complete]");
  const deletionTitle = $("[data-deletion-title]");
  const deletionMeta = $("[data-deletion-meta]");
  const deletionBackAction = $("[data-sandbox-deleted-action]");
  const suspendOverlay = $("[data-suspend-overlay]");
  const suspendResume = $("[data-suspend-resume]");
  const sleepWake = $("[data-sleep-wake]");
  const sleepProgress = $("[data-sleep-progress]");
  const suspendMeta = $("[data-suspend-meta]");
  const suspendScreen = window.CodewireSuspendScreen?.mount(workspace) ?? null;
  let flowTimer = null;
  const clearFlowTimer = () => {
    if (flowTimer !== null) {
      clearTimeout(flowTimer);
      flowTimer = null;
    }
  };
  const setSleepOverlay = (sleepMode, meta = "", { animate = false } = {}) => {
    if (!suspendOverlay) return;
    if (sleepMode === "none") {
      suspendOverlay.dataset.sleepMode = "none";
      if (suspendResume) suspendResume.hidden = true;
      if (sleepWake) sleepWake.hidden = true;
      if (sleepProgress) sleepProgress.hidden = true;
      if (suspendMeta) { suspendMeta.hidden = true; suspendMeta.textContent = ""; }
      if (animate && suspendScreen) suspendScreen.thaw();
      else if (suspendScreen) suspendScreen.clear();
      else { suspendOverlay.hidden = true; suspendOverlay.dataset.visible = "false"; }
      return;
    }
    suspendOverlay.dataset.sleepMode = sleepMode;
    if (suspendResume) suspendResume.hidden = sleepMode !== "suspended";
    if (sleepWake) sleepWake.hidden = sleepMode !== "hibernated";
    if (sleepProgress) sleepProgress.hidden = sleepMode !== "hibernating";
    if (suspendMeta) {
      suspendMeta.textContent = meta;
      suspendMeta.hidden = !meta;
    }
    if (suspendScreen) {
      if (animate) suspendScreen.freeze();
      else suspendScreen.showColdSuspended();
    } else {
      suspendOverlay.hidden = false;
      suspendOverlay.dataset.visible = "true";
    }
  };
  const setDeletionPanel = (deletionMode) => {
    const active = deletionMode === "deleting" || deletionMode === "deleted";
    if (workspace) workspace.hidden = active;
    if (headerActions) headerActions.hidden = active;
    if (!deletedPanel) return;
    deletedPanel.hidden = !active;
    deletedPanel.dataset.deletionMode = active ? deletionMode : "";
    if (deletionProgress) deletionProgress.hidden = deletionMode !== "deleting";
    if (deletionProgressLabel && config.deletingTitle) deletionProgressLabel.textContent = config.deletingTitle;
    if (deletionProgressMeta) {
      deletionProgressMeta.hidden = deletionMode !== "deleting";
      if (config.deletingMeta) deletionProgressMeta.textContent = config.deletingMeta;
    }
    if (deletionComplete) deletionComplete.hidden = deletionMode !== "deleted";
    if (deletionTitle && config.deletedTitle) deletionTitle.textContent = config.deletedTitle;
    if (deletionMeta && config.deletedMeta) deletionMeta.textContent = config.deletedMeta;
    if (deletionBackAction) deletionBackAction.hidden = deletionMode !== "deleted";
  };
  const tabs = $("[data-journey-tabs]");
  const newTerminal = $("[data-journey-new]");
  const pauseButton = $('[data-journey="pause"]');
  const speedSelect = $('[data-journey="speed"]');
  const jumpSelect = $('[data-journey="jump"]');

  const steps = [
    ...config.creation.map(([name, seconds]) => ({ name, seconds, group: 0 })),
    ...config.setup.map(([name, seconds]) => ({ name, seconds, group: 1 })),
  ];
  const svg = (markup) => {
    const template = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    template.setAttribute("class", "cw-setup-mark");
    template.setAttribute("viewBox", "0 0 24 24");
    template.setAttribute("aria-hidden", "true");
    template.innerHTML = markup;
    return template;
  };
  const mark = () => svg(
    '<circle class="cw-setup-mark-ring" cx="12" cy="12" r="10"/>'
    + '<circle class="cw-setup-mark-arc" cx="12" cy="12" r="10" pathLength="1"/>'
    + '<circle class="cw-setup-mark-done" cx="12" cy="12" r="10" pathLength="1"/>'
    + '<path class="cw-setup-mark-check" d="M7.5 12.5l3 3 6-6.5" pathLength="1"/>'
    + '<path class="cw-setup-mark-cross" d="M9 9l6 6m0-6l-6 6"/>',
  );

  let activeSteps = steps;
  let items = [];
  const buildList = (listSteps, showSetupHeading) => {
    list.replaceChildren();
    list.dataset.journeyList = "";
    items = listSteps.map((step, index) => {
      const item = document.createElement("li");
      item.className = "cw-setup-stage";
      const row = document.createElement("div");
      row.className = "cw-setup-row";
      const label = document.createElement("span");
      label.className = "cw-setup-stage-label";
      label.textContent = step.name;
      const detail = document.createElement("span");
      detail.className = "cw-setup-stage-detail";
      row.append(mark(), label, detail);
      item.append(row);
      if (showSetupHeading && step.group === 1 && listSteps[index - 1]?.group === 0) {
        const group = document.createElement("li");
        group.className = "cw-setup-group";
        group.textContent = config.setupHeading;
        list.append(group);
      }
      list.append(item);
      return { item, detail };
    });
  };
  buildList(steps, true);
  const wakingSteps = (config.wakingSteps || []).map(([name, seconds]) => ({ name, seconds, group: 0 }));

  let current = 0;
  let elapsed = 0;
  let playing = true;
  let mode = "journey";
  // The step a played failure stops at, if any.
  let failAt = -1;

  const setState = (item, state) => {
    if ((item.dataset.state || "") === state) return;
    if (state) item.dataset.state = state;
    else delete item.dataset.state;
  };
  const tabsBar = $(".cw-terminal-tabs-bar");
  const pill = $(".cw-status--pill");
  const setPill = (text, tone) => {
    pill.textContent = text;
    pill.dataset.tone = tone;
  };
  // No tab bar until there is a terminal to open: an empty bar with only "+"
  // says nothing while the Sandbox starts.
  const showTerminal = (shown) => {
    tabsBar.hidden = !shown;
    terminal.hidden = !shown;
    newTerminal.disabled = !shown;
    tabs.replaceChildren();
    if (!shown) return;
    const tab = document.createElement("li");
    tab.className = "cw-terminal-tab-item";
    tab.setAttribute("role", "presentation");
    // The product's tab markup, from the terminal-tabs fixture.
    tab.innerHTML = '<button class="cw-terminal-tab" type="button" role="tab" aria-selected="true">'
      + '<svg class="cw-icon" aria-hidden="true"><use href="../../assets/icons.svg#icon-prompt"/></svg>'
      + '<span class="cw-terminal-tab-label">Terminal 1</span></button>'
      + '<button class="cw-terminal-tab-close" type="button" title="Close terminal">'
      + '<svg class="cw-icon" aria-hidden="true"><use href="../../assets/icons.svg#icon-close"/></svg></button>';
    tabs.append(tab);
  };
  const setNotice = ({ kind, tone = "neutral", graphic = "", text = "", button = "" }) => {
    notice.hidden = kind === "none";
    notice.dataset.kind = kind === "none" ? "message" : kind;
    notice.dataset.tone = tone;
    notice.dataset.graphic = graphic;
    progress.hidden = kind !== "setup";
    noticeText.hidden = kind === "setup" || !text;
    noticeText.textContent = text;
    action.hidden = !button;
    actionLabel.textContent = button;
  };

  let currentHeading = config.heading;

  function render() {
    if (mode !== "journey") return;
    const done = current >= activeSteps.length;
    setDeletionPanel("none");
    setSleepOverlay("none");
    setNotice(done ? { kind: "none" } : { kind: "setup" });
    if (done) setPill("running", "success");
    else setPill("starting", "warning");
    showTerminal(done);
    failure.hidden = true;
    heading.textContent = currentHeading;
    status.textContent = done ? config.readyNote : `${activeSteps[current].name}…`;
    items.forEach(({ item, detail }, index) => {
      if (index < current) {
        setState(item, "completed");
        detail.textContent = `${activeSteps[index].seconds.toFixed(1)} s`;
      } else if (index === current) {
        setState(item, "running");
        detail.textContent = `${elapsed.toFixed(1)} s`;
      } else {
        setState(item, "");
        detail.textContent = "";
      }
    });
    follow(current);
    const total = activeSteps.reduce((sum, step) => sum + step.seconds, 0);
    const finished = activeSteps.slice(0, current).reduce((sum, step) => sum + step.seconds, 0);
    setProgress((finished + Math.min(elapsed, activeSteps[current]?.seconds ?? 0)) / total);
  }

  function replay() {
    clearFlowTimer();
    activeSteps = steps;
    currentHeading = config.heading;
    buildList(steps, true);
    mode = "journey";
    current = 0;
    elapsed = 0;
    failAt = -1;
    // Restart every check's drawing.
    items.forEach(({ item }) => setState(item, ""));
    playing = true;
    pauseButton.textContent = "Pause";
    jumpSelect.value = "";
    render();
  }

  function playWaking() {
    clearFlowTimer();
    activeSteps = wakingSteps;
    currentHeading = config.wakingHeading;
    buildList(wakingSteps, false);
    mode = "journey";
    current = 0;
    elapsed = 0;
    failAt = -1;
    playing = true;
    pauseButton.textContent = "Pause";
    render();
  }

  function jump(target) {
    if (target === "") return;
    clearFlowTimer();
    if (target.startsWith("step:")) {
      replay();
      current = Number(target.slice(5));
      render();
      return;
    }
    playing = false;
    pauseButton.textContent = "Play";
    mode = target;
    items.forEach(({ item }) => setState(item, ""));
    setDeletionPanel("none");
    setSleepOverlay("none");
    showTerminal(false);
    if (target === "ready") {
      activeSteps = steps;
      currentHeading = config.heading;
      buildList(steps, true);
      mode = "journey";
      current = steps.length;
      render();
    } else if (target === "stopping-play") {
      setPill("running", "success");
      setNotice({ kind: "none" });
      showTerminal(true);
      flowTimer = setTimeout(() => {
        setPill("stopping", "warning");
        showTerminal(false);
        setNotice({ kind: "message", graphic: "stopping", text: config.stoppingText });
        flowTimer = setTimeout(() => {
          setPill("stopped", "neutral");
          setNotice({ kind: "message", graphic: "stopped", text: config.stoppedNowText, button: "Start Sandbox" });
        }, 2000);
      }, 600);
    } else if (target === "stopping") {
      setPill("stopping", "warning");
      setNotice({ kind: "message", graphic: "stopping", text: config.stoppingText });
    } else if (target === "suspended") {
      setPill("suspended", "neutral");
      setNotice({ kind: "none" });
      showTerminal(true);
      setSleepOverlay("suspended", config.suspendedMeta, { animate: true });
    } else if (target === "hibernating-play") {
      setPill("running", "success");
      setNotice({ kind: "none" });
      showTerminal(true);
      flowTimer = setTimeout(() => {
        setPill("hibernating", "warning");
        setSleepOverlay("hibernating", config.hibernatingMeta, { animate: true });
        flowTimer = setTimeout(() => {
          setPill("hibernated", "neutral");
          setSleepOverlay("hibernated", config.hibernatedMeta, { animate: true });
        }, 2400);
      }, 600);
    } else if (target === "hibernating") {
      setPill("hibernating", "warning");
      setNotice({ kind: "none" });
      showTerminal(true);
      setSleepOverlay("hibernating", config.hibernatingMeta, { animate: true });
    } else if (target === "hibernated") {
      setPill("hibernated", "neutral");
      setNotice({ kind: "none" });
      setSleepOverlay("hibernated", config.hibernatedMeta, { animate: false });
    } else if (target === "hibernated-idle") {
      setPill("hibernated", "neutral");
      setNotice({ kind: "none" });
      setSleepOverlay("hibernated", config.hibernatedIdleMeta, { animate: false });
    } else if (target === "waking") {
      playWaking();
    } else if (target === "fails") {
      // Plays into the failure; the terminal then opens under it (#4767).
      replay();
      failAt = Math.max(0, steps.findIndex((step) => step.name === config.failedStep));
      current = Math.max(0, failAt - 3);
      render();
    } else if (target === "failed") {
      failedOpen();
    } else if (target === "failed-list") {
      setPill("running", "success");
      const at = Math.max(0, steps.findIndex((step) => step.name === config.failedStep));
      setNotice({ kind: "setup" });
      heading.textContent = config.heading;
      status.textContent = `${steps[at].name} failed.`;
      failure.hidden = false;
      failure.textContent = config.failureText;
      items.forEach(({ item, detail }, index) => {
        setState(item, index < at ? "completed" : index === at ? "failed" : "");
        detail.textContent = index < at ? `${steps[index].seconds.toFixed(1)} s` : index === at ? "Failed" : "";
      });
      follow(at);
      const total = steps.reduce((sum, step) => sum + step.seconds, 0);
      setProgress(steps.slice(0, at).reduce((sum, step) => sum + step.seconds, 0) / total);
    } else if (target === "no-capacity") {
      setPill("stopped", "neutral");
      setNotice({ kind: "message", tone: "warning", graphic: "no-capacity", text: config.noCapacityText, button: "Try again" });
    } else if (target === "stopped") {
      setPill("stopped", "neutral");
      setNotice({ kind: "message", graphic: "stopped", text: config.stoppedText, button: "Start Sandbox" });
    } else if (target === "idle-stopped") {
      setPill("stopped", "neutral");
      setNotice({ kind: "message", graphic: "stopped", text: config.idleStoppedText, button: "Start Sandbox" });
    } else if (target === "crashed") {
      setPill("error", "danger");
      setNotice({ kind: "message", tone: "danger", graphic: "crashed", text: config.crashedText, button: "Start again" });
    } else if (target === "restarted") {
      setPill("running", "success");
      showTerminal(true);
      setNotice({ kind: "banner", tone: "info", text: config.restartedText, button: "Dismiss" });
    } else if (target === "deleting-play") {
      setPill("running", "success");
      setNotice({ kind: "none" });
      showTerminal(true);
      flowTimer = setTimeout(() => {
        setPill("deleting…", "warning");
        setDeletionPanel("deleting");
        flowTimer = setTimeout(() => {
          setPill("deleted", "neutral");
          setDeletionPanel("deleted");
        }, 2000);
      }, 600);
    } else if (target === "deleting") {
      setPill("deleting…", "warning");
      setDeletionPanel("deleting");
    } else if (target === "deleted") {
      setPill("deleted", "neutral");
      setDeletionPanel("deleted");
    }
  }

  // A failed setup leaves the Sandbox usable: the terminal opens under the
  // failure (#4767).
  function failedOpen() {
    mode = "failed";
    playing = false;
    pauseButton.textContent = "Play";
    setPill("running", "success");
    showTerminal(true);
    setNotice({ kind: "banner", tone: "danger", text: config.failedBanner });
  }

  const jumps = [
    ["step:0", "Create accepted"],
    ...steps.map((step, index) => [`step:${index}`, `→ ${step.name}`]).slice(1),
    ["ready", "Ready terminal"],
    ["stopping-play", "Stop flow (plays)"],
    ["stopping", "Stopping…"],
    ["stopped", "Stopped"],
    ["idle-stopped", "Stopped itself (idle)"],
    ["suspended", "Suspended (Cryo-Frost)"],
    ["hibernating-play", "Hibernate flow (plays)"],
    ["hibernating", "Hibernating… (Cryo-Frost)"],
    ["hibernated", "Hibernated"],
    ["hibernated-idle", "Hibernated (idle)"],
    ["waking", "Waking from hibernation (plays)"],
    ["fails", "Setup fails (plays)"],
    ["failed-list", "A step failed, in the list"],
    ["failed", "Failed: terminal open"],
    ["no-capacity", "No capacity"],
    ["crashed", "Crashed"],
    ["restarted", "Restarted (banner)"],
    ["deleting-play", "Delete flow (plays)"],
    ["deleting", "Deleting…"],
    ["deleted", "Deleted"],
  ];
  for (const [value, label] of jumps) jumpSelect.add(new Option(label, value));

  suspendResume?.addEventListener("click", () => {
    setPill("running", "success");
    setSleepOverlay("none", "", { animate: true });
    mode = "journey";
    current = activeSteps.length;
  });
  sleepWake?.addEventListener("click", () => {
    jumpSelect.value = "waking";
    playWaking();
  });
  action.addEventListener("click", () => {
    if (mode === "stopped" || mode === "idle-stopped" || mode === "no-capacity" || mode === "crashed") {
      replay();
    } else if (mode === "restarted") {
      setNotice({ kind: "none" });
    }
  });

  $('[data-journey="replay"]').addEventListener("click", replay);
  pauseButton.addEventListener("click", () => {
    if (mode !== "journey" || current >= activeSteps.length) return replay();
    playing = !playing;
    pauseButton.textContent = playing ? "Pause" : "Play";
  });
  $('[data-journey="step"]').addEventListener("click", () => {
    if (mode !== "journey") replay();
    if (current < activeSteps.length) {
      current += 1;
      elapsed = 0;
      render();
    }
  });
  jumpSelect.addEventListener("change", () => jump(jumpSelect.value));

  const TICK = 0.1;
  setInterval(() => {
    if (!playing || mode !== "journey" || current >= activeSteps.length) return;
    elapsed += TICK * Number(speedSelect.value);
    if (current === failAt && elapsed >= activeSteps[current].seconds) {
      playing = false;
      jump("failed-list");
      setTimeout(() => { if (mode === "failed-list") failedOpen(); }, 1500);
      return;
    }
    if (elapsed >= activeSteps[current].seconds) {
      current += 1;
      elapsed = 0;
    }
    render();
  }, TICK * 1000);
  const initialJump = new URLSearchParams(window.location.search).get("state");
  if (initialJump && jumps.some(([value]) => value === initialJump)) {
    jumpSelect.value = initialJump;
    jump(initialJump);
  } else {
    replay();
  }
})();
