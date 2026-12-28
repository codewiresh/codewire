(() => {
  "use strict";
  const P = globalThis.CodewireTerminalProtocol;
  const states = ["pending", "pending build", "building", "build failed", "pulling snapshot", "creating", "starting", "running", "stopping", "stopped", "archiving", "archived", "restoring", "resizing", "destroying", "destroyed", "error", "unknown"];
  // Deletion reads in the product's Delete language; other states as named.
  const stateLabels = { destroying: "deleting…", destroyed: "deleted" };
  const deletionStates = ["destroying", "destroyed"];
  const detailFields = ["state", "desiredState", "tone", "lastEvent", "resources", "deletionState", "shutdownAt", "cpuMillicores", "memoryMib", "diskGib", "startEligible", "stopEligible", "deleteEligible", "actionsAllowed", "pending"];

  function validDeadline(value) {
    if (value.deletionState !== "scheduled") {
      return ["unscheduled", "protected", "unavailable"].includes(value.deletionState) && value.shutdownAt === null;
    }
    if (typeof value.shutdownAt !== "string" || !/^(?!0000)\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$/.test(value.shutdownAt)) return false;
    const date = new Date(value.shutdownAt);
    // Date parsing alone normalizes impossible calendar days. Require an exact
    // UTC round trip, preserving the original nanoseconds in <time datetime>.
    return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 23) === value.shutdownAt.slice(0, 23);
  }

  function showDeadline(node, detail) {
    if (detail.deletionState !== "scheduled") {
      // Read after the status bar's "TTL" label.
      node.textContent = { unscheduled: "off", protected: "off (protected)",
        unavailable: "unavailable" }[detail.deletionState];
      return;
    }
    const date = new Date(detail.shutdownAt);
    const pad = (value) => String(value).padStart(2, "0");
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const time = document.createElement("time");
    time.dateTime = detail.shutdownAt;
    time.textContent = `${pad(date.getUTCDate())} ${months[date.getUTCMonth()]} ${String(date.getUTCFullYear()).padStart(4, "0")}, ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())} UTC`;
    node.replaceChildren(time);
  }

  // Resize offers Create's fixed CPU and memory choices. A current value
  // outside them keeps one "(current)" option, added before the value is set:
  // a select given a value without an option would show nothing selected.
  const currentUnits = { cpu_millicores: "millicores", memory_mb: "MiB" };
  function showResource(field, value) {
    const text = String(value);
    if (field instanceof HTMLSelectElement) {
      let current = field.querySelector("option[data-resize-current]");
      if (Array.from(field.options).some((option) => option !== current && option.value === text)) current?.remove();
      else {
        if (!current) {
          current = document.createElement("option");
          current.dataset.resizeCurrent = "";
          field.prepend(current);
        }
        current.value = text;
        current.textContent = `${text} ${currentUnits[field.name]} (current)`;
      }
    }
    field.value = text;
  }

  function validDetail(value) {
    return P.closed(value, detailFields) && states.includes(value.state) && validDeadline(value)
      && ["started", "stopped", "destroyed", "archived", "resized", "unknown"].includes(value.desiredState)
      && ["success", "danger", "neutral", "warning"].includes(value.tone)
      && ["lastEvent", "resources"].every((key) => typeof value[key] === "string" && value[key].length <= 128)
      && [["cpuMillicores", 100, 128000], ["memoryMib", 128, 1048576], ["diskGib", 1, 16384]]
        .every(([key, min, max]) => Number.isSafeInteger(value[key]) && value[key] >= min && value[key] <= max)
      && ["startEligible", "stopEligible", "deleteEligible", "actionsAllowed", "pending"].every((key) => typeof value[key] === "boolean");
  }

  const lifecycleFields = ["stateLabel", "suspended", "hibernated", "suspendEligible", "resumeEligible", "hibernateEligible", "snapshotEligible", "forkEligible"];
  const workspaceLifecycleFields = ["hibernating", "stopping", "sleepMode", "hibernatedMeta", "waking"];
  const validStateLabels = [...states, "deleting…", "deleted", "suspended", "hibernated", "hibernating", "stopped (credit)"];
  function validLifecycle(value) {
    return P.closed(value, lifecycleFields, workspaceLifecycleFields)
      && validStateLabels.includes(value.stateLabel)
      && ["suspended", "hibernated", "suspendEligible", "resumeEligible", "hibernateEligible", "snapshotEligible", "forkEligible"]
        .every((key) => typeof value[key] === "boolean")
      && ["hibernating", "stopping", "waking"].every((key) => !Object.hasOwn(value, key) || typeof value[key] === "boolean")
      && (!Object.hasOwn(value, "sleepMode") || ["", "suspended", "hibernating", "hibernated"].includes(value.sleepMode))
      && (!Object.hasOwn(value, "hibernatedMeta") || (typeof value.hibernatedMeta === "string" && value.hibernatedMeta.length <= 200));
  }

  // The one thing the page says about the Sandbox's state, and its action (#3772).
  // A banner sits above whatever still shows below it; a message is centred
  // where nothing runs; setup lists its steps there.
  const noticeActions = { "": [""], start: ["Start", "Start Sandbox", "Start again"], retry: ["Try again"], delete: ["Delete"],
    refresh: ["Refresh status"], "retry-setup": ["Retry setup"], resume: ["Resume"] };
  function validNotice(value) {
    return P.closed(value, ["kind", "text", "tone", "action", "label", "dismissible", "graphic"])
      && ["none", "banner", "message", "setup"].includes(value.kind)
      && typeof value.text === "string" && [...value.text].length <= 300
      && ["neutral", "info", "warning", "danger"].includes(value.tone)
      && Object.hasOwn(noticeActions, value.action) && noticeActions[value.action].includes(value.label)
      && typeof value.dismissible === "boolean"
      && ["", "crashed", "no-capacity", "stopped", "stopping"].includes(value.graphic);
  }
  const NONE = { kind: "none", text: "", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" };
  const STOPPING_NOTICE = { kind: "message", text: "Stopping…", tone: "neutral", action: "", label: "", dismissible: false, graphic: "stopping" };
  const RESTARTING_NOTICE = { kind: "message", text: "Restarting Sandbox to upgrade runtime…", tone: "neutral", action: "", label: "", dismissible: false, graphic: "stopping" };
  const STARTING_NOTICE = { kind: "setup", text: "This Sandbox is starting. Terminals open when it is ready.", tone: "neutral", action: "", label: "", dismissible: false, graphic: "" };
  const ACTION_MESSAGE_DISMISS_MS = 3_500;
  const SETTLED_ACTION_STATES = ["stopped", "destroyed", "destroying", "archived", "error", "build failed"];

  function actionBannerSettled(code, detail, life, previousState) {
    if (deletionStates.includes(detail.state)) return true;
    if (code === "environment-stopping" || code === "environment-hibernating") {
      return SETTLED_ACTION_STATES.includes(detail.state)
        || life?.hibernated === true
        || (!detail.pending && detail.state !== "stopping");
    }
    if (code === "environment-suspended") {
      return detail.state !== "running" || life?.suspended === false;
    }
    if (code === "environment-resumed") {
      return detail.state !== "running" || life?.suspended === true;
    }
    if (code === "checkpoint-restoring") {
      return !detail.pending && detail.state !== "restoring";
    }
    return previousState !== null && detail.state !== previousState;
  }

  const mountedReadiness = new WeakMap();

  function mount(root) {
    if (mountedReadiness.has(root)) return mountedReadiness.get(root);
    const environmentId = root.dataset.terminalEnvironmentId;
    const slug = root.dataset.terminalOrgSlug;
    if (!P.uuid.test(environmentId || "") || !/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug || "") || slug.length < 3 || slug.length > 48) return null;
    const disposeController = new AbortController();
    const { signal: mountSignal } = disposeController;
    let disposed = false;
    // Ask for setupRunning, status, terminals and lifecycle explicitly: the
    // server omits them for pages that predate them, whose closed-shape check
    // would otherwise reject the response.
    const url = `/${encodeURIComponent(slug)}/${environmentId}/_fragments/terminal-readiness?fields=mesh`;
    const heading = root.closest("[data-sandbox-observation]") || document.querySelector("[data-sandbox-observation]");
    const scope = root.closest(".cw-workspace") || document;
    const observesDetail = heading?.dataset.sandboxEnvironmentId === environmentId;
    // Strip one-shot ?message= from the URL so reload/Back never replays it (#7010).
    try {
      const address = new URL(window.location.href);
      if (address.searchParams.has("message")) {
        address.searchParams.delete("message");
        window.history.replaceState(window.history.state, "", `${address.pathname}${address.search}${address.hash}`);
      }
    } catch { /* History replacement is optional. */ }
    let submissionPending = false;
    let returnedAfterSubmission = false;
    let resizeLocked = false;
    let lastObservation = null;
    // Until the first readiness response settles, keep the rendered values and
    // controls (disabled) instead of calling status unavailable.
    let settled = false;
    let everSettled = false;
    // Deletion is final: once observed, the page stops asking for status.
    let deleted = false;
    let observedState = null;
    let inlineError = "";
    const actionBanner = observesDetail ? heading.querySelector("[data-sandbox-action-message]") : null;
    let actionBannerTimer = null;
    const clearActionBanner = () => {
      if (actionBannerTimer !== null) {
        clearTimeout(actionBannerTimer);
        actionBannerTimer = null;
      }
      if (actionBanner && !actionBanner.hidden) actionBanner.hidden = true;
    };
    if (actionBanner && !actionBanner.hidden) {
      actionBannerTimer = setTimeout(clearActionBanner, ACTION_MESSAGE_DISMISS_MS);
    }
    const notice = root.querySelector("[data-sandbox-notice]");
    const suspendOverlay = root.querySelector("[data-suspend-overlay]");
    const suspendResumeBtn = root.querySelector("[data-suspend-resume]");
    const suspendResumeLabel = root.querySelector("[data-suspend-resume-label]");
    const sleepWakeBtn = root.querySelector("[data-sleep-wake]");
    const sleepWakeLabel = root.querySelector("[data-sleep-wake-label]");
    const sleepProgress = root.querySelector("[data-sleep-progress]");
    const sleepProgressLabel = root.querySelector("[data-sleep-progress-label]");
    const suspendMeta = root.querySelector("[data-suspend-meta]");
    const suspendError = root.querySelector("[data-suspend-error]");
    const suspendScreen = globalThis.CodewireSuspendScreen?.mount(root) || null;
    // Unified in-place lifecycle transition state (#7010, #7066).
    let lifecycleFlow = "idle"; // "idle" | "suspending" | "resuming" | "hibernating" | "stopping" | "restarting-stop" | "starting" | "waking"
    let restartPendingStart = false;
    let restartCsrf = "";
    let suspendedLiveAt = "";
    let wasRunningUnpaused = false;
    const RESUME_WAIT_TIMEOUT_MS = 65_000;
    let resumeGuardTimer = null;
    let resumeGuardDeferred = false;
    const clearResumeGuard = () => {
      resumeGuardDeferred = false;
      if (resumeGuardTimer !== null) {
        clearTimeout(resumeGuardTimer);
        resumeGuardTimer = null;
      }
    };
    async function resumeTimedOut() {
      resumeGuardTimer = null;
      if (lifecycleFlow !== "resuming" || !root.isConnected) return;
      // Do not fail a resume while the tab is hidden (`refreshNow` is a no-op
      // while hidden); reconcile on the next visible return instead.
      if (paused || document.hidden) {
        resumeGuardDeferred = true;
        return;
      }
      await refreshNow();
      if (lifecycleFlow !== "resuming" || !root.isConnected) return;
      lifecycleFlow = "idle";
      if (suspendError) {
        suspendError.textContent = "This Sandbox is taking longer than expected to resume. Try again or reload this page.";
        suspendError.hidden = false;
      }
      if (lastObservation) observe(lastObservation.available, lastObservation.value);
    }
    const startResumeGuard = () => {
      clearResumeGuard();
      resumeGuardTimer = setTimeout(resumeTimedOut, RESUME_WAIT_TIMEOUT_MS);
    };
    const dismissedKey = `codewire:sandbox-notice-dismissed:${environmentId}`;
    const messageOffersStart = () => !!notice && !notice.hidden && notice.dataset.kind === "message"
      && notice.querySelector('[data-sandbox-notice-action="start"]')?.hidden === false;
    const overlayOffersResume = () => !!suspendOverlay && !suspendOverlay.hidden
      && suspendOverlay.dataset.sleepMode === "suspended";
    const overlayVisible = () => !!suspendOverlay && !suspendOverlay.hidden;
    function deriveSleepMode(ending, value) {
      if (ending) return "";
      if (lifecycleFlow === "suspending" || lifecycleFlow === "resuming") return "suspended";
      if (lifecycleFlow === "hibernating") return "hibernating";
      if (lifecycleFlow === "waking") return "hibernated";
      if (lifecycleFlow === "stopping" || lifecycleFlow === "restarting-stop" || lifecycleFlow === "starting" || restartPendingStart) return "";
      const life = value?.lifecycle;
      if (!life) return "";
      if (typeof life.sleepMode === "string") return life.sleepMode;
      if (life.hibernating === true) return "hibernating";
      if (life.hibernated === true) return "hibernated";
      if (life.suspended === true) return "suspended";
      return "";
    }
    function syncSleepOverlayContent(mode, detail, life) {
      if (!suspendOverlay) return;
      suspendOverlay.dataset.sleepMode = mode;
      if (suspendResumeBtn) suspendResumeBtn.hidden = mode !== "suspended";
      if (sleepWakeBtn) sleepWakeBtn.hidden = mode !== "hibernated";
      if (sleepProgress) sleepProgress.hidden = mode !== "hibernating";
      if (sleepProgressLabel && mode === "hibernating") sleepProgressLabel.textContent = "Hibernating…";
      if (!suspendMeta) return;
      if (mode === "hibernating") {
        suspendMeta.textContent = "Saving memory and processes to disk.";
      } else if (mode === "hibernated") {
        suspendMeta.textContent = life?.hibernatedMeta || "Hibernated · Processes and files saved";
      } else if (mode === "suspended") {
        if (suspendedLiveAt) suspendMeta.textContent = suspendedLiveAt;
        else if (!suspendMeta.textContent.trim() || suspendMeta.textContent.trim() === "Paused"
          || suspendMeta.textContent.startsWith("Saving ") || suspendMeta.textContent.startsWith("Hibernated")) {
          suspendMeta.textContent = detail?.lastEvent && detail.lastEvent !== "—"
            ? `Paused ${detail.lastEvent}` : "Paused";
        }
      }
    }
    function dismissed(text) {
      try { return localStorage.getItem(dismissedKey) === text; } catch { return false; }
    }
    // One place says the state and offers its action. A dismissible banner's
    // dismissal lasts until its text changes.
    function showNotice(value) {
      if (!notice) return;
      const setup = notice.querySelector("[data-setup-progress]");
      const text = notice.querySelector("[data-sandbox-notice-text]");
      notice.hidden = value.kind === "none" || (value.dismissible && dismissed(value.text));
      notice.dataset.kind = value.kind;
      notice.dataset.tone = value.tone;
      notice.dataset.graphic = value.graphic;
      if (text.textContent !== value.text) text.textContent = value.text;
      text.hidden = value.kind === "setup" && !!setup;
      if (setup) setup.hidden = value.kind !== "setup";
      for (const action of notice.querySelectorAll("[data-sandbox-notice-action]")) {
        const name = action.dataset.sandboxNoticeAction;
        action.hidden = name === "start" ? !["start", "retry"].includes(value.action) : name !== value.action;
        if (name === "start" && value.label) {
          const labelTarget = action.querySelector("[data-sandbox-notice-start-label]") || action;
          if (labelTarget.textContent !== value.label) labelTarget.textContent = value.label;
        }
      }
      notice.querySelector("[data-sandbox-notice-dismiss]").hidden = !value.dismissible;
    }
    notice?.querySelector("[data-sandbox-notice-dismiss]")?.addEventListener("click", () => {
      const text = notice.querySelector("[data-sandbox-notice-text]").textContent;
      try { localStorage.setItem(dismissedKey, text); } catch { /* Dismissed for this page view only. */ }
      notice.hidden = true;
    });
    // A banner dismissed earlier stays dismissed from the first paint.
    if (notice && !notice.hidden && !notice.querySelector("[data-sandbox-notice-dismiss]").hidden
      && dismissed(notice.querySelector("[data-sandbox-notice-text]").textContent)) notice.hidden = true;
    notice?.querySelector('[data-sandbox-notice-action="refresh"]')?.addEventListener("click", (event) => {
      event.preventDefault();
      void refresh();
    });
    function observe(available, value) {
      if (!observesDetail) return;
      const detail = value?.detail;
      const status = heading.querySelector("[data-sandbox-observation-status]");
      const reload = heading.querySelector("[data-sandbox-observation-reload]");
      heading.dataset.observationAvailable = String(available);
      if (available) {
        // A Sandbox being deleted has no actions and no terminal; a deleted
        // one says so and links back. A failed deletion (error) restores
        // the actions that recover it.
        const ending = deletionStates.includes(detail.state);
        deleted = detail.state === "destroyed";
        if (ending || ["error", "build failed"].includes(detail.state)) {
          restartPendingStart = false;
        }
        if (restartPendingStart && !ending && detail.state === "stopped" && !detail.pending
          && detail.startEligible && lifecycleFlow === "idle") {
          restartPendingStart = false;
          const startBody = new URLSearchParams({
            _csrf: restartCsrf || root.querySelector('[name="_csrf"]')?.value || "",
            environment_id: environmentId,
            return_to: "detail",
          });
          queueMicrotask(() => {
            if (!root.isConnected || deleted) return;
            void submitLifecycle(`/${encodeURIComponent(slug)}/_actions/sandboxes/start`, startBody, "start");
          });
        }
        const life = value.lifecycle;
        const isSuspended = !ending && life?.suspended === true;
        if (lifecycleFlow === "suspending" && isSuspended) {
          lifecycleFlow = "idle";
        } else if (lifecycleFlow === "resuming" && !isSuspended) {
          clearResumeGuard();
          lifecycleFlow = "idle";
        }
        const state = heading.querySelector("[data-sandbox-state]");
        const restartingInPlace = lifecycleFlow === "restarting-stop" || restartPendingStart;
        const pillText = lifecycleFlow === "suspending" ? "suspending…"
          : lifecycleFlow === "resuming" ? "resuming…"
            : lifecycleFlow === "hibernating" ? "hibernating"
              : restartingInPlace ? "restarting…"
                : lifecycleFlow === "stopping" ? "stopping"
                  : lifecycleFlow === "starting" || lifecycleFlow === "waking" ? "starting"
                    : life?.stateLabel || stateLabels[detail.state] || detail.state;
        const pillTone = lifecycleFlow !== "idle" || restartPendingStart || life?.hibernating === true || life?.stopping === true
          ? "warning" : detail.tone;
        state.textContent = pillText;
        state.dataset.tone = pillTone;
        if (observedState !== null && detail.state !== observedState) inlineError = "";
        const sleepMode = deriveSleepMode(ending, value);
        // A server from before the notice sends none; the page keeps what it
        // rendered and the status line below says the rest.
        if (ending || sleepMode !== "") {
          showNotice(NONE);
        } else if (restartingInPlace) {
          showNotice(RESTARTING_NOTICE);
        } else if (lifecycleFlow === "stopping") {
          showNotice(STOPPING_NOTICE);
        } else if (lifecycleFlow === "starting") {
          showNotice(STARTING_NOTICE);
        } else if (Object.hasOwn(value, "notice")) {
          showNotice(value.notice);
        }
        if (actionBanner && !actionBanner.hidden
          && actionBannerSettled(actionBanner.dataset.sandboxActionMessage || "", detail, life, observedState)) {
          clearActionBanner();
        }
        observedState = detail.state;
        if (suspendOverlay) {
          if (sleepMode !== "") {
            syncSleepOverlayContent(sleepMode, detail, life);
            if (!suspendScreen?.isFrozen()) {
              if (suspendScreen) {
                if (wasRunningUnpaused || lifecycleFlow === "suspending" || lifecycleFlow === "hibernating") {
                  suspendScreen.freeze();
                } else {
                  suspendScreen.showColdSuspended();
                }
              } else {
                suspendOverlay.hidden = false;
                suspendOverlay.dataset.visible = "true";
              }
            } else if (suspendOverlay.hidden) {
              suspendOverlay.hidden = false;
              suspendOverlay.dataset.visible = "true";
            }
          } else if (lifecycleFlow === "idle" || lifecycleFlow === "stopping" || lifecycleFlow === "starting") {
            suspendedLiveAt = "";
            suspendOverlay.dataset.sleepMode = "";
            if (suspendError) { suspendError.hidden = true; suspendError.textContent = ""; }
            if (suspendScreen?.isFrozen()) {
              if (value.running && !ending && lifecycleFlow === "idle") {
                suspendScreen.thaw(() => {
                  document.dispatchEvent(new CustomEvent("codewire:sandbox-resumed", { detail: { environmentId } }));
                });
              } else {
                suspendScreen.clear();
              }
            } else if (!suspendOverlay.hidden) {
              suspendOverlay.hidden = true;
              suspendOverlay.dataset.visible = "false";
            }
          }
        }
        const actions = heading.querySelector("[data-sandbox-actions]");
        if (actions) actions.hidden = ending;
        const deletedPanel = heading.querySelector("[data-sandbox-deleted]");
        if (deletedPanel) {
          deletedPanel.hidden = !ending;
          deletedPanel.dataset.deletionMode = deleted ? "deleted" : ending ? "deleting" : "";
          const progress = deletedPanel.querySelector("[data-deletion-progress]");
          const progressMeta = deletedPanel.querySelector("[data-deletion-progress-meta]");
          const complete = deletedPanel.querySelector("[data-deletion-complete]");
          const backAction = deletedPanel.querySelector("[data-sandbox-deleted-action]");
          if (progress) progress.hidden = !ending || deleted;
          if (progressMeta) progressMeta.hidden = !ending || deleted;
          if (complete) complete.hidden = !deleted;
          if (backAction) backAction.hidden = !deleted;
        }
        root.hidden = ending;
        wasRunningUnpaused = value.running === true && sleepMode === "" && lifecycleFlow === "idle" && !ending;
        heading.querySelector("[data-sandbox-last-event]").textContent = detail.lastEvent;
        scope.querySelectorAll("[data-sandbox-resources]").forEach((node) => { node.textContent = detail.resources; });
        if (Object.hasOwn(value, "meshNetwork")) {
          scope.querySelectorAll("[data-sandbox-mesh-network]").forEach((node) => {
            if (typeof value.meshNetwork === "string" && value.meshNetwork.length > 0) {
              if (node.textContent !== value.meshNetwork || node.children.length > 0) {
                node.textContent = value.meshNetwork;
              }
            } else if (!node.querySelector('a[href="/docs/agents/mesh"]')) {
              const link = document.createElement("a");
              link.className = "cw-link-button";
              link.href = "/docs/agents/mesh";
              link.textContent = "Mesh Networks";
              node.replaceChildren(document.createTextNode("Not on a Mesh Network · "), link);
            }
          });
        }
        heading.querySelectorAll("[data-sandbox-lifetime]").forEach((node) => { showDeadline(node, detail); });
        // Never overwrite a draft while the Resize dialog is open or focused.
        // Its no-script form sits in <noscript>, so it is never here (#4542).
        const resize = scope.querySelector('dialog[data-resize-enhanced="true"]');
        if (resize && !resize.open && !resize.contains(document.activeElement)) {
          for (const [name, key] of [["cpu_millicores", "cpuMillicores"], ["memory_mb", "memoryMib"], ["disk_gb", "diskGib"]]) {
            showResource(resize.querySelector(`[name="${name}"]`), detail[key]);
          }
        }
      }
      // Check submissionPending and inlineError before !available so an in-flight
      // submit never flashes "Sandbox status is unavailable" (#7010).
      const noticed = available && Object.hasOwn(value, "notice");
      const showError = inlineError.length > 0 && (!suspendOverlay || suspendOverlay.hidden);
      status.classList.toggle("cw-alert--error", showError);
      status.textContent = submissionPending ? returnedAfterSubmission
          ? "The submitted action's outcome is not confirmed. Reload this page to reconcile it before taking another action. No action was retried."
          : "Action submitted. Waiting for its response; no action will be retried automatically."
        : showError ? inlineError
        : !available ? !settled ? everSettled ? "" : status.textContent
          : "Sandbox status is unavailable. Last known values are shown; actions are paused."
        : detail.state === "destroyed" || detail.state === "destroying" ? ""
        // The notice says the state and offers its action.
        : noticed ? ""
        : detail.pending ? "A Sandbox operation is pending. Waiting for the observed state to match its requested state."
        : ["error", "build failed"].includes(detail.state) ? detail.desiredState === "destroyed"
          ? detail.deleteEligible
            ? "This Sandbox could not be deleted. Choose Delete to try again."
            : "This Sandbox could not be deleted. No action was retried; its status here updates on its own."
          : detail.startEligible
            ? "The Sandbox operation failed. Choose Start to try again."
            : "The Sandbox operation failed. No action was retried; its status here updates on its own."
        : "";
      status.hidden = status.textContent.length === 0;
      if (reload) reload.hidden = !returnedAfterSubmission;
      const isStandard = root.dataset.terminalStandard !== "false";
      for (const control of scope.querySelectorAll("[data-sandbox-action]")) {
        const action = control.dataset.sandboxAction;
        const life = value?.lifecycle;
        const busyInPlace = lifecycleFlow !== "idle" || restartPendingStart;
        const sleepMode = available ? deriveSleepMode(deletionStates.includes(detail.state), value) : "";
        const checkpointRestoreEligible = available && isStandard && detail.actionsAllowed && !detail.pending
          && (detail.state === "running" || detail.state === "stopped");
        const eligible = available && !submissionPending && !busyInPlace && !(resizeLocked && ["start", "stop", "delete", "resize", "suspend", "resume", "hibernate", "checkpoint", "checkpoints", "live-fork"].includes(action))
          && ({ start: detail.startEligible, stop: detail.stopEligible,
          delete: detail.deleteEligible, resize: detail.actionsAllowed && !detail.pending && value.setupRunning !== true,
          ports: detail.actionsAllowed, connect: value.running && sleepMode === "" && (value.setupComplete || value.setupFailed === true),
          suspend: life?.suspendEligible === true, resume: life?.resumeEligible === true,
          hibernate: life?.hibernateEligible === true, snapshot: life?.snapshotEligible === true,
          fork: life?.forkEligible === true || life?.snapshotEligible === true,
          checkpoint: life?.hibernateEligible === true,
          checkpoints: checkpointRestoreEligible,
          "live-fork": life?.hibernateEligible === true })[action] === true;
        if (control === suspendResumeBtn) {
          // Keep keyboard focus on Resume Sandbox while its request runs (#4533, #6945).
          const waiting = lifecycleFlow === "resuming";
          const unusable = !waiting && (!available || submissionPending || busyInPlace || life?.resumeEligible !== true);
          control.disabled = false;
          control.setAttribute("aria-disabled", String(waiting || unusable));
          if (waiting) control.setAttribute("aria-busy", "true");
          else control.removeAttribute("aria-busy");
          if (suspendResumeLabel) suspendResumeLabel.textContent = waiting ? "Resuming…" : "Resume Sandbox";
          continue;
        }
        if (control === sleepWakeBtn) {
          // Keep keyboard focus on Wake Sandbox while its request runs (#4533, #7010).
          const waiting = lifecycleFlow === "waking";
          const unusable = !waiting && (!available || submissionPending || busyInPlace || detail?.startEligible !== true);
          control.disabled = false;
          control.setAttribute("aria-disabled", String(waiting || unusable));
          if (waiting) control.setAttribute("aria-busy", "true");
          else control.removeAttribute("aria-busy");
          if (sleepWakeLabel) sleepWakeLabel.textContent = waiting ? "Waking…" : "Wake Sandbox";
          continue;
        }
        if (control instanceof HTMLButtonElement) control.disabled = !eligible;
        if (control instanceof HTMLAnchorElement) {
          control.hidden = !eligible;
          control.setAttribute("aria-disabled", String(!eligible));
          continue;
        }
        // Keep an open confirmation and its Cancel/Close usable while disabling
        // its stale submit. Only header controls change their visibility, and
        // the header's Start/Resume wait while the centred viewport offers them.
        if (!control.hasAttribute("data-sandbox-confirm") && settled) {
          const inHeader = !!control.closest("[data-sandbox-actions]") && !control.closest("[data-sandbox-menu]");
          control.hidden = (!eligible && available && !submissionPending && !busyInPlace)
            || (action === "start" && (messageOffersStart() || (inHeader && (overlayVisible() || sleepMode !== ""))))
            || (action === "resume" && inHeader && (overlayOffersResume() || sleepMode !== ""));
        }
      }
      // Resize waits while setup owns the running Sandbox, as New terminal
      // does, and says why. The rendered reason stands until status settles.
      const setupNote = scope.querySelector("[data-resize-setup-note]");
      if (setupNote && settled) {
        const waiting = available && !submissionPending && !resizeLocked && value.setupRunning === true
          && detail.actionsAllowed && !detail.pending;
        setupNote.hidden = !waiting;
        for (const control of scope.querySelectorAll('[data-resize-open], [data-sandbox-action="resize"]')) {
          if (waiting) control.setAttribute("aria-describedby", setupNote.id);
          else control.removeAttribute("aria-describedby");
        }
      }
    }
    // The live stream says when this Sandbox changes (#4762), so a read runs
    // on its events, on resync, and when the page is shown or focused. Only a
    // failed read is retried by time, with backoff, since no event may follow.
    const RETRY_FIRST_MS = 5000;
    const RETRY_MAX_MS = 60000;
    let epoch = 0;
    let pending = null;
    let timer = null;
    let retryDelay = 0;
    // An event that arrives during a read asks for one more read after it.
    let owed = false;
    let recheckTransitionalAfterPending = false;
    let paused = document.hidden;
    let lastRequest = -Infinity;
    let lastStatus = null;
    const isTransitional = () => {
      if (lifecycleFlow !== "idle" || restartPendingStart || submissionPending) return true;
      if (!lastStatus || !lastStatus.available) return true;
      return lastStatus.setupRunning === true
        || lastStatus.starting === true
        || lastStatus.stopping === true
        || lastStatus.hibernating === true
        || lastStatus.waking === true
        || lastStatus.pending === true
        || (lastStatus.running === true && lastStatus.setupComplete !== true && lastStatus.setupFailed !== true);
    };
    const sendStatus = () => document.dispatchEvent(new CustomEvent("codewire:sandbox-status", { detail: { ...lastStatus } }));
    // A script that mounts after a report, such as Resize or setup progress
    // when its file arrives late, asks for the current one: nothing repeats
    // it on a timer (#4762).
    document.addEventListener("codewire:sandbox-status-request", (event) => {
      if (event.detail?.environmentId === environmentId && lastStatus) sendStatus();
    }, { signal: mountSignal });
    const report = (available, value) => {
      lastObservation = { available, value };
      observe(available, value);
      const life = value?.lifecycle;
      const isSuspended = lifecycleFlow === "suspending" || life?.suspended === true;
      const isHibernating = lifecycleFlow === "hibernating" || life?.hibernating === true;
      const isHibernated = life?.hibernated === true;
      const isStopping = lifecycleFlow === "stopping" || lifecycleFlow === "restarting-stop" || restartPendingStart || life?.stopping === true;
      const isWaking = lifecycleFlow === "waking" || life?.waking === true;
      const isStarting = lifecycleFlow === "starting" || isWaking
        || (value?.running !== true && value?.detail?.desiredState === "started"
          && !["error", "build failed"].includes(value?.detail?.state));
      lastStatus = { environmentId, available, running: value?.running === true && !isHibernating && !isStopping,
        suspended: isSuspended || isHibernating || isHibernated,
        hibernating: isHibernating,
        hibernated: isHibernated,
        stopping: isStopping,
        waking: isWaking,
        setupComplete: value?.setupComplete === true, setupRunning: value?.setupRunning === true,
        // Setup failed and nothing owns the Sandbox: terminals open under
        // the failure (#4767).
        setupFailed: value?.setupFailed === true,
        // Asked to run and on its way up, not stopped and not failed.
        starting: isStarting,
        actionsAllowed: value?.detail?.actionsAllowed === true,
        pending: value?.detail?.pending !== false, checking: !settled,
        // The validated notice, so setup progress can say a recorded failure.
        notice: available ? value?.notice ?? null : null };
      sendStatus();
    };
    document.addEventListener("codewire:resize-mutation-status", (event) => {
      if (event.detail?.environmentId !== environmentId || typeof event.detail.locked !== "boolean") return;
      resizeLocked = event.detail.locked;
      // Lock lifecycle controls without reporting the terminal unavailable or
      // detaching it. Only source-owned running/setup observation can do that.
      if (lastObservation) observe(lastObservation.available, lastObservation.value);
    }, { signal: mountSignal });
    // The status line is busy while a check runs, so a screen reader waits for
    // its result instead of reading a line about to change (#4542).
    const checking = () => {
      const status = heading?.querySelector("[data-sandbox-observation-status]");
      if (!status) return;
      if (pending) status.setAttribute("aria-busy", "true");
      else status.removeAttribute("aria-busy");
    };
    function invalidate() {
      epoch += 1;
      clearTimeout(timer);
      timer = null;
      owed = false;
      recheckTransitionalAfterPending = false;
      pending?.abort();
      pending = null;
      checking();
      report(false);
    }
    async function refresh() {
      if (paused || document.hidden || !root.isConnected) return;
      if (pending) { owed = true; return; }
      clearTimeout(timer);
      timer = null;
      let failed = false;
      const version = ++epoch;
      const controller = new AbortController();
      pending = controller;
      checking();
      lastRequest = Date.now();
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        const response = await fetch(url, { credentials: "same-origin", cache: "no-store",
          redirect: "error", signal: controller.signal, headers: { Accept: "application/json" } });
        if (!response.ok || response.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
          await response.body?.cancel();
          throw new Error("Readiness unavailable");
        }
        const reader = response.body?.getReader();
        if (!reader) throw new Error("No readiness response");
        const decoder = new TextDecoder("utf-8", { fatal: true });
        let text = "";
        let size = 0;
        for (;;) {
          const part = await reader.read();
          if (part.done) break;
          size += part.value.length;
          if (size > 2048) { await reader.cancel(); throw new Error("Oversize readiness"); }
          text += decoder.decode(part.value, { stream: true });
        }
        text += decoder.decode();
        const value = JSON.parse(text);
        // A server from before setupRunning omits it; that reads as false, so
        // Resize behaves as before and the server's refusal covers setup.
        if (!P.closed(value, ["environmentId", "running", "setupComplete", "detail"], ["setupRunning", "notice", "setupFailed", "lifecycle", "meshNetwork"])
          || value.environmentId !== environmentId || typeof value.running !== "boolean"
          || typeof value.setupComplete !== "boolean"
          || ["setupRunning", "setupFailed"].some((key) => Object.hasOwn(value, key) && typeof value[key] !== "boolean")
          || (Object.hasOwn(value, "notice") && !validNotice(value.notice))
          || (Object.hasOwn(value, "lifecycle") && !validLifecycle(value.lifecycle))
          || (Object.hasOwn(value, "meshNetwork") && value.meshNetwork !== null
            && (typeof value.meshNetwork !== "string" || value.meshNetwork.length > 256))
          || !validDetail(value.detail)) throw new Error("Invalid readiness");
        if (version === epoch && !paused && !document.hidden && root.isConnected) { settled = everSettled = true; report(true, value); }
      } catch {
        failed = true;
        if (version === epoch && !paused && root.isConnected) { settled = everSettled = true; report(false); }
      } finally {
        clearTimeout(timeout);
        if (pending === controller) pending = null;
        checking();
        if (version === epoch && !paused && !document.hidden && root.isConnected && !deleted) {
          retryDelay = failed ? Math.min(retryDelay ? retryDelay * 2 : RETRY_FIRST_MS, RETRY_MAX_MS) : 0;
          const recheck = recheckTransitionalAfterPending;
          recheckTransitionalAfterPending = false;
          if (owed || (!failed && recheck && isTransitional())) { owed = false; void refresh(); }
          else if (failed) timer = setTimeout(retryAfterFailure, retryDelay);
        }
      }
    }
    function refreshNow() {
      if (pending) {
        epoch += 1;
        owed = false;
        pending.abort();
        pending = null;
        checking();
      }
      return refresh();
    }
    function retryAfterFailure() {
      timer = null;
      void refresh();
    }
    document.body.addEventListener("codewire:live:sandbox", (event) => {
      if (event.detail?.environment === environmentId && !deleted) void refresh();
    }, { signal: mountSignal });
    document.body.addEventListener("codewire:live:resync", () => {
      if (!deleted) void refresh();
    }, { signal: mountSignal });
    // Close the SSR-to-SSE race window when live.js suppresses the initial
    // resync handshake on fresh loads: if this Sandbox is in a transitional
    // state (e.g. setup or setup-retry running), re-read once now that the
    // live stream is subscribed so a completion that committed before Watch
    // subscribed is never missed.
    document.body.addEventListener("codewire:live:connected", () => {
      if (deleted || paused || document.hidden) return;
      if (pending) {
        recheckTransitionalAfterPending = true;
      } else if (isTransitional()) {
        void refresh();
      }
    }, { signal: mountSignal });
    // An open Resize dialog keeps its draft; closing it shows the last
    // observed resources at once, with no read to wait for.
    document.addEventListener("close", (event) => {
      if (event.target instanceof HTMLDialogElement && event.target.dataset.resizeEnhanced === "true" && scope.contains(event.target) && lastObservation) {
        if (event.target.contains(document.activeElement) && document.activeElement instanceof HTMLElement) {
          document.activeElement.blur();
        }
        observe(lastObservation.available, lastObservation.value);
      }
    }, { capture: true, signal: mountSignal });
    document.addEventListener("visibilitychange", () => {
      paused = document.hidden;
      if (paused) invalidate();
      else if (resumeGuardDeferred && lifecycleFlow === "resuming") {
        resumeGuardDeferred = false;
        void resumeTimedOut();
      } else void refresh();
    }, { signal: mountSignal });
    window.addEventListener("pagehide", () => { paused = true; invalidate(); }, { signal: mountSignal });
    window.addEventListener("pageshow", (event) => {
      if (event.persisted) {
        returnedAfterSubmission = submissionPending;
        paused = document.hidden;
        settled = false;
        report(false);
        void refresh();
      }
    }, { signal: mountSignal });
    window.addEventListener("focus", () => {
      if (!paused && Date.now() - lastRequest >= 1000) void refresh();
    }, { signal: mountSignal });
    async function postLifecycle(actionUrl, body) {
      const response = await fetch(actionUrl, {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: body.toString(),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        return { ok: false, message: typeof payload.message === "string" && payload.message ? payload.message : "" };
      }
      return { ok: true, payload };
    }

    async function submitLifecycle(actionUrl, body, action, onResult = null) {
      const menu = heading?.querySelector("[data-sandbox-menu]");
      if (menu instanceof HTMLDetailsElement) menu.open = false;
      for (const id of ["sandbox-stop", "sandbox-hibernate"]) {
        const dlg = scope.querySelector(`#${CSS.escape(id)}, [data-cw-stashed-id="${CSS.escape(id)}"]`) || document.getElementById(id);
        if (dlg instanceof HTMLDialogElement && dlg.open) dlg.close();
      }
      inlineError = "";
      if (suspendError) { suspendError.hidden = true; suspendError.textContent = ""; }

      if (action === "suspend") {
        clearResumeGuard();
        lifecycleFlow = "suspending";
        const nowLabel = `Paused at ${new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`;
        suspendedLiveAt = nowLabel;
        syncSleepOverlayContent("suspended", lastObservation?.value?.detail, lastObservation?.value?.lifecycle);
        // Capture the live viewport before detaching sockets so Cryo-Frost
        // freezes the exact current view with zero jump, then pause transports.
        suspendScreen?.freeze(() => {
          if (lifecycleFlow === "idle" && lastObservation?.value?.lifecycle?.suspended) {
            suspendResumeBtn?.focus({ preventScroll: true });
          }
        });
        if (lastObservation) report(lastObservation.available, lastObservation.value);

        try {
          const result = await postLifecycle(actionUrl, body);
          if (!result.ok) throw new Error(result.message || "Could not suspend this Sandbox. Try again.");
          await refreshNow();
          if (lifecycleFlow === "suspending") {
            lifecycleFlow = "idle";
            if (lastObservation) report(lastObservation.available, lastObservation.value);
          }
          if (suspendOverlay && !suspendOverlay.hidden && suspendOverlay.dataset.sleepMode === "suspended") {
            suspendResumeBtn?.focus({ preventScroll: true });
          }
        } catch (error) {
          clearResumeGuard();
          lifecycleFlow = "idle";
          suspendedLiveAt = "";
          inlineError = error instanceof Error && error.message
            ? error.message : "Could not suspend this Sandbox. Try again.";
          suspendScreen?.thaw();
          if (lastObservation) report(lastObservation.available, lastObservation.value);
          void refreshNow();
        }
        return;
      }

      if (action === "resume") {
        clearResumeGuard();
        lifecycleFlow = "resuming";
        document.body.dispatchEvent(new CustomEvent("codewire:live:ensure"));
        if (lastObservation) observe(lastObservation.available, lastObservation.value);
        try {
          const result = await postLifecycle(actionUrl, body);
          if (!result.ok) throw new Error(result.message || "Could not resume this Sandbox. Try again.");
          suspendedLiveAt = "";
          await refreshNow();
          // If the guest daemon's wake report has not cleared suspended_at yet
          // (e.g. a quick Suspend -> Resume below WAKE_GAP), stay in "resuming"
          // until the live-state event arrives with !suspended, bounded by a
          // one-shot safety timeout so the control can never wedge (#6996).
          if (lifecycleFlow === "resuming") {
            document.body.dispatchEvent(new CustomEvent("codewire:live:ensure"));
            startResumeGuard();
          }
        } catch (error) {
          clearResumeGuard();
          lifecycleFlow = "idle";
          if (suspendError) {
            suspendError.textContent = error instanceof Error && error.message
              ? error.message : "Could not resume this Sandbox. Try again.";
            suspendError.hidden = false;
          }
          if (lastObservation) observe(lastObservation.available, lastObservation.value);
        }
        return;
      }

      if (action === "hibernate") {
        clearResumeGuard();
        const wasSuspended = lastObservation?.value?.lifecycle?.suspended === true;
        lifecycleFlow = "hibernating";
        syncSleepOverlayContent("hibernating", lastObservation?.value?.detail, lastObservation?.value?.lifecycle);
        // If already suspended, reuse the frozen Cryo-Frost canvas with zero jump;
        // if running, freeze the active pane before detaching transports (#7010).
        suspendScreen?.freeze();
        if (lastObservation) report(lastObservation.available, lastObservation.value);
        try {
          const result = await postLifecycle(actionUrl, body);
          if (!result.ok) throw new Error(result.message || "Could not hibernate this Sandbox. Try again.");
          lifecycleFlow = "idle";
          await refreshNow();
        } catch (error) {
          lifecycleFlow = "idle";
          const msg = error instanceof Error && error.message
            ? error.message : "Could not hibernate this Sandbox. Try again.";
          if (wasSuspended && suspendError) {
            suspendError.textContent = msg;
            suspendError.hidden = false;
            syncSleepOverlayContent("suspended", lastObservation?.value?.detail, lastObservation?.value?.lifecycle);
          } else {
            inlineError = msg;
            suspendScreen?.thaw();
          }
          if (lastObservation) report(lastObservation.available, lastObservation.value);
          void refreshNow();
        }
        return;
      }

      if (action === "restart") {
        clearResumeGuard();
        lifecycleFlow = "restarting-stop";
        restartPendingStart = true;
        restartCsrf = body.get("_csrf") || "";
        suspendScreen?.clear();
        if (lastObservation) report(lastObservation.available, lastObservation.value);
        try {
          const result = await postLifecycle(actionUrl, body);
          if (!result.ok) throw new Error(result.message || "Could not restart this Sandbox. Try again.");
          if (result.payload?.status === "starting") {
            restartPendingStart = false;
            lifecycleFlow = "idle";
            document.dispatchEvent(new CustomEvent("codewire:setup-start", { detail: { environmentId, waking: false } }));
          } else {
            lifecycleFlow = "idle";
          }
          onResult?.(true, "");
          await refreshNow();
        } catch (error) {
          restartPendingStart = false;
          lifecycleFlow = "idle";
          const msg = error instanceof Error && error.message
            ? error.message : "Could not restart this Sandbox. Try again.";
          inlineError = msg;
          onResult?.(false, msg);
          if (lastObservation) report(lastObservation.available, lastObservation.value);
          void refreshNow();
        }
        return;
      }

      if (action === "stop") {
        clearResumeGuard();
        lifecycleFlow = "stopping";
        suspendScreen?.clear();
        if (lastObservation) report(lastObservation.available, lastObservation.value);
        try {
          const result = await postLifecycle(actionUrl, body);
          if (!result.ok) throw new Error(result.message || "Could not stop this Sandbox. Try again.");
          lifecycleFlow = "idle";
          await refreshNow();
        } catch (error) {
          lifecycleFlow = "idle";
          inlineError = error instanceof Error && error.message
            ? error.message : "Could not stop this Sandbox. Try again.";
          if (lastObservation) report(lastObservation.available, lastObservation.value);
          void refreshNow();
        }
        return;
      }

      // action === "start" (cold start or wake from hibernated)
      clearResumeGuard();
      const fromHibernated = lastObservation?.value?.lifecycle?.hibernated === true
        || suspendOverlay?.dataset.sleepMode === "hibernated";
      lifecycleFlow = fromHibernated ? "waking" : "starting";
      if (!fromHibernated) {
        document.dispatchEvent(new CustomEvent("codewire:setup-start", { detail: { environmentId, waking: false } }));
      }
      if (lastObservation) report(lastObservation.available, lastObservation.value);
      try {
        const result = await postLifecycle(actionUrl, body);
        if (!result.ok) throw new Error(result.message || "Could not start this Sandbox. Try again.");
        if (fromHibernated) {
          suspendScreen?.clear();
          document.dispatchEvent(new CustomEvent("codewire:setup-start", { detail: { environmentId, waking: true } }));
        }
        lifecycleFlow = "idle";
        await refreshNow();
      } catch (error) {
        lifecycleFlow = "idle";
        const msg = error instanceof Error && error.message
          ? error.message : "Could not start this Sandbox. Try again.";
        if (fromHibernated && suspendError) {
          suspendError.textContent = msg;
          suspendError.hidden = false;
        } else {
          inlineError = msg;
        }
        if (lastObservation) report(lastObservation.available, lastObservation.value);
      }
    }

    // 1-click Restart to upgrade from the Agent tab or other workspace controls (#7066).
    document.addEventListener("codewire:sandbox-restart", (event) => {
      if (!observesDetail || event.detail?.environmentId !== environmentId) return;
      event.preventDefault();
      const onResult = typeof event.detail?.onResult === "function" ? event.detail.onResult : null;
      if (lifecycleFlow !== "idle" || restartPendingStart || submissionPending
        || heading.dataset.observationAvailable !== "true") {
        onResult?.(false, "Another Sandbox action is already in progress.");
        return;
      }
      clearActionBanner();
      const body = new URLSearchParams({
        _csrf: event.detail?.csrf || root.querySelector('[name="_csrf"]')?.value || "",
        environment_id: environmentId,
        return_to: "detail",
      });
      void submitLifecycle(`/${encodeURIComponent(slug)}/_actions/sandboxes/restart`, body, "restart", onResult);
    }, { signal: mountSignal });

    // Intercept sidebar rail actions for the currently open Sandbox so they run
    // in-place instead of triggering a full-page reload (#7010).
    document.addEventListener("codewire:rail-action", (event) => {
      if (!observesDetail || event.detail?.id !== environmentId) return;
      const action = event.detail?.action;
      if (!["suspend", "resume", "hibernate", "stop", "start"].includes(action)) return;
      if (lifecycleFlow !== "idle" || submissionPending || heading.dataset.observationAvailable !== "true") {
        event.preventDefault();
        return;
      }
      event.preventDefault();
      clearActionBanner();
      const body = new URLSearchParams({
        _csrf: event.detail.csrf || root.querySelector('[name="_csrf"]')?.value || "",
        environment_id: environmentId,
        return_to: "detail",
      });
      void submitLifecycle(`/${encodeURIComponent(slug)}/_actions/sandboxes/${encodeURIComponent(action)}`, body, action);
    }, { signal: mountSignal });

    document.addEventListener("submit", (event) => {
      if (!observesDetail || !(event.target instanceof HTMLFormElement) || !scope.contains(event.target)) return;
      const submit = event.submitter;
      if (!(submit instanceof HTMLButtonElement) || !submit.matches("[data-sandbox-action]")) return;
      const action = submit.dataset.sandboxAction;
      if (["suspend", "resume", "hibernate", "stop", "start"].includes(action)) {
        if (lifecycleFlow !== "idle" || submissionPending || submit.disabled
          || submit.getAttribute("aria-disabled") === "true"
          || heading.dataset.observationAvailable !== "true") {
          event.preventDefault();
          return;
        }
        event.preventDefault();
        clearActionBanner();
        const body = new URLSearchParams();
        for (const [key, val] of new FormData(event.target).entries()) {
          if (typeof val === "string") body.append(key, val);
        }
        void submitLifecycle(event.target.action, body, action);
        return;
      }
      if (submissionPending || submit.disabled || heading.dataset.observationAvailable !== "true") {
        event.preventDefault();
        return;
      }
      // Review resize only prepares a plan; it is not a lifecycle mutation.
      if (action !== "delete") return;
      clearActionBanner();
      submissionPending = true;
      // Disable controls on the next task without falsely flashing "unavailable".
      setTimeout(() => {
        if (event.defaultPrevented) submissionPending = false;
        if (!disposed && root.isConnected && lastObservation) observe(lastObservation.available, lastObservation.value);
      }, 0);
    }, { signal: mountSignal });
    const handle = {
      dispose() {
        if (disposed) return;
        disposed = true;
        paused = true;
        clearActionBanner();
        clearResumeGuard();
        invalidate();
        disposeController.abort();
        mountedReadiness.delete(root);
      },
    };
    mountedReadiness.set(root, handle);
    report(false);
    void refresh();
    return handle;
  }
  globalThis.CodewireTerminalReadiness = { mount };
  document.querySelectorAll("[data-terminal-readiness]").forEach(mount);
})();
