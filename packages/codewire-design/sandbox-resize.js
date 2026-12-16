(() => {
  "use strict";
  const P = globalThis.CodewireTerminalProtocol;
  if (!P) return;
  const operationId = (value) => typeof value === "string" && /^[0-9a-f]{32}$/.test(value);
  const resources = (value) => P.closed(value, ["cpuMillicores", "memoryMib", "diskGib"])
    && [["cpuMillicores", 100, 128000], ["memoryMib", 128, 1048576], ["diskGib", 1, 16384]]
      .every(([key, min, max]) => Number.isSafeInteger(value[key]) && value[key] >= min && value[key] <= max);
  const equalResources = (left, right) => resources(left) && resources(right)
    && ["cpuMillicores", "memoryMib", "diskGib"].every((key) => left[key] === right[key]);
  const validAttempt = (value) => P.closed(value, ["version", "requestId", "desiredResources", "allowRestart", "force", "operationId"])
    && value.version === 1 && operationId(value.requestId) && resources(value.desiredResources)
    && typeof value.allowRestart === "boolean" && typeof value.force === "boolean"
    && (!value.force || value.allowRestart) && (value.operationId === null || operationId(value.operationId));
  const validPlan = (value, actor, environment, desired) => P.closed(value,
    ["accountId", "environmentId", "requestId", "previousResources", "desiredResources", "mode", "restartRequired", "sessionsWillTerminate", "activeSessionCount"])
    && value.accountId === actor && value.environmentId === environment && operationId(value.requestId)
    && resources(value.previousResources) && equalResources(value.desiredResources, desired)
    && ["noop", "apply-on-start", "in-place", "restart"].includes(value.mode)
    && value.restartRequired === (value.mode === "restart")
    && Number.isSafeInteger(value.activeSessionCount) && value.activeSessionCount >= 0 && value.activeSessionCount <= 1000000
    && value.sessionsWillTerminate === (value.restartRequired && value.activeSessionCount > 0);
  const validOperation = (value, actor, environment, attempt) => P.closed(value,
    ["accountId", "environmentId", "operationId", "requestId", "desiredResources", "policy", "state"])
    && value.accountId === actor && value.environmentId === environment && operationId(value.operationId)
    && (attempt.operationId === null || value.operationId === attempt.operationId)
    && value.requestId === attempt.requestId && equalResources(value.desiredResources, attempt.desiredResources)
    && value.policy === (attempt.allowRestart ? "allow-restart" : "live-only")
    && ["pending", "applying", "restarting", "completed", "failed"].includes(value.state);
  // Same units as the choices and the Sandbox's resources line.
  const memory = (mib) => mib % 1024 === 0 ? `${mib / 1024} GiB` : `${mib} MiB`;
  const describe = (value) => `${value.cpuMillicores / 1000} vCPU · ${memory(value.memoryMib)} memory · ${value.diskGib} GiB disk`;

  // The one refusal Review explains: setup still owns the running Sandbox.
  // Only its closed code is read; server text is never shown.
  class SetupInProgress extends Error {}
  async function boundedJson(response) {
    const refusal = response.status === 409;
    if ((!response.ok && !refusal) || response.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
      await response.body?.cancel();
      throw new Error("Resize response unavailable");
    }
    const reader = response.body?.getReader();
    if (!reader) throw new Error("Resize response unavailable");
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let text = "";
    let size = 0;
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.length;
      if (size > 2048) { await reader.cancel(); throw new Error("Resize response unavailable"); }
      text += decoder.decode(part.value, { stream: true });
    }
    const value = JSON.parse(text + decoder.decode());
    if (response.ok) return value;
    throw P.closed(value, ["error"]) && value.error === "setup-in-progress"
      ? new SetupInProgress("Setup is still running") : new Error("Resize response unavailable");
  }

  const mountedResize = new WeakMap();

  function mount(dialog) {
    if (mountedResize.has(dialog)) return mountedResize.get(dialog);
    const disposeController = new AbortController();
    const { signal: mountSignal } = disposeController;
    const workspace = dialog.closest(".cw-workspace") || document;
    const actor = dialog.dataset.resizeAccountId;
    const environment = dialog.dataset.resizeEnvironmentId;
    const slug = dialog.dataset.resizeOrgSlug;
    if (!P.accountId(actor) || !P.uuid.test(environment || "")
      || !/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug || "") || slug.length < 3 || slug.length > 48) return;
    const base = `/${encodeURIComponent(slug)}/${environment}`;
    const storageKey = `codewire.resize.v1:${actor}:${slug}:${environment}`;
    const planForm = dialog.querySelector("[data-resize-plan-form]");
    const applyForm = dialog.querySelector("[data-resize-apply-form]");
    const content = dialog.querySelector("[data-resize-content]");
    const review = dialog.querySelector("[data-resize-plan]");
    const status = dialog.querySelector("[data-resize-status]");
    const observeButton = dialog.querySelector("[data-resize-observe]");
    const inputs = dialog.querySelector("[data-resize-inputs]");
    const consents = dialog.querySelector("[data-resize-consents]");
    const opener = workspace.querySelector("[data-resize-open]");
    const back = dialog.querySelector("[data-resize-back]");
    const cancel = dialog.querySelector("[data-resize-cancel]");
    const done = dialog.querySelector("[data-resize-done]");
    const reviewButton = dialog.querySelector("[data-resize-review]");
    const applyButton = dialog.querySelector("[data-resize-apply]");
    if (!planForm || !applyForm || !content || !review || !status || !observeButton || !inputs || !consents
      || !back || !cancel || !done || !reviewButton || !applyButton) return;
    let plan = null;
    let attempt = null;
    let result = false;
    let storageBlocked = false;
    let eligible = false;
    let busy = null;
    let epoch = 0;
    let timer = null;
    const RETRY_FIRST_MS = 5000;
    const RETRY_MAX_MS = 60000;
    let retryDelay = 0;
    // An event that arrives during a request asks for one more read after it.
    let owed = false;
    const locked = () => storageBlocked || attempt !== null;
    const isOpen = () => dialog.open || Boolean(content.closest("dialog[open]"));
    const embedded = () => content.closest("dialog") !== dialog;
    // Choosing and reviewing are editor steps (Cancel plus one primary action,
    // and Back while reviewing). A submitted change and its outcome are
    // read-only, so they offer Done.
    const step = () => locked() ? "pending" : result ? "result" : plan ? "review" : "choose";
    const firstControl = () => ({ review: back, choose: inputs.disabled ? (embedded() ? done : cancel) : inputs.elements[0] })[step()] || done;
    const notify = () => document.dispatchEvent(new CustomEvent("codewire:resize-mutation-status", {
      detail: { environmentId: environment, locked: locked() },
    }));
    function controls() {
      if (opener) {
        opener.hidden = false;
        // Recovery must remain inspectable even when lifecycle mutation is
        // locked or the last readiness observation is unavailable.
        opener.disabled = !locked() && !eligible;
      }
      inputs.disabled = !eligible || !!busy || locked();
      consents.disabled = !eligible || !!busy || locked() || plan === null;
      content.inert = !!busy;
      content.setAttribute("aria-busy", String(!!busy));
      observeButton.hidden = attempt?.operationId == null;
      // A pressed action waits as aria-disabled: disabling it would drop its keyboard focus (#4533). The
      // handlers already ignore presses while busy.
      observeButton.setAttribute("aria-disabled", String(!!busy));
      const current = step();
      planForm.hidden = current === "review" || current === "result";
      back.hidden = current !== "review";
      cancel.hidden = embedded() || (current !== "choose" && current !== "review");
      done.hidden = current !== "pending" && current !== "result";
      reviewButton.hidden = current !== "choose";
      reviewButton.disabled = !eligible || locked();
      reviewButton.setAttribute("aria-disabled", String(!!busy));
      applyButton.hidden = current !== "review";
      applyButton.disabled = !eligible || locked() || plan === null;
      applyButton.setAttribute("aria-disabled", String(!!busy));
    }
    function unresolved() {
      review.hidden = true;
      status.textContent = storageBlocked
        ? "A previous resize cannot be safely recovered from this tab's storage. Resize and lifecycle actions are paused. No resize was retried."
        : attempt.operationId === null
          ? `The resize outcome is unknown. Keep request ${attempt.requestId} for operator reconciliation. Reopening or reloading will not retry it or unlock another change.`
          : "Resize submitted. Check its operation status; requested resources are not proof that they were applied.";
      controls();
    }
    function save(value) {
      const encoded = JSON.stringify(value);
      if (!validAttempt(value) || encoded.length > 1024) throw new Error("Invalid resize attempt");
      sessionStorage.setItem(storageKey, encoded);
      if (sessionStorage.getItem(storageKey) !== encoded) throw new Error("Resize storage unavailable");
    }
    try {
      const encoded = sessionStorage.getItem(storageKey);
      if (encoded !== null) {
        if (encoded.length > 1024) throw new Error("Invalid resize attempt");
        attempt = JSON.parse(encoded);
        if (!validAttempt(attempt)) throw new Error("Invalid resize attempt");
      }
    } catch { attempt = null; storageBlocked = true; }
    dialog.dataset.resizeEnhanced = "true";
    notify();
    if (locked()) unresolved();
    controls();

    function invalidate() {
      epoch += 1;
      clearTimeout(timer);
      timer = null;
      owed = false;
      busy?.abort();
      busy = null;
      controls();
    }
    async function request(url, init, accept, unavailable) {
      if (busy || !isOpen() || document.hidden) return;
      const version = ++epoch;
      const controller = new AbortController();
      busy = controller;
      controls();
      const timeout = setTimeout(() => controller.abort(), 10000);
      try {
        const response = await fetch(url, { ...init, credentials: "same-origin", cache: "no-store",
          redirect: "error", signal: controller.signal });
        const value = await boundedJson(response);
        if (version === epoch && isOpen() && !document.hidden && content.isConnected) accept(value);
      } catch (error) {
        if (version === epoch && isOpen() && content.isConnected) unavailable(error);
      } finally {
        clearTimeout(timeout);
        if (busy === controller) busy = null;
        if (version === epoch) controls();
      }
    }
    const selectedResources = () => ({ cpuMillicores: Number(planForm.elements.cpu_millicores.value),
      memoryMib: Number(planForm.elements.memory_mb.value), diskGib: Number(planForm.elements.disk_gb.value) });
    const body = (desired) => new URLSearchParams({ _csrf: planForm.elements._csrf.value, account_id: actor,
      cpu_millicores: String(desired.cpuMillicores), memory_mb: String(desired.memoryMib), disk_gb: String(desired.diskGib) });
    function observe(value) {
      if (!attempt || !validOperation(value, actor, environment, attempt)) throw new Error("Invalid resize operation");
      attempt = { ...attempt, operationId: value.operationId };
      try { save(attempt); } catch { storageBlocked = true; }
      if (["completed", "failed"].includes(value.state) && !storageBlocked) {
        try {
          sessionStorage.removeItem(storageKey);
          if (sessionStorage.getItem(storageKey) !== null) throw new Error("Resize storage unavailable");
          attempt = null;
          plan = null;
          result = true;
          review.hidden = true;
          notify();
          status.textContent = value.state === "completed"
            ? "Resize completed. Current resources are shown when Sandbox status refreshes."
            : "The resize operation failed. Current resources are shown when Sandbox status refreshes; nothing was retried.";
          controls();
          const host = content.closest("dialog") || dialog;
          if (!host.contains(document.activeElement) || document.activeElement === observeButton) done.focus();
        } catch { storageBlocked = true; unresolved(); }
      } else {
        status.textContent = `Resize ${value.state}. Requested: ${describe(value.desiredResources)}. Current resources remain source-owned Sandbox status.`;
        if (storageBlocked) unresolved();
      }
    }
    // The live stream says when this Sandbox's resize changes (#4762), so the
    // operation is read on its events and on resync. Only a failed read is
    // retried by time, with backoff, since no event may follow.
    async function poll() {
      if (!attempt?.operationId || storageBlocked || !isOpen() || document.hidden) return;
      if (busy) { owed = true; return; }
      clearTimeout(timer);
      timer = null;
      let failed = false;
      await request(`${base}/_fragments/resize-operation?${new URLSearchParams({ account_id: actor, operation_id: attempt.operationId })}`,
        { headers: { Accept: "application/json" } }, observe,
        () => { failed = true; status.textContent = "Resize status is unavailable. The submitted change stays locked; nothing was retried."; });
      if (!attempt?.operationId || storageBlocked || !isOpen() || document.hidden) return;
      retryDelay = failed ? Math.min(retryDelay ? retryDelay * 2 : RETRY_FIRST_MS, RETRY_MAX_MS) : 0;
      if (owed) { owed = false; void poll(); }
      else if (failed) timer = setTimeout(retryAfterFailure, retryDelay);
    }
    function retryAfterFailure() {
      timer = null;
      void poll();
    }
    planForm.addEventListener("input", () => { plan = null; review.hidden = true; controls(); });
    planForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!eligible || busy || locked()) return;
      const desired = selectedResources();
      if (!resources(desired)) return;
      plan = null;
      review.hidden = true;
      // Enter in a field submits too; the fields go inert while busy, so Review, which waits, takes focus.
      if (content.contains(document.activeElement)) reviewButton.focus();
      status.textContent = "Reviewing proposed resources…";
      void request(`${base}/_actions/resize/plan`, { method: "POST", headers: { Accept: "application/json" }, body: body(desired) }, (value) => {
        if (!validPlan(value, actor, environment, desired)) throw new Error("Invalid resize plan");
        plan = value;
        applyForm.reset();
        content.querySelector("[data-resize-summary]").textContent = `${describe(value.previousResources)} → ${describe(value.desiredResources)}`;
        content.querySelector("[data-resize-mode]").textContent = ({ noop: "These resources are already requested.",
          "apply-on-start": "The requested resources will be used when the Sandbox starts.",
          "in-place": "This change can be applied without restarting the Sandbox.",
          restart: `This change requires a restart. ${value.activeSessionCount} active terminal session(s) were observed.` })[value.mode];
        content.querySelector("[data-resize-disk-warning]").hidden = value.desiredResources.diskGib <= value.previousResources.diskGib;
        content.querySelector("[data-resize-restart-consent]").hidden = !value.restartRequired;
        content.querySelector("[data-resize-session-consent]").hidden = !value.sessionsWillTerminate;
        consents.hidden = !value.restartRequired && !value.sessionsWillTerminate;
        review.hidden = false;
        status.textContent = "Review complete. Nothing has been applied. The server will recheck this change and its required consent.";
        controls();
        (embedded() ? content.closest("dialog")?.querySelector("[data-workspace-back]") || applyButton : back).focus();
      }, (error) => {
        plan = null;
        status.textContent = error instanceof SetupInProgress
          ? "Setup is still running. Nothing was applied. You can resize when it finishes."
          : "The resize could not be reviewed. Nothing was applied. Check current status before reviewing again.";
      });
    });
    // Back returns to the chosen values without a request.
    function chooseAgain(message) {
      plan = null;
      review.hidden = true;
      status.textContent = message;
      controls();
      firstControl().focus();
    }
    back.addEventListener("click", () => { if (plan && !busy && !locked()) chooseAgain(""); });
    applyForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!eligible || busy || locked() || !plan || !equalResources(plan.desiredResources, selectedResources())) return;
      const allowRestart = plan.restartRequired && applyForm.elements.allow_restart.checked;
      const force = plan.sessionsWillTerminate && applyForm.elements.force.checked;
      if ((plan.restartRequired && !allowRestart) || (plan.sessionsWillTerminate && !force)) {
        status.textContent = "Confirm the required restart and terminal-session consequences before applying.";
        return;
      }
      const candidate = { version: 1, requestId: plan.requestId, desiredResources: { ...plan.desiredResources },
        allowRestart, force, operationId: null };
      try { save(candidate); } catch { storageBlocked = true; notify(); unresolved(); done.focus(); return; }
      attempt = candidate;
      plan = null;
      notify();
      unresolved();
      done.focus();
      const payload = body(candidate.desiredResources);
      payload.set("request_id", candidate.requestId);
      payload.set("allow_restart", String(candidate.allowRestart));
      payload.set("force", String(candidate.force));
      // Events that arrive while Apply runs have no operation to match yet,
      // so the operation is read once when Apply answers.
      void request(`${base}/_actions/resize/apply`, { method: "POST", headers: { Accept: "application/json" }, body: payload }, observe, unresolved)
        .then(() => { void poll(); });
    });
    observeButton.addEventListener("click", () => { void poll(); });
    const onOpen = () => {
      if (plan && !equalResources(plan.desiredResources, selectedResources())) {
        chooseAgain("The current resources changed while Resize was closed. Review the requested resources again before applying.");
      }
      if (locked()) unresolved();
      controls();
      if (attempt?.operationId) void poll();
    };
    // A finished outcome is read once; reopening starts a new choice.
    const onClose = () => {
      if (result) { result = false; status.textContent = ""; }
      invalidate();
    };
    dialog.addEventListener("codewire:dialog-open", onOpen, { signal: mountSignal });
    dialog.addEventListener("codewire:resize-embed-open", onOpen, { signal: mountSignal });
    dialog.addEventListener("close", onClose, { signal: mountSignal });
    dialog.addEventListener("codewire:resize-embed-close", onClose, { signal: mountSignal });
    window.addEventListener("pagehide", invalidate, { signal: mountSignal });
    window.addEventListener("pageshow", (event) => { if (event.persisted && attempt?.operationId) void poll(); }, { signal: mountSignal });
    document.addEventListener("visibilitychange", () => { if (document.hidden) invalidate(); else if (attempt?.operationId) void poll(); }, { signal: mountSignal });
    document.body.addEventListener("codewire:live:resize", (event) => {
      if (event.detail?.environment === environment) void poll();
    }, { signal: mountSignal });
    document.body.addEventListener("codewire:live:resync", () => { void poll(); }, { signal: mountSignal });
    document.addEventListener("codewire:sandbox-status", (event) => {
      if (event.detail?.environmentId !== environment) return;
      eligible = event.detail.available === true && event.detail.actionsAllowed === true && event.detail.pending === false
        && event.detail.setupRunning !== true;
      controls();
    }, { signal: mountSignal });
    // Readiness may have reported before this script arrived.
    document.dispatchEvent(new CustomEvent("codewire:sandbox-status-request", { detail: { environmentId: environment } }));
    const handle = {
      dispose() {
        invalidate();
        disposeController.abort();
        mountedResize.delete(dialog);
      },
    };
    mountedResize.set(dialog, handle);
    return handle;
  }
  globalThis.CodewireSandboxResize = { mount };
  document.querySelectorAll("dialog[data-resize-account-id]").forEach(mount);
})();
