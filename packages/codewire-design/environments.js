(() => {
  const draftPrefix = "codewire.create-selections.v1:";
  const draftActorKey = "codewire.create-draft-actor.v1";
  const pendingCreateKey = `${draftPrefix}pending-create`;
  const draftLimit = 512 * 1024;
  const draftStates = new WeakMap();
  const optionStates = new WeakMap();
  const projectEnvStates = new WeakMap();
  // Create choices and GitHub repositories retry a transient failure (no
  // response, a timeout, a 5xx or a rate limit) twice before offering Retry;
  // a definite failure is shown at once.
  const transientRetryDelays = [1_000, 3_000];
  const SECRET_PROJECT_ENV_COPY = {
    en: {
      loading: "Loading project environments…",
      retrying: (attempt, total) => `Project environments did not load. Retrying (${attempt} of ${total})…`,
      failed: "Project environments could not be loaded. Retry or continue with project defaults.",
      unavailable: "The selected secret project is unavailable. Reload before selecting an environment.",
      retry: "Retry",
    },
    ja: {
      loading: "プロジェクト環境を読み込み中…",
      retrying: (attempt, total) => `プロジェクト環境を読み込めませんでした。再試行中（${attempt}/${total}）…`,
      failed: "プロジェクト環境を読み込めませんでした。再試行するか、プロジェクトのデフォルトのまま続行してください。",
      unavailable: "選択したシークレットプロジェクトは利用できません。環境を選択する前に再読み込みしてください。",
      retry: "再試行",
    },
    "zh-CN": {
      loading: "正在加载项目环境…",
      retrying: (attempt, total) => `无法加载项目环境。正在重试（第 ${attempt}/${total} 次）…`,
      failed: "无法加载项目环境。请重试或继续使用项目默认设置。",
      unavailable: "所选密钥项目不可用。选择环境前请重新加载。",
      retry: "重试",
    },
  };
  const secretProjectEnvCopy = () => {
    const lang = (document.documentElement.lang || "en").trim();
    if (lang.startsWith("ja")) return SECRET_PROJECT_ENV_COPY.ja;
    if (lang.startsWith("zh")) return SECRET_PROJECT_ENV_COPY["zh-CN"];
    return SECRET_PROJECT_ENV_COPY.en;
  };
  const canonicalId = (value) => typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value) && value !== "00000000-0000-0000-0000-000000000000";
  // Account and organization IDs are opaque (currently 32 hex bytes), not UUIDs.
  const opaqueId = (value) => typeof value === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(value);
  const actorId = opaqueId;
  const organizationId = opaqueId;
  const exactKeys = (value, keys) => value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
  const draftNumber = (value, minimum, maximum) => typeof value === "string" && /^\d{1,7}$/.test(value) && Number(value) >= minimum && Number(value) <= maximum;
  // Empty uses the saved configuration's default lifetime. "0", "infinity"
  // and "∞" meant the same in older input and drafts; they are still read,
  // but never written back.
  const defaultTtl = (value) => ["", "0", "infinity", "∞"].includes(value.trim().toLocaleLowerCase());
  const draftTtl = (value) => {
    if (["", "0", "infinity"].includes(value)) return true;
    if (typeof value !== "string" || value.length > 10) return false;
    const match = value.match(/^(\d+)([smhd]?)$/);
    const seconds = match && Number(match[1]) * ({ s: 1, m: 60, h: 3600, d: 86400, "": 60 }[match[2]]);
    return seconds >= 60 && seconds <= 31_536_000;
  };
  const draftIdle = (value) => {
    if (typeof value !== "string" || value.length > 16) return false;
    const trimmed = value.trim().toLowerCase();
    if (["", "off", "false", "0", "on", "true"].includes(trimmed)) return true;
    const match = trimmed.match(/^(?:(\d{1,9})d)?(?:(\d{1,9})h)?(?:(\d{1,9})m)?(?:(\d{1,9})s)?$/);
    if (!match || !match[0]) return false;
    const seconds = (Number(match[1] || 0) * 86400)
      + (Number(match[2] || 0) * 3600)
      + (Number(match[3] || 0) * 60)
      + Number(match[4] || 0);
    return seconds >= 300 && seconds <= 604_800;
  };
  const safeStoredRepositoryUrl = (raw) => {
    if (!raw || /[?#\u0000-\u001f\u007f]/.test(raw)) return "";
    const authority = raw.match(/^([a-z][a-z0-9+.-]*):\/\/([^/]*)/i);
    if (authority && authority[2].includes("@")) {
      const user = authority[2].slice(0, authority[2].lastIndexOf("@"));
      if (!(["ssh", "git+ssh"].includes(authority[1].toLowerCase()) && user === "git")) return "";
    } else if (!authority && raw.includes("@") && !/^git@[^:]+:.+$/.test(raw)) return "";
    return raw;
  };
  const authoredText = (value, limit) => typeof value === "string" && value.length <= limit;
  const validAuthored = (value) => {
    const idleKeys = ["idle_stop", "idle_suspend", "idle_hibernate"].filter((key) => Object.hasOwn(value, key));
    return exactKeys(value, ["name", "image", "install_command", "startup_script", "repositories", "port_rows", "ttl", ...idleKeys])
    && authoredText(value.name, 128) && authoredText(value.image, 2048)
    && authoredText(value.install_command, 16384) && authoredText(value.startup_script, 16384)
    && authoredText(value.ttl, 64)
    && idleKeys.every((key) => authoredText(value[key], 32))
    && Array.isArray(value.repositories) && value.repositories.length <= 108
    && value.repositories.every((row) => exactKeys(row, ["url", "branch", "mount"])
      && authoredText(row.url, 4096) && safeStoredRepositoryUrl(row.url) === row.url
      && authoredText(row.branch, 512) && authoredText(row.mount, 512))
    && Array.isArray(value.port_rows) && value.port_rows.length <= 16
    && value.port_rows.every((row) => exactKeys(row, ["port", "label", "access"])
      && authoredText(row.port, 16) && authoredText(row.label, 22)
      && ["creator", "org_members", "public"].includes(row.access));
  };
  const validDraft = (draft) => {
    const hasAuthored = exactKeys(draft, ["version", "actor", "organization", "draft", "saved_at", "selections", "authored"]);
    if (!(hasAuthored || exactKeys(draft, ["version", "actor", "organization", "draft", "saved_at", "selections"])) || draft.version !== 1 || !actorId(draft.actor) || !organizationId(draft.organization) || !canonicalId(draft.draft) || !Number.isSafeInteger(draft.saved_at) || draft.saved_at < 0 || draft.saved_at > Date.now()) return false;
    const value = draft.selections;
    const hasProjectEnvironment = Object.hasOwn(value, "secret_project_environment");
    const idleSelectionKeys = ["idle_stop", "idle_suspend", "idle_hibernate"].filter((key) => Object.hasOwn(value, key));
    const selectionKeys = [
      "preset_id", "cpu", "memory", "disk", "ttl", ...idleSelectionKeys, "isolation_tier", "ports", "secret_project",
      ...(hasProjectEnvironment ? ["secret_project_environment"] : []),
      "credential_profile", "include_org_secrets", "include_user_secrets",
    ];
    if (!exactKeys(value, selectionKeys)) return false;
    if (!(value.preset_id === "" || canonicalId(value.preset_id)) || !draftNumber(value.cpu, 100, 128000) || !draftNumber(value.memory, 128, 1048576) || !draftNumber(value.disk, 1, 16384) || !draftTtl(value.ttl) || !idleSelectionKeys.every((key) => draftIdle(value[key])) || !["standard", "gvisor", "confidential"].includes(value.isolation_tier)) return false;
    if (!Array.isArray(value.ports) || value.ports.length > 16 || value.ports.some((port) => !exactKeys(port, ["port", "access"]) || !draftNumber(port.port, 1, 65535) || !["creator", "org_members", "public"].includes(port.access))) return false;
    const projectEnvironment = hasProjectEnvironment ? value.secret_project_environment : "";
    if (!(value.secret_project === "" || canonicalId(value.secret_project)) || !(projectEnvironment === "" || (value.secret_project !== "" && canonicalId(projectEnvironment))) || typeof value.credential_profile !== "string" || typeof value.include_org_secrets !== "boolean" || typeof value.include_user_secrets !== "boolean") return false;
    if (value.credential_profile !== "") {
      const parts = value.credential_profile.split("@");
      // Revision bytes stay decimal text, including values beyond JS Number.
      if (parts.length !== 2 || !canonicalId(parts[0]) || !/^[1-9]\d{0,18}$/.test(parts[1]) || BigInt(parts[1]) > 9223372036854775807n) return false;
    }
    return !hasAuthored || validAuthored(draft.authored);
  };
  const draftStatus = (form, message, announce = false) => {
    const status = form.querySelector("[data-create-draft-status]");
    if (status) {
      status.textContent = message;
      if (announce) status.setAttribute("role", "alert");
      else status.removeAttribute("role");
    }
  };
  const hasUnstoredRepositoryUrl = (form) => Array.from(form.querySelectorAll('[name^="repo_url_"]'))
    .some((field) => safeStoredRepositoryUrl(field.value) !== field.value);
  const draftKey = (draft) => `${draftPrefix}${draft.actor}:${draft.organization}:${draft.draft}`;
  const clearOwnedDrafts = () => {
    try {
      const storage = window.sessionStorage;
      const keys = [];
      for (let index = 0; index < storage.length; index += 1) {
        const key = storage.key(index);
        if (key?.startsWith(draftPrefix)) keys.push(key);
      }
      keys.forEach((key) => storage.removeItem(key));
    } catch { /* Storage denial must not block the form. */ }
  };
  const reconcileDraftActor = (actor) => {
    try {
      const storage = window.sessionStorage;
      const previous = storage.getItem(draftActorKey);
      if (previous && previous !== actor) clearOwnedDrafts();
      storage.setItem(draftActorKey, actor);
    } catch { /* A storage-denied form remains usable without recovery. */ }
  };
  const storedDrafts = (form) => {
    const storage = window.sessionStorage;
    const namespace = `${draftPrefix}${form.dataset.createDraftActor}:${form.dataset.createDraftOrganization}:`;
    // Keep the scan finite, but never evict a valid draft merely by count.
    if (storage.length > 1000) throw new Error("storage scan limit");
    const found = [];
    const stale = [];
    for (let index = 0; index < storage.length; index += 1) {
      const key = storage.key(index);
      if (!key?.startsWith(draftPrefix)) continue;
      const bytes = storage.getItem(key);
      let draft = null;
      if (bytes && new TextEncoder().encode(bytes).length <= draftLimit) {
        try { draft = JSON.parse(bytes); } catch { /* Invalid owned data is discarded. */ }
      }
      if (!validDraft(draft) || draftKey(draft) !== key) stale.push(key);
      else found.push(draft);
    }
    stale.forEach((key) => storage.removeItem(key));
    found.sort((a, b) => b.saved_at - a.saved_at);
    return found.filter((draft) => draftKey(draft).startsWith(namespace));
  };
  const draftFormValue = (form, name) => {
    const control = form.elements.namedItem(name);
    if (control instanceof RadioNodeList) {
      if (control.value) return control.value.trim();
      const active = Array.from(control).find((item) => !item.disabled && item.type !== "radio");
      return active?.value?.trim() || "";
    }
    return control?.value?.trim() || "";
  };
  const currentDraft = (form) => {
    const ttl = draftFormValue(form, "ttl").toLowerCase();
    const idleFields = ["idle_stop", "idle_suspend", "idle_hibernate"]
      .filter((name) => Boolean(form.elements.namedItem(name)));
    const idleSelections = Object.fromEntries(
      idleFields.map((name) => {
        const value = draftFormValue(form, name);
        return [name, draftIdle(value) ? value : ""];
      }),
    );
    const idleAuthored = Object.fromEntries(
      idleFields.map((name) => [name, form.elements.namedItem(name)?.value || ""]),
    );
    const secretProject = draftFormValue(form, "secret_project");
    const secretProjectEnvironment = secretProject ? draftFormValue(form, "secret_project_environment") : "";
    const portRows = Array.from(form.querySelectorAll("[data-app-port-row]"), (row) => ({
      port: row.querySelector('[name^="app_port_"]')?.value || "",
      label: row.querySelector('[name^="app_label_"]')?.value || "",
      access: row.querySelector('[name^="app_access_"]')?.value || "creator",
    }));
    return ({
    version: 1, actor: form.dataset.createDraftActor, organization: form.dataset.createDraftOrganization,
    draft: form.dataset.createDraftId, saved_at: Date.now(),
    selections: {
      preset_id: draftFormValue(form, "preset_id"), cpu: draftFormValue(form, "cpu"),
      memory: draftFormValue(form, "memory"), disk: draftFormValue(form, "disk"),
      ttl: draftTtl(ttl) && !defaultTtl(ttl) ? ttl : "",
      ...idleSelections,
      isolation_tier: draftFormValue(form, "isolation_tier"),
      ports: portRows.filter((row) => draftNumber(row.port.trim(), 1, 65535))
        .map((row) => ({ port: row.port.trim(), access: row.access })),
      secret_project: secretProject, secret_project_environment: secretProjectEnvironment,
      credential_profile: draftFormValue(form, "credential_profile"),
      include_org_secrets: form.querySelector('[name="include_org_secrets"]')?.checked === true,
      include_user_secrets: form.querySelector('[name="include_user_secrets"]')?.checked === true,
    },
    authored: {
      name: form.elements.namedItem("name")?.value || "",
      image: form.elements.namedItem("image")?.value || "",
      install_command: form.elements.namedItem("install_command")?.value || "",
      startup_script: form.elements.namedItem("startup_script")?.value || "",
      repositories: Array.from(form.querySelectorAll("[data-repository-row]:not([data-create-repositories][hidden] *)"), (row) => ({
        url: safeStoredRepositoryUrl(row.querySelector('[name^="repo_url_"]')?.value || ""),
        branch: row.querySelector('[name^="repo_branch_"]')?.value || "",
        mount: row.querySelector('[name^="repo_mount_"]')?.value || "",
      })),
      port_rows: portRows,
      ttl: form.elements.namedItem("ttl")?.value || "",
      ...idleAuthored,
    },
  });
  };
  const pristineDraftForm = (form) => Array.from(form.elements).every((field) => {
    if (field.closest?.("[data-github-browser]")) return true;
    if (field instanceof HTMLSelectElement) {
      const options = Array.from(field.options);
      // Shell-first placeholder selects (such as region before create-options
      // hydrate) render with no options, where selectedIndex is -1.
      if (!options.length) return field.selectedIndex === -1;
      const defaults = options.filter((option) => option.defaultSelected);
      return field.selectedIndex === (defaults.length ? options.indexOf(defaults.at(-1)) : 0);
    }
    if (field instanceof HTMLInputElement && ["checkbox", "radio"].includes(field.type)) return field.checked === field.defaultChecked;
    if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) return field.value === field.defaultValue;
    return true;
  });
  const draftIsOpen = (form) => {
    const drawer = form.closest("[data-drawer]");
    return form.isConnected && (!drawer || (!drawer.hidden && drawer.dataset.open === "true"));
  };
  const cancelDraftRestore = (state, form) => {
    if (state.controller && form?.isConnected) draftStatus(form, "Restore cancelled. Your inputs have been kept; review them or restore again before creating a Sandbox.");
    state.sequence += 1;
    state.controller?.abort();
    state.controller = null;
  };
  const saveDraft = (form, state) => {
    if (!form.isConnected || state.storageFailed) return false;
    const draft = currentDraft(form);
    if (!validDraft(draft)) {
      draftStatus(form, "This draft could not be saved. Check the form fields and keep this tab open.", true);
      return false;
    }
    try {
      const bytes = JSON.stringify(draft);
      if (new TextEncoder().encode(bytes).length > draftLimit) throw new Error("draft size limit");
      const storage = window.sessionStorage;
      storage.setItem(draftKey(draft), bytes);
      if (storage.getItem(draftKey(draft)) !== bytes) throw new Error("draft storage mismatch");
      storedDrafts(form);
      // The draft saves silently (#6799); only a URL it could not keep is said.
      draftStatus(form, hasUnstoredRepositoryUrl(form) ? "A repository URL containing credentials or query data was not saved. Re-enter it when you return." : "");
      return true;
    } catch {
      state.storageFailed = true;
      draftStatus(form, "This draft cannot be saved in this browser. Keep the form open until you finish.", true);
      return false;
    }
  };
  const readDraftHtml = async (response) => {
    if (!response.body) throw new Error("missing draft response");
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let size = 0;
    let text = "";
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > 1024 * 1024) throw new Error("draft response limit");
        text += decoder.decode(value, { stream: true });
      }
      return text + decoder.decode();
    } finally {
      await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  };
  const restoreAuthored = (form, authored) => {
    if (!authored) return;
    const optionalFields = new Set(["idle_stop", "idle_suspend", "idle_hibernate"]);
    const fields = ["name", "image", "install_command", "startup_script", "ttl", "idle_stop", "idle_suspend", "idle_hibernate"];
    for (const name of fields) {
      if (!Object.hasOwn(authored, name)) continue;
      const field = form.elements.namedItem(name);
      if (!field && optionalFields.has(name)) continue;
      if (!(field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement)) throw new Error("invalid authored field");
      // A lifetime left to the default keeps the restored preset's default.
      if (name === "ttl" && defaultTtl(authored.ttl)) continue;
      // A locked workspace image always keeps the default Codewire workspace image.
      if (name === "image" && (field.type === "hidden" || field.disabled)) continue;
      field.value = authored[name];
    }
    const rows = form.querySelector("[data-repository-rows]");
    if (!rows) throw new Error("invalid repository rows");
    while (rows.querySelectorAll("[data-repository-row]").length > authored.repositories.length) rows.lastElementChild?.remove();
    while (rows.querySelectorAll("[data-repository-row]").length < authored.repositories.length) {
      if (!appendTemplateRow(form, "[data-repository-template]", "[data-repository-rows]", "[data-repository-row]")) throw new Error("invalid repository template");
    }
    Array.from(rows.querySelectorAll("[data-repository-row]")).forEach((row, index) => {
      for (const [prefix, key] of [["repo_url_", "url"], ["repo_branch_", "branch"], ["repo_mount_", "mount"]]) {
        const field = row.querySelector(`[name^="${prefix}"]`);
        if (!(field instanceof HTMLInputElement)) throw new Error("invalid repository field");
        field.value = authored.repositories[index][key];
      }
    });
    const portContainer = form.querySelector("[data-app-port-rows]");
    if (!portContainer) throw new Error("invalid restored ports");
    portContainer.querySelectorAll("[data-app-port-row]").forEach((row) => row.remove());
    authored.port_rows.forEach((port) => {
      const row = appendTemplateRow(form, "[data-app-port-template]", "[data-app-port-rows]", "[data-app-port-row]");
      if (!row) throw new Error("invalid preview port template");
      const number = row.querySelector('[name^="app_port_"]');
      const label = row.querySelector('[name^="app_label_"]');
      const access = row.querySelector('[name^="app_access_"]');
      if (!(number instanceof HTMLInputElement) || !(label instanceof HTMLInputElement) || !(access instanceof HTMLSelectElement)) throw new Error("invalid preview port");
      number.value = port.port;
      label.value = port.label;
      access.value = port.access;
    });
  };
  const restoreDraft = async (form, state, automatic = false) => {
    if (!state || !state.saved || state.edited || state.storageFailed || form.dataset.createDraftFresh !== "true" || !draftIsOpen(form) || !pristineDraftForm(form)) return;
    suspendCreateOptions(form);
    cancelDraftRestore(state, form);
    const sequence = state.sequence;
    const controller = new AbortController();
    state.controller = controller;
    const button = form.querySelector("[data-restore-create-draft]");
    // aria-disabled, not disabled: a disabled button drops keyboard focus (#4533).
    button?.setAttribute("aria-disabled", "true");
    draftStatus(form, "Restoring draft…");
    // An automatic restore holds the form briefly so an early keystroke cannot
    // replace the saved draft with an empty one; a slow restore gives it back.
    if (automatic) { form.inert = true; form.setAttribute("aria-busy", "true"); }
    const timer = window.setTimeout(() => controller.abort(), automatic ? 8_000 : 40_000);
    try {
      if (!validDraft(state.saved)) throw new Error("invalid draft");
      const endpoint = new URL(form.dataset.createDraftUrl, window.location.origin);
      if (endpoint.origin !== window.location.origin || !endpoint.pathname.endsWith("/_fragments/create-draft") || endpoint.search || endpoint.hash) throw new Error("invalid draft endpoint");
      const metadata = { ...state.saved };
      delete metadata.authored;
      const response = await fetch(endpoint, {
        method: "POST", credentials: "same-origin", redirect: "error", signal: controller.signal,
        headers: { Accept: "text/html" },
        body: new URLSearchParams({ _csrf: draftFormValue(form, "_csrf"), creation_draft: state.saved.draft, metadata: JSON.stringify(metadata) }),
      });
      if (!response.ok || !response.headers.get("content-type")?.startsWith("text/html")) throw new Error("draft rejected");
      const text = await readDraftHtml(response);
      if (controller.signal.aborted || state.sequence !== sequence || state.edited || !draftIsOpen(form)) return;
      if (!pristineDraftForm(form)) {
        state.edited = true;
        draftStatus(form, "Restore cancelled because this form changed. Your inputs have been kept; review them before creating a Sandbox.");
        return;
      }
      const parsed = new DOMParser().parseFromString(text, "text/html");
      const cards = parsed.querySelectorAll("#environment-create-card");
      const replacement = cards.length === 1 && cards[0];
      const restored = replacement?.querySelector("[data-environment-form]");
      if (!restored || restored.dataset.createDraftActor !== form.dataset.createDraftActor || restored.dataset.createDraftOrganization !== form.dataset.createDraftOrganization || restored.dataset.createDraftId !== state.saved.draft || restored.dataset.createDraftRestored !== "true" || parsed.querySelector("script")) throw new Error("invalid restored form");
      restoreAuthored(restored, state.saved.authored);
      form.closest("#environment-create-card")?.replaceWith(replacement);
      wireDraftForms();
      wireGithubBrowsers();
      enhanceComboboxes();
      replacement.dispatchEvent(new CustomEvent("codewire:drawer-replaced", { bubbles: true }));
      restored.querySelector('[name="name"]')?.focus();
    } catch {
      if (!state.edited && state.sequence === sequence && draftIsOpen(form)) draftStatus(form, "The draft could not be restored. Reload and review current options; no Sandbox was created.", true);
    } finally {
      window.clearTimeout(timer);
      if (state.controller === controller) state.controller = null;
      if (automatic && form.isConnected) { form.inert = false; form.removeAttribute("aria-busy"); }
      if (button && form.isConnected) {
        button.removeAttribute("aria-disabled");
        button.disabled = state.edited || state.storageFailed || !pristineDraftForm(form);
      }
      resumeCreateOptions(form);
    }
  };

  const cancelCreateOptions = (form) => {
    const state = optionStates.get(form);
    if (!state) return;
    state.sequence += 1;
    state.controller?.abort();
    state.controller = null;
    window.clearTimeout(state.retryTimer);
    state.retryTimer = 0;
  };
  const suspendCreateOptions = (form) => {
    const state = optionStates.get(form);
    if (state) {
      state.suspended = true;
      cancelCreateOptions(form);
    }
  };
  const resumeCreateOptions = (form) => {
    const state = optionStates.get(form);
    if (state && form.isConnected) {
      state.suspended = false;
      if (form.dataset.createOptionsLoading === "true") void loadCreateOptions(form, state);
    }
  };
  const loadCreateOptions = async (form, state, retrying = false) => {
    if (!state || state.suspended || !form.isConnected || form.dataset.createOptionsLoading !== "true") return;
    cancelCreateOptions(form);
    if (!retrying) state.attempt = 0;
    const sequence = state.sequence;
    const controller = new AbortController();
    state.controller = controller;
    const slot = form.querySelector("[data-create-optional-options]");
    const status = slot?.querySelector('[role="status"], [role="alert"]');
    const spinner = slot?.querySelector("[data-create-options-spinner]");
    const loadingText = () => state.attempt ? `Retrying (${state.attempt} of ${transientRetryDelays.length})…` : "Loading choices…";
    if (status) { status.textContent = loadingText(); status.setAttribute("role", "status"); }
    if (spinner) spinner.hidden = false;
    const retry = slot?.querySelector("[data-retry-create-options]");
    if (retry) retry.hidden = true;
    let timedOut = false;
    const timer = window.setTimeout(() => { timedOut = true; controller.abort(); }, 40_000);
    try {
      const endpoint = new URL(form.dataset.createOptionsUrl, window.location.origin);
      if (endpoint.origin !== window.location.origin || !endpoint.pathname.endsWith("/_fragments/create-options") || endpoint.search || endpoint.hash) throw new Error("invalid options endpoint");
      const response = await fetch(endpoint, {
        method: "POST", credentials: "same-origin", redirect: "error", signal: controller.signal,
        headers: { Accept: "text/html" },
        body: new URLSearchParams({
          _csrf: draftFormValue(form, "_csrf"), actor: form.dataset.createDraftActor,
          organization: form.dataset.createDraftOrganization, draft_id: form.dataset.createDraftId,
          draft_return: form.dataset.createDraftReturn || "",
        }),
      }).catch(() => { throw Object.assign(new Error("options unavailable"), { transient: true }); });
      if (!response.ok || !response.headers.get("content-type")?.startsWith("text/html")) {
        throw Object.assign(new Error("options unavailable"), { transient: response.status >= 500 || response.status === 429 });
      }
      const html = await readDraftHtml(response);
      if (controller.signal.aborted || state.sequence !== sequence || state.suspended || !form.isConnected || form.dataset.createSubmitting === "true") return;
      const parsed = new DOMParser().parseFromString(html, "text/html");
      if (parsed.querySelector("script")) throw new Error("invalid options response");
      const planGateCard = parsed.querySelector("#environment-create-card[data-plan-gate]");
      if (planGateCard) {
        const draftState = draftStates.get(form);
        if (draftState) saveDraft(form, draftState);
        const dialog = parsed.getElementById("payg-card-dialog");
        const drawerLayer = form.closest("[data-drawer]");
        if (dialog && !document.querySelector("[data-card-setup]") && drawerLayer?.dataset.createUrl) {
          const target = new URL(drawerLayer.dataset.createUrl, window.location.origin);
          if (draftState?.draftId) target.searchParams.set("creation_draft", draftState.draftId);
          window.location.assign(target.toString());
          return;
        }
        const currentCard = form.closest("#environment-create-card");
        if (!currentCard) throw new Error("invalid options response");
        const container = currentCard.parentElement;
        currentCard.replaceWith(planGateCard);
        if (container) {
          document.getElementById("payg-card-dialog")?.remove();
          document.querySelector("[data-card-setup]")?.remove();
          const cardSetup = parsed.querySelector("[data-card-setup]");
          if (dialog) container.append(dialog);
          if (cardSetup) container.append(cardSetup);
        }
        return;
      }
      const replacement = parsed.querySelector("#environment-create-card [data-environment-form]");
      if (!replacement || replacement.dataset.createOptionsLoading !== "false" ||
          replacement.dataset.createDraftActor !== form.dataset.createDraftActor ||
          replacement.dataset.createDraftOrganization !== form.dataset.createDraftOrganization ||
          replacement.dataset.createDraftId !== form.dataset.createDraftId ||
          replacement.dataset.createDraftReturn !== form.dataset.createDraftReturn ||
          replacement.querySelector('[name="_csrf"]')?.value !== draftFormValue(form, "_csrf")) throw new Error("invalid options response");
      // Credit arrives with the choices: when billing refuses cloud Sandboxes
      // the alert fills its slot and billing replaces Create in the footer.
      const regions = ["[data-create-credit]", "[data-create-image-options]", "[data-create-preview-hint]", "[data-create-optional-options]", "[data-github-browser]", "[data-create-footer]"];
      if (form.querySelector("[data-create-placement]")) regions.push("[data-create-placement]");
      if (form.querySelector("[data-create-region]")) regions.push("[data-create-region]");
      if (form.querySelector("[data-create-preset]")) regions.push("[data-create-preset]");
      if (form.querySelector("[data-create-snapshot]")) regions.push("[data-create-snapshot]");
      if (form.querySelector("[data-sandbox-network-options]")) regions.push("[data-sandbox-network-options]");
      if (form.querySelector("[data-sandbox-tailscale-options]")) regions.push("[data-sandbox-tailscale-options]");
      if (form.querySelector("[data-create-isolation]")) regions.push("[data-create-isolation]");
      if (form.querySelector("[data-create-reserved-cpu]")) regions.push("[data-create-reserved-cpu]");
      const updates = regions.map((selector) => {
        const current = form.querySelectorAll(selector);
        const next = replacement.querySelectorAll(selector);
        if (current.length !== 1 || next.length !== 1) throw new Error("invalid options region");
        return [current[0], next[0]];
      });
      if (controller.signal.aborted || state.sequence !== sequence || state.suspended || !form.isConnected || form.dataset.createSubmitting === "true") return;
      updates.forEach(([current, next]) => current.replaceWith(next));
      form.dataset.createOptionsLoading = "false";
      form.querySelector('[type="submit"]')?.removeAttribute("disabled");
      wireGithubBrowsers();
      form.dispatchEvent(new Event("codewire:sandbox-choices-loaded", { bubbles: true }));
    } catch (error) {
      if (state.sequence !== sequence || state.suspended || !form.isConnected) return;
      // The same transient failures as repositories retry twice on their own.
      if ((timedOut || error?.transient === true) && state.attempt < transientRetryDelays.length) {
        state.attempt += 1;
        if (status) status.textContent = loadingText();
        state.retryTimer = window.setTimeout(() => {
          state.retryTimer = 0;
          if (state.sequence === sequence) void loadCreateOptions(form, state, true);
        }, transientRetryDelays[state.attempt - 1]);
        return;
      }
      state.attempt = 0;
      if (spinner) spinner.hidden = true;
      if (status) { status.textContent = "Choices could not be loaded."; status.setAttribute("role", "alert"); }
      if (retry) retry.hidden = false;
      const browser = form.querySelector("[data-github-browser]");
      if (browser) {
        setGithubBusy(browser, false);
        setStatus(browser, "Repository access unavailable. Retry loading choices.");
        const connection = browser.querySelector("[data-github-connection-status]");
        if (connection) connection.textContent = "GitHub connections are unavailable until choices load.";
      }
    } finally {
      window.clearTimeout(timer);
      if (state.controller === controller) state.controller = null;
    }
  };
  const wireCreateOptions = () => {
    document.querySelectorAll('[data-environment-form][data-create-options-loading="true"]').forEach((form) => {
      if (!(form instanceof HTMLFormElement) || optionStates.has(form)) return;
      const state = { controller: null, sequence: 0, suspended: false, attempt: 0, retryTimer: 0 };
      optionStates.set(form, state);
      const owner = form.closest("[data-drawer]") || form.parentElement;
      if (owner) {
        const observer = new MutationObserver(() => {
          if (!form.isConnected) { cancelCreateOptions(form); observer.disconnect(); }
        });
        observer.observe(owner, { childList: true, subtree: true });
      }
      void loadCreateOptions(form, state);
    });
  };
  const wireDraftForms = () => {
    document.querySelectorAll("[data-environment-form][data-create-draft-id]").forEach((form) => {
      if (!(form instanceof HTMLFormElement) || draftStates.has(form)) return;
      const state = { saved: null, edited: false, storageFailed: false, sequence: 0, controller: null, autoRestore: false };
      draftStates.set(form, state);
      if (!actorId(form.dataset.createDraftActor) || !organizationId(form.dataset.createDraftOrganization) || !canonicalId(form.dataset.createDraftId)) return;
      reconcileDraftActor(form.dataset.createDraftActor);
      try {
        const saved = storedDrafts(form);
        const exactReturn = form.dataset.createDraftExact === "true";
        state.saved = saved.find((draft) => draft.draft === form.dataset.createDraftId) || (!exactReturn && saved[0]) || null;
        const button = form.querySelector("[data-restore-create-draft]");
        if (button) button.hidden = !state.saved || form.dataset.createDraftFresh !== "true";
        // Authored values come back on their own when this fresh form opens;
        // the button remains to retry if that restore fails or is interrupted.
        state.autoRestore = !!state.saved && form.dataset.createDraftFresh === "true";
        if (exactReturn && !state.saved) draftStatus(form, "The requested draft is unavailable in this tab. No Sandbox was created.", true);
      } catch {
        state.storageFailed = true;
        draftStatus(form, "This draft cannot be saved in this browser. Keep the form open until you finish.", true);
      }
      const owner = form.closest("[data-drawer]") || form.parentElement;
      if (owner) {
        const observer = new MutationObserver(() => {
          if (!form.isConnected) { cancelDraftRestore(state, form); observer.disconnect(); }
          else if (!draftIsOpen(form)) cancelDraftRestore(state, form);
          else if (state.autoRestore) { state.autoRestore = false; void restoreDraft(form, state, true); }
        });
        observer.observe(owner, { childList: true, attributes: true, attributeFilter: ["hidden", "data-open"] });
      }
      if (state.autoRestore && draftIsOpen(form)) { state.autoRestore = false; void restoreDraft(form, state, true); }
    });
  };
  const editDraft = (form) => {
    if (form.dataset.createSubmitting === "true") return;
    const state = draftStates.get(form);
    if (!state) return;
    state.edited = true;
    cancelDraftRestore(state, form);
    const button = form.querySelector("[data-restore-create-draft]");
    if (button) button.disabled = true;
    const sequence = state.sequence;
    queueMicrotask(() => {
      if (state.sequence === sequence && form.dataset.createSubmitting !== "true") saveDraft(form, state);
    });
  };
  document.addEventListener("codewire:discard-edits", (event) => {
    if (!(event.target instanceof Element)) return;
    event.target.querySelectorAll("[data-environment-form]").forEach((form) => {
      const state = draftStates.get(form);
      if (state) {
        state.edited = true;
        cancelDraftRestore(state, form);
        if (!event.detail?.preserveDraft) {
          try { window.sessionStorage.removeItem(draftKey(currentDraft(form))); } catch { /* Storage denial is already surfaced by autosave. */ }
        }
      }
    });
  });
  document.addEventListener("codewire:save-create-draft", (event) => {
    const form = event.target instanceof Element && event.target.querySelector("[data-environment-form]");
    const state = draftStates.get(form);
    if (form instanceof HTMLFormElement && state && event.detail) {
      event.detail.saved = saveDraft(form, state);
      event.detail.incomplete = event.detail.saved && hasUnstoredRepositoryUrl(form);
    }
  });
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (event.defaultPrevented || !(form instanceof HTMLFormElement) || !form.matches("[data-environment-form]")) return;
    if (form.dataset.sandboxDetailActive && event.submitter?.name !== "save_preset") {
      event.preventDefault();
      return;
    }
    if (event.submitter?.name === "save_preset") return;
    try {
      const action = new URL(form.action, window.location.origin);
      const match = action.origin === window.location.origin && action.pathname.match(/^\/([a-z0-9][a-z0-9-]{0,62})\/_actions\/sandboxes\/create$/);
      if (match) window.sessionStorage.setItem(pendingCreateKey, JSON.stringify({ key: draftKey(currentDraft(form)), slug: match[1], at: Date.now() }));
    } catch { /* A storage-denied form can still submit. */ }
  });
  const getProjectEnvState = (form) => {
    let state = projectEnvStates.get(form);
    if (!state) {
      state = { sequence: 0, controller: null, retryTimer: 0, attempt: 0, pendingProjectId: "" };
      projectEnvStates.set(form, state);
    }
    return state;
  };
  const cancelProjectEnvironments = (form) => {
    const state = projectEnvStates.get(form);
    if (!state) return;
    state.sequence += 1;
    state.controller?.abort();
    state.controller = null;
    window.clearTimeout(state.retryTimer);
    state.retryTimer = 0;
  };
  const clearProjectEnvironments = (form, slot) => {
    form.querySelectorAll('input[type="hidden"][name="secret_project_environment"]').forEach((input) => input.remove());
    slot.replaceChildren();
    slot.hidden = true;
    slot.removeAttribute("aria-busy");
  };
  const renderProjectEnvLoading = (slot, message) => {
    slot.hidden = false;
    slot.setAttribute("aria-busy", "true");
    const existingRetry = slot.querySelector("[data-retry-secret-project-environments]");
    if (existingRetry instanceof HTMLButtonElement) {
      existingRetry.setAttribute("aria-disabled", "true");
      let statusRow = slot.querySelector("[data-secret-project-env-status-row]");
      if (!statusRow) {
        statusRow = document.createElement("div");
        statusRow.className = "cw-create-panel-heading cw-create-panel-heading--help";
        statusRow.dataset.secretProjectEnvStatusRow = "";
        const spinner = document.createElement("span");
        spinner.className = "cw-spinner";
        spinner.setAttribute("aria-hidden", "true");
        const status = document.createElement("p");
        status.className = "cw-field-help";
        status.setAttribute("role", "status");
        statusRow.append(spinner, status);
        slot.prepend(statusRow);
      }
      const status = statusRow.querySelector('[role="status"]');
      if (status) status.textContent = message;
      const alert = slot.querySelector('[role="alert"]');
      if (alert instanceof HTMLElement) alert.hidden = true;
      return;
    }
    const statusRow = document.createElement("div");
    statusRow.className = "cw-create-panel-heading cw-create-panel-heading--help";
    statusRow.dataset.secretProjectEnvStatusRow = "";
    const spinner = document.createElement("span");
    spinner.className = "cw-spinner";
    spinner.setAttribute("aria-hidden", "true");
    const status = document.createElement("p");
    status.className = "cw-field-help";
    status.setAttribute("role", "status");
    status.textContent = message;
    statusRow.append(spinner, status);
    slot.replaceChildren(statusRow);
  };
  const renderProjectEnvError = (slot, message, allowRetry) => {
    slot.hidden = false;
    slot.removeAttribute("aria-busy");
    slot.querySelector("[data-secret-project-env-status-row]")?.remove();
    const existingRetry = slot.querySelector("[data-retry-secret-project-environments]");
    if (allowRetry && existingRetry instanceof HTMLButtonElement) {
      existingRetry.removeAttribute("aria-disabled");
      const alert = slot.querySelector('[role="alert"]');
      if (alert instanceof HTMLElement) {
        alert.textContent = message;
        alert.hidden = false;
      }
      return;
    }
    const field = document.createElement("div");
    field.className = "cw-field";
    const alert = document.createElement("p");
    alert.className = "cw-field-error";
    alert.setAttribute("role", "alert");
    alert.textContent = message;
    field.append(alert);
    if (allowRetry) {
      const actions = document.createElement("div");
      const retry = document.createElement("button");
      retry.className = "cw-button cw-button--outline cw-button--small";
      retry.type = "button";
      retry.dataset.retrySecretProjectEnvironments = "";
      retry.textContent = secretProjectEnvCopy().retry;
      actions.append(retry);
      field.append(actions);
    }
    slot.replaceChildren(field);
  };
  const loadProjectEnvironments = async (form, slot, state, projectId, retrying = false) => {
    if (!form.isConnected || !slot.isConnected || !draftIsOpen(form)) {
      state.pendingProjectId = projectId;
      return;
    }
    const select = form.querySelector('[name="secret_project"]');
    if (!(select instanceof HTMLSelectElement) || select.value.trim() !== projectId) return;
    cancelProjectEnvironments(form);
    if (!retrying) state.attempt = 0;
    const sequence = state.sequence;
    const controller = new AbortController();
    state.controller = controller;
    const copy = secretProjectEnvCopy();
    renderProjectEnvLoading(
      slot,
      state.attempt ? copy.retrying(state.attempt, transientRetryDelays.length) : copy.loading,
    );
    let timedOut = false;
    const timer = window.setTimeout(() => { timedOut = true; controller.abort(); }, 15_000);
    try {
      const endpoint = new URL(slot.dataset.secretProjectEnvironmentsUrl || "", window.location.origin);
      if (
        endpoint.origin !== window.location.origin
        || !endpoint.pathname.endsWith("/_fragments/secret-project-environments")
        || endpoint.search
        || endpoint.hash
      ) {
        throw new Error("invalid project environments endpoint");
      }
      const response = await fetch(endpoint, {
        method: "POST",
        credentials: "same-origin",
        redirect: "error",
        signal: controller.signal,
        headers: { Accept: "text/html" },
        body: new URLSearchParams({
          _csrf: draftFormValue(form, "_csrf"),
          secret_project: projectId,
          source_fields_id: slot.dataset.sourceFieldsId || "environment-create",
        }),
      }).catch(() => { throw Object.assign(new Error("project environments unavailable"), { transient: true }); });
      if (!response.ok || !response.headers.get("content-type")?.startsWith("text/html")) {
        throw Object.assign(
          new Error("project environments unavailable"),
          { transient: response.status >= 500 || response.status === 429, status: response.status },
        );
      }
      const html = await readDraftHtml(response);
      if (controller.signal.aborted || state.sequence !== sequence || !form.isConnected || !slot.isConnected) return;
      const currentSelect = form.querySelector('[name="secret_project"]');
      if (!(currentSelect instanceof HTMLSelectElement) || currentSelect.value.trim() !== projectId) return;
      const parsed = new DOMParser().parseFromString(html, "text/html");
      if (parsed.querySelector("script")) throw new Error("invalid project environments response");
      const retryFocused = document.activeElement?.closest?.("[data-retry-secret-project-environments]") !== null
        && slot.contains(document.activeElement);
      const children = Array.from(parsed.body.children);
      state.attempt = 0;
      state.pendingProjectId = "";
      if (!children.length) {
        clearProjectEnvironments(form, slot);
        if (retryFocused) currentSelect.focus({ preventScroll: true });
      } else {
        slot.replaceChildren(...children);
        slot.hidden = false;
        slot.removeAttribute("aria-busy");
        if (retryFocused) {
          (slot.querySelector('[name="secret_project_environment"]') || currentSelect)?.focus({ preventScroll: true });
        }
      }
      form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
      editDraft(form);
    } catch (error) {
      if (state.sequence !== sequence || !form.isConnected || !slot.isConnected) return;
      if ((timedOut || error?.transient === true) && state.attempt < transientRetryDelays.length) {
        state.attempt += 1;
        renderProjectEnvLoading(slot, copy.retrying(state.attempt, transientRetryDelays.length));
        state.retryTimer = window.setTimeout(() => {
          state.retryTimer = 0;
          if (state.sequence === sequence) void loadProjectEnvironments(form, slot, state, projectId, true);
        }, transientRetryDelays[state.attempt - 1]);
        return;
      }
      state.attempt = 0;
      state.pendingProjectId = "";
      if (error?.status === 404) renderProjectEnvError(slot, copy.unavailable, false);
      else renderProjectEnvError(slot, copy.failed, true);
    } finally {
      window.clearTimeout(timer);
      if (state.controller === controller) state.controller = null;
    }
  };
  const syncSecretProjectEnvironments = (form, select) => {
    const slot = form.querySelector("[data-secret-project-environment-slot]");
    if (!(slot instanceof HTMLElement)) return;
    const state = getProjectEnvState(form);
    cancelProjectEnvironments(form);
    clearProjectEnvironments(form, slot);
    const projectId = select.value.trim();
    const selectedOption = select.selectedOptions[0];
    const envCount = Number(selectedOption?.dataset.environmentCount || "0");
    if (!projectId || !canonicalId(projectId) || !(envCount > 0)) {
      state.pendingProjectId = "";
      form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
      return;
    }
    state.pendingProjectId = projectId;
    form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
    void loadProjectEnvironments(form, slot, state, projectId);
  };

  ["input", "change"].forEach((eventName) => document.addEventListener(eventName, (event) => {
    if (!(event.target instanceof Element)) return;
    if (event.target.closest("[data-github-browser]")) return;
    const form = event.target.closest("[data-environment-form]");
    if (!(form instanceof HTMLFormElement)) return;
    if (eventName === "change" && event.target instanceof HTMLSelectElement && event.target.name === "secret_project") {
      syncSecretProjectEnvironments(form, event.target);
    }
    editDraft(form);
  }, true));
  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element)) return;
    const card = event.target.closest("#environment-create-card");
    const form = card?.querySelector("[data-environment-form]");
    if (!(form instanceof HTMLFormElement)) return;
    const submitButton = event.target.closest('[type="submit"]');
    if (submitButton && form.dataset.createSubmitting === "true") {
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    if (event.target.closest("[data-retry-create-options]")) { void loadCreateOptions(form, optionStates.get(form)); return; }
    const retryProjectEnvs = event.target.closest("[data-retry-secret-project-environments]");
    if (retryProjectEnvs) {
      if (retryProjectEnvs.getAttribute("aria-disabled") !== "true") {
        const slot = form.querySelector("[data-secret-project-environment-slot]");
        const select = form.querySelector('[name="secret_project"]');
        const projectId = select instanceof HTMLSelectElement ? select.value.trim() : "";
        if (slot instanceof HTMLElement && canonicalId(projectId)) {
          void loadProjectEnvironments(form, slot, getProjectEnvState(form), projectId);
        }
      }
      return;
    }
    const restore = event.target.closest("[data-restore-create-draft]");
    if (restore) { if (restore.getAttribute("aria-disabled") !== "true") void restoreDraft(form, draftStates.get(form)); return; }
    if (submitButton || event.target.closest("[data-field-help-trigger], [data-github-browser], [data-sandbox-open], [data-sandbox-repository-open], [data-sandbox-preset-open]")) return;
    if (event.target.closest("button")) editDraft(form);
  }, true);
  document.addEventListener("htmx:beforeSwap", (event) => {
    document.querySelectorAll("[data-environment-form]").forEach((form) => {
      if (event.detail?.target?.contains(form)) {
        const state = draftStates.get(form);
        if (state) cancelDraftRestore(state, form);
        cancelProjectEnvironments(form);
      }
    });
  });
  document.addEventListener("htmx:afterSwap", () => { wireDraftForms(); wireCreateOptions(); wireGithubBrowsers(); });
  window.addEventListener("pagehide", () => {
    document.querySelectorAll("[data-environment-form]").forEach((form) => {
      const state = draftStates.get(form);
      if (state) cancelDraftRestore(state, form);
      cancelCreateOptions(form);
      cancelProjectEnvironments(form);
      form.querySelectorAll("[data-github-browser]").forEach((browser) => { const state = browsers.get(browser); if (state) cancelBrowser(browser, state); });
    });
  });
  window.addEventListener("pageshow", (event) => {
    wireDraftForms();
    wireCreateOptions();
    wireGithubBrowsers();
    if (!event.persisted) return;
    document.querySelectorAll('[data-environment-form][data-create-options-loading="true"]').forEach((form) => {
      const state = optionStates.get(form);
      if (state && !state.controller && !state.retryTimer && !state.suspended) void loadCreateOptions(form, state);
    });
    document.querySelectorAll("[data-environment-form]").forEach((form) => {
      const state = projectEnvStates.get(form);
      const slot = form.querySelector("[data-secret-project-environment-slot]");
      if (state?.pendingProjectId && !state.controller && !state.retryTimer && slot instanceof HTMLElement) {
        void loadProjectEnvironments(form, slot, state, state.pendingProjectId);
      }
    });
    // pagehide cancelled any repository load; a cached return starts it again.
    document.querySelectorAll("[data-github-browser]").forEach((browser) => {
      const state = browsers.get(browser);
      if (state) resumeRepositories(browser, state);
    });
  });
  const environmentListError = (event) => {
    const list = event.target instanceof Element && event.target.id === "environment-list" ? event.target : null;
    if (!list) return;
    const status = document.querySelector("[data-environment-list-error]");
    if (status) {
      // The page has one polite status. It announces the failure once; the
      // note stays until a refresh succeeds.
      const announcer = document.querySelector("[data-inventory-status]");
      if (status.hidden && announcer) showInventoryStatus(announcer, status.textContent);
      status.hidden = false;
    }
    if (list.dataset.environmentsLoading === "true") {
      const loading = list.querySelector('[role="status"]');
      if (loading) { loading.textContent = "Sandbox list is unavailable. Retrying…"; loading.setAttribute("role", "alert"); }
    }
  };
  ["htmx:sendError", "htmx:responseError", "htmx:timeout"].forEach((name) => document.addEventListener(name, environmentListError));
  // A refresh replaces every row, so it waits while a row's menu or a dialog
  // in the list is open; the next one after it closes catches up.
  document.addEventListener("htmx:beforeRequest", (event) => {
    const list = event.target instanceof Element && event.target.id === "environment-list" ? event.target : null;
    if (list?.querySelector("details[open], dialog[open]")) event.preventDefault();
  });
  // Each list refresh is compared with the rows it replaces, and every
  // observed lifecycle transition is announced once in the polite inventory
  // status. Rows are tracked by Sandbox id and state in memory only: an
  // unchanged row announces nothing on later refreshes, and a reload simply
  // shows the current state. A Sandbox being deleted that leaves the list
  // under the same search and filter is gone.
  const inventoryStatusMs = 3_500;
  const pendingRequestStatuses = new Set([
    "Sandbox stop requested.",
    "Sandbox hibernate requested. Processes and files are being saved and will restore on Start.",
  ]);
  let inventory = null;
  let inventoryStatusTimer = 0;
  const inventorySnapshot = (list) => {
    const shell = list.querySelector("[data-list-state]");
    const rows = new Map();
    list.querySelectorAll("tr[data-environment-id]").forEach((row) => {
      const { environmentId: id, environmentName: name, environmentState: state, environmentStateLabel: label } = row.dataset;
      const effective = label || state;
      if (canonicalId(id) && name && effective) rows.set(id, { name, state: effective });
    });
    return { query: shell ? `${shell.dataset.listSearch ?? ""}\n${shell.dataset.listState}` : null, rows };
  };
  const transitionMessage = (name, before, after) => {
    if (before === "destroying" || before === "deleting…") {
      if (after === undefined || after === "destroyed" || after === "deleted") return `${name} deleted.`;
      return after === "error" ? `${name} could not be deleted.` : "";
    }
    if (after === "destroying" || after === "deleting…") return `Deleting ${name}…`;
    if (after === "hibernating") return `Hibernating ${name}…`;
    if (after === "stopping") return `Stopping ${name}…`;
    if (after === "hibernated") return `${name} hibernated.`;
    if (after === "stopped") return `${name} stopped.`;
    if (after === "suspended") return `${name} suspended.`;
    // Resize reports its own outcome; every other return to running is news.
    if (after === "running" && before !== "resizing") return `${name} is running.`;
    return "";
  };
  const clearInventoryStatus = (status) => {
    window.clearTimeout(inventoryStatusTimer);
    inventoryStatusTimer = 0;
    status.textContent = "";
  };
  const showInventoryStatus = (status, message) => {
    window.clearTimeout(inventoryStatusTimer);
    status.textContent = message;
    inventoryStatusTimer = window.setTimeout(() => { status.textContent = ""; }, inventoryStatusMs);
  };
  const observeInventory = (list) => {
    const next = inventorySnapshot(list);
    const status = document.querySelector("[data-inventory-status]");
    if (status && inventory && inventory.query !== null && inventory.query === next.query) {
      const messages = [];
      let settledStopping = false;
      inventory.rows.forEach((before, id) => {
        const after = next.rows.get(id);
        if (after?.state === before.state) return;
        const message = transitionMessage(after?.name ?? before.name, before.state, after?.state);
        if (message) messages.push(message);
        else if (before.state === "stopping" || before.state === "hibernating") settledStopping = true;
      });
      if (messages.length) showInventoryStatus(status, messages.join(" "));
      else if (settledStopping && pendingRequestStatuses.has(status.textContent)) clearInventoryStatus(status);
    }
    inventory = next;
  };
  const swrRootPrefix = "codewire.swr.v1:";
  const swrTtlMs = 24 * 60 * 60 * 1000;
  const swrMaxBytes = 256 * 1024;
  const currentSwrActor = () =>
    (document.querySelector("[data-account-id]")?.getAttribute("data-account-id")
      || document.querySelector("[data-create-draft-actor]")?.getAttribute("data-create-draft-actor")
      || "").trim();
  const swrStorages = (actor) => (actor ? [window.sessionStorage, window.localStorage] : [window.sessionStorage]);
  const evictOtherSwrActors = (actor) => {
    if (!actor) return;
    const allowedPrefix = `${swrRootPrefix}actor:${actor}:`;
    for (const storage of [window.sessionStorage, window.localStorage]) {
      try {
        const staleKeys = [];
        for (let index = 0; index < storage.length; index += 1) {
          const key = storage.key(index);
          if (key?.startsWith(swrRootPrefix) && !key.startsWith(allowedPrefix)) staleKeys.push(key);
        }
        staleKeys.forEach((key) => storage.removeItem(key));
      } catch { /* Storage denial is non-fatal. */ }
    }
  };
  const readSwrList = (key, actor) => {
    for (const storage of swrStorages(actor)) {
      try {
        const raw = storage.getItem(key);
        if (raw) return raw;
      } catch { /* Optional SWR cache. */ }
    }
    return null;
  };
  const writeSwrList = (key, payload, actor) => {
    for (const storage of swrStorages(actor)) {
      try { storage.setItem(key, payload); } catch { /* Storage quota or denial is non-fatal. */ }
    }
  };
  const removeSwrList = (key, actor) => {
    for (const storage of swrStorages(actor)) {
      try { storage.removeItem(key); } catch { /* Storage denial is non-fatal. */ }
    }
  };
  const swrKey = (list, actor) => {
    const orgId = list?.dataset.organizationId || "";
    if (!orgId) return "";
    const filters = document.getElementById("environment-filters");
    const search = filters instanceof HTMLFormElement ? String(filters.elements.namedItem("search")?.value || "") : "";
    const state = filters instanceof HTMLFormElement ? String(filters.elements.namedItem("state")?.value || "all") : "all";
    const prefix = actor ? `${swrRootPrefix}actor:${actor}:list:` : `${swrRootPrefix}list:`;
    return `${prefix}${orgId}:${search}\n${state}`;
  };
  const currentPageCsrf = () =>
    document.querySelector('[data-environment-form] input[name="_csrf"]')?.value
    || document.querySelector('dialog[data-inventory-stop-dialog] input[name="_csrf"]')?.value
    || "";
  const parseSafeListHtml = (html, csrf) => {
    if (typeof html !== "string" || !html || html.length > swrMaxBytes) return null;
    const doc = new DOMParser().parseFromString(html, "text/html");
    if (doc.querySelector("script, iframe, object, embed")) return null;
    if (csrf) {
      doc.body.querySelectorAll('input[name="_csrf"]').forEach((input) => {
        if (input instanceof HTMLInputElement) input.value = csrf;
      });
    }
    return doc;
  };
  const hydrateListFromCache = (list) => {
    if (!list || list.dataset.environmentsLoading !== "true") return false;
    const actor = currentSwrActor();
    const key = swrKey(list, actor);
    if (!key) return false;
    try {
      const raw = readSwrList(key, actor);
      if (!raw) return false;
      const entry = JSON.parse(raw);
      if (!entry || typeof entry.html !== "string" || typeof entry.at !== "number") return false;
      if (Date.now() - entry.at > swrTtlMs || entry.at > Date.now() + 5000) return false;
      const doc = parseSafeListHtml(entry.html, currentPageCsrf());
      if (!doc || !doc.body.querySelector(".cw-sandbox-table-shell")) return false;
      list.replaceChildren(...doc.body.childNodes);
      window.htmx?.process(list);
      list.dispatchEvent(new CustomEvent("codewire:row-replaced", { bubbles: true }));
      return true;
    } catch {
      return false;
    }
  };
  const saveListToCache = (list) => {
    if (!list || list.dataset.environmentsLoading === "true") return;
    const actor = currentSwrActor();
    const key = swrKey(list, actor);
    if (!key) return;
    if (!list.querySelector(".cw-sandbox-table-shell")) {
      if (list.querySelector("[data-sandbox-start-state]")) {
        removeSwrList(key, actor);
      }
      return;
    }
    try {
      const html = list.innerHTML;
      if (html.length <= swrMaxBytes) {
        writeSwrList(key, JSON.stringify({ html, at: Date.now() }), actor);
      }
    } catch { /* Storage quota or denial is non-fatal. */ }
  };
  evictOtherSwrActors(currentSwrActor());
  const initialList = document.getElementById("environment-list");
  if (initialList) {
    hydrateListFromCache(initialList);
    inventory = inventorySnapshot(initialList);
    if (initialList.dataset.environmentsLoading !== "true") saveListToCache(initialList);
  }
  const syncFilterUrl = () => {
    const filters = document.getElementById("environment-filters");
    if (!(filters instanceof HTMLFormElement)) return;
    const search = String(filters.elements.namedItem("search")?.value || "").trim();
    const state = String(filters.elements.namedItem("state")?.value || "all");
    const next = new URL(window.location.href);
    if (search) next.searchParams.set("search", search);
    else next.searchParams.delete("search");
    if (state && state !== "all") next.searchParams.set("state", state);
    else next.searchParams.delete("state");
    const nextUrl = `${next.pathname}${next.search}${next.hash}`;
    if (nextUrl !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
      window.history.replaceState(window.history.state, "", nextUrl);
    }
  };
  document.addEventListener("htmx:beforeRequest", (event) => {
    const elt = event.detail?.elt instanceof Element ? event.detail.elt : null;
    if (!elt?.closest("#environment-filters")) return;
    const openMenu = elt.closest("#environment-filters")?.querySelector("details[open]");
    if (openMenu instanceof HTMLDetailsElement) openMenu.open = false;
    syncFilterUrl();
  });
  // The server names what became of a just-deleted Sandbox. Setting it again
  // once the page has loaded announces it, and starts its timer.
  const initialStatus = document.querySelector("[data-inventory-status]");
  if (initialStatus?.textContent) showInventoryStatus(initialStatus, initialStatus.textContent);
  const optimisticLifecycle = {
    delete: { state: "destroying", label: "deleting…", badge: "Deleting…", railLabel: "Deleting…", toast: (name) => `Deleting ${name}…`, deleting: true },
    stop: { state: "stopping", label: "stopping", badge: "Stopping…", railLabel: "Stopping…", toast: (name) => `Stopping ${name}…`, deleting: false },
    start: { state: "starting", label: "starting", badge: "Starting…", railLabel: "Starting…", toast: (name) => `Starting ${name}…`, deleting: false },
    suspend: { state: "suspending", label: "suspending…", badge: "Suspending…", railLabel: "Suspending…", toast: (name) => `Suspending ${name}…`, deleting: false },
    resume: { state: "resuming", label: "resuming…", badge: "Resuming…", railLabel: "Resuming…", toast: (name) => `Resuming ${name}…`, deleting: false },
    hibernate: { state: "hibernating", label: "hibernating", badge: "Hibernating…", railLabel: "Hibernating…", toast: (name) => `Hibernating ${name}…`, deleting: false },
  };
  const applyOptimisticLifecycle = (list, envId, action) => {
    const spec = optimisticLifecycle[action];
    if (!spec) return null;
    const row = liveRow(list, envId);
    const name = row?.dataset.environmentName || "";
    const previousEntry = inventory?.rows.has(envId) ? { ...inventory.rows.get(envId) } : null;
    if (row) {
      row.dataset.environmentState = spec.state;
      row.dataset.environmentStateLabel = spec.label;
      const badge = row.querySelector(".cw-status");
      if (badge instanceof HTMLElement) {
        badge.dataset.tone = "warning";
        badge.textContent = spec.badge;
      }
      if (spec.deleting) {
        const menuPanel = row.querySelector(".cw-row-menu > .cw-menu-panel");
        if (menuPanel) {
          menuPanel.querySelectorAll("button, form, section, a:not(:first-child)").forEach((el) => el.remove());
          if (!menuPanel.querySelector(".cw-row-menu-note")) {
            const note = document.createElement("p");
            note.className = "cw-row-menu-note";
            note.textContent = "Deletion in progress. No other actions are available.";
            menuPanel.append(note);
          }
        }
      }
      if (inventory?.rows.has(envId)) {
        inventory.rows.set(envId, { name: name || inventory.rows.get(envId).name, state: spec.label });
      }
    }
    document.querySelectorAll(`.cw-rail-item[data-rail-sandbox-id="${CSS.escape(envId)}"]`).forEach((item) => {
      if (!(item instanceof HTMLElement)) return;
      if (spec.deleting) item.dataset.railSandboxDeleting = "true";
      item.dataset.railSandboxState = spec.state;
      item.dataset.railSandboxStateLabel = spec.label;
      const dot = item.querySelector(".cw-rail-dot");
      if (dot instanceof HTMLElement) dot.dataset.tone = "warning";
      const meta = item.querySelector(".cw-rail-meta");
      if (meta) {
        let label = meta.querySelector(".cw-rail-deleting-label");
        if (!label) {
          label = document.createElement("span");
          label.className = "cw-rail-deleting-label";
          meta.insertBefore(label, dot || null);
        }
        label.textContent = spec.railLabel;
      }
    });
    const status = document.querySelector("[data-inventory-status]");
    if (status && name) showInventoryStatus(status, spec.toast(name));
    saveListToCache(list);
    document.dispatchEvent(new CustomEvent("codewire:rail-cache-sync"));
    return previousEntry;
  };
  // Submit list-page lifecycle actions in-place via JSON so rows update live
  // and toasts come solely from observed row transitions without a redirect (#7010).
  const listLifecyclePath = /\/_actions\/sandboxes\/(start|stop|suspend|resume|hibernate|delete)$/;
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !document.getElementById("environment-list")) return;
    if (!form.closest("#organization-content, .cw-org-content, dialog[data-inventory-stop-dialog]")) return;
    const match = listLifecyclePath.exec(new URL(form.action, window.location.origin).pathname);
    if (!match) return;
    const action = match[1];
    const list = document.getElementById("environment-list");
    const envId = form.elements.namedItem("environment_id")?.value || "";
    if (!list || !canonicalId(envId)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    const openDialog = form.closest("dialog[open]") || document.querySelector("dialog[data-inventory-stop-dialog][open]");
    if (openDialog instanceof HTMLDialogElement) openDialog.close();
    const openMenu = form.closest("details[open]");
    if (openMenu instanceof HTMLDetailsElement) openMenu.open = false;
    // Shared and per-row confirmation dialogs sit outside the row's details.cw-menu;
    // close the originating row's open menu so refreshRow runs immediately (#7436).
    liveRow(list, envId)?.querySelectorAll("details[open]").forEach((details) => {
      if (details instanceof HTMLDetailsElement) details.open = false;
    });
    const previousEntry = applyOptimisticLifecycle(list, envId, action);
    const body = new URLSearchParams();
    for (const [key, val] of new FormData(form).entries()) {
      if (typeof val === "string") body.append(key, val);
    }
    void (async () => {
      try {
        const response = await fetch(form.action, {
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
          const status = document.querySelector("[data-inventory-status]");
          if (status) {
            showInventoryStatus(status, typeof payload.message === "string" && payload.message
              ? payload.message : "Could not complete Sandbox action. Try again.");
          }
          if (previousEntry && inventory?.rows) inventory.rows.set(envId, previousEntry);
          await refreshRow(list, envId);
          document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: envId } }));
          return;
        }
        await refreshRow(list, envId);
        document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: envId } }));
      } catch {
        const status = document.querySelector("[data-inventory-status]");
        if (status) showInventoryStatus(status, "Could not reach the Sandbox service. Try again.");
        if (previousEntry && inventory?.rows) inventory.rows.set(envId, previousEntry);
        await refreshRow(list, envId);
        document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: envId } }));
      }
    })();
  }, true);
  document.addEventListener("htmx:afterSwap", (event) => {
    const list = event.target instanceof Element && event.target.id === "environment-list" ? event.target : null;
    if (!list) return;
    list.dataset.environmentsLoading = "false";
    const status = document.querySelector("[data-environment-list-error]");
    if (status) status.hidden = true;
    observeInventory(list);
    saveListToCache(list);
  });

  // Live updates (#4762; private-docs designs/live-updates.md §3a). The list
  // makes no request of its own: when the live stream says one of its
  // organization's Sandboxes changed, only that row is re-fetched and
  // replaced; a Sandbox it has no row for, or a row that left the view, or a
  // resync, re-fetches the list once. An open row menu or row dialog is never
  // replaced: that row's update, or a whole-list update, waits until it
  // closes and then runs once.
  const liveRowDelayMs = 250;
  const owedRows = new Set();
  const rowTimers = new Map();
  let owedList = false;
  const anyOpen = (node) => Boolean(node.querySelector("details[open], dialog[open]"));
  const liveRow = (list, id) => list.querySelector(`tr[data-environment-id="${CSS.escape(id)}"]`);
  const refreshList = (list) => {
    if (anyOpen(list)) { owedList = true; return; }
    owedList = false;
    owedRows.clear();
    list.dispatchEvent(new CustomEvent("codewire:sandbox-list-refresh"));
  };
  const refreshRow = async (list, id) => {
    const row = liveRow(list, id);
    if (!row) { refreshList(list); return; }
    if (anyOpen(row)) { owedRows.add(id); return; }
    owedRows.delete(id);
    const filters = document.getElementById("environment-filters");
    const query = new URLSearchParams(filters instanceof HTMLFormElement ? new FormData(filters) : undefined);
    let response;
    try {
      response = await fetch(`${list.dataset.rowUrl}${encodeURIComponent(id)}?${query}`, {
        credentials: "same-origin", cache: "no-store", redirect: "error", headers: { Accept: "text/html" },
      });
    } catch {
      return;
    }
    // Gone from this view, or never in it: the list decides.
    if (response.status === 204) { refreshList(list); return; }
    if (!response.ok) return;
    const html = await response.text();
    const current = liveRow(list, id);
    // A menu opened while the row was on its way: keep it, and owe the update.
    if (!current) return;
    if (anyOpen(current)) { owedRows.add(id); return; }
    const template = document.createElement("template");
    template.innerHTML = html.trim();
    const next = template.content.firstElementChild;
    if (!(next instanceof HTMLTableRowElement) || next.dataset.environmentId !== id) return;
    current.replaceWith(next);
    if (window.htmx) window.htmx.process(next);
    // Outside htmx's swap, so the row's menu and dialogs are set up on this.
    next.dispatchEvent(new CustomEvent("codewire:row-replaced", { bubbles: true }));
    observeInventory(list);
    saveListToCache(list);
  };
  document.body.addEventListener("codewire:live:sandbox", (event) => {
    const list = document.getElementById("environment-list");
    const { organization, environment } = event.detail || {};
    if (!list || organization !== list.dataset.organizationId || !canonicalId(environment)) return;
    window.clearTimeout(rowTimers.get(environment));
    rowTimers.set(environment, window.setTimeout(() => {
      rowTimers.delete(environment);
      void refreshRow(list, environment);
    }, liveRowDelayMs));
  });
  document.body.addEventListener("codewire:live:resync", () => {
    const list = document.getElementById("environment-list");
    if (list) refreshList(list);
  });
  // A menu or dialog closing runs what waited for it, once.
  const settleLive = () => {
    const list = document.getElementById("environment-list");
    if (!list) return;
    if (owedList) { refreshList(list); return; }
    [...owedRows].forEach((id) => {
      const row = liveRow(list, id);
      if (!row) owedRows.delete(id);
      else if (!anyOpen(row)) void refreshRow(list, id);
    });
  };
  document.addEventListener("toggle", (event) => {
    if (event.target instanceof HTMLDetailsElement && !event.target.open) settleLive();
  }, true);
  document.addEventListener("close", (event) => {
    if (event.target instanceof HTMLDialogElement) settleLive();
  }, true);
  // A list refresh asked for before a menu or dialog opened, such as the
  // stream's first resync on page load, is dropped when it arrives and owed.
  document.addEventListener("htmx:beforeSwap", (event) => {
    const list = event.target instanceof Element && event.target.id === "environment-list" ? event.target : null;
    if (!list || !anyOpen(list)) return;
    event.detail.shouldSwap = false;
    owedList = true;
  });
  // An active resize card re-reads itself on its Sandbox's resize events and
  // on resync. htmx can't filter an event by its detail without eval, so the
  // card listens for this page's own event instead.
  const refreshResizeCard = (matches) => {
    const card = document.getElementById("environment-resize-operation");
    if (card?.hasAttribute("hx-get") && matches(card.dataset.environmentId)) {
      card.dispatchEvent(new CustomEvent("codewire:resize-operation-refresh"));
    }
  };
  document.body.addEventListener("codewire:live:resize", (event) => {
    refreshResizeCard((id) => canonicalId(id) && id === event.detail?.environment);
  });
  document.body.addEventListener("codewire:live:resync", () => refreshResizeCard(() => true));

  const nextIndex = (container, selector, minimum = 0) => {
    let highest = minimum - 1;
    container.querySelectorAll(selector).forEach((row) => {
      row.querySelectorAll("[name]").forEach((field) => {
        const match = field.getAttribute("name")?.match(/_(\d+)$/);
        if (match) highest = Math.max(highest, Number(match[1]));
      });
    });
    return highest + 1;
  };

  const appendTemplateRow = (form, templateSelector, containerSelector, rowSelector, minimum = 0) => {
    const template = document.querySelector(templateSelector);
    const container = form.querySelector(containerSelector);
    if (!(template instanceof HTMLTemplateElement) || !container) return;
    const index = nextIndex(container, rowSelector, minimum);
    const fragment = template.content.cloneNode(true);
    fragment.querySelectorAll("[data-name-prefix]").forEach((field) => {
      const name = `${field.getAttribute("data-name-prefix")}${index}`;
      field.setAttribute("name", name);
      field.id = name.replaceAll("_", "-");
      const label = field.closest(".cw-field")?.querySelector("label");
      if (label instanceof HTMLLabelElement) label.htmlFor = field.id;
      field.removeAttribute("data-name-prefix");
    });
    container.querySelector("[data-empty-app-ports]")?.remove();
    container.append(fragment);
    return container.lastElementChild;
  };
  const restoreEmptyAppPorts = (form) => {
    const container = form.querySelector("[data-app-port-rows]");
    if (!container || container.querySelector("[data-app-port-row]")) return;
    const empty = document.createElement("li");
    empty.className = "cw-empty-inline";
    empty.dataset.emptyAppPorts = "";
    empty.textContent = "No preview ports configured";
    container.append(empty);
  };

  const browsers = new WeakMap();
  const githubSlowMs = 5_000;
  const browserForm = (browser) => browser?.closest("[data-environment-form]");
  const selectedProfile = (browser) => browserForm(browser)?.querySelector('[name="credential_profile"]');
  const setStatus = (browser, message) => {
    const status = browser.querySelector("[data-github-status]");
    if (status) status.textContent = message;
  };
  const connectionState = (browser) => browser.dataset.githubState || "not-configured";
  // The account's one GitHub connection is connected, needs reconnecting,
  // could not be loaded, or does not exist yet.
  const githubStateMessage = (browser, connected) => ({
    connected,
    inactive: "Reconnect required. Reconnect GitHub in Settings.",
    unavailable: "Repository access unavailable. Retry loading choices.",
  })[connectionState(browser)] || "Connect GitHub to browse repositories.";
  const updateConnectionStatus = (browser) => {
    const message = browser.querySelector("[data-github-connection-status]");
    if (!message) return;
    const inline = browser.closest("[data-sandbox-repository-picker]");
    const profileHint = inline ? "" : " Every credential profile includes it for private repository checkout.";
    const account = browser.dataset.githubAccount;
    if (browserForm(browser)?.dataset.createOptionsLoading === "true") message.textContent = "Loading GitHub account…";
    else message.textContent = `${githubStateMessage(browser, account ? `Connected as @${account}.` : "GitHub connected.")}${profileHint}`;
    const setup = browser.querySelector("[data-github-setup-link]");
    const loading = browserForm(browser)?.dataset.createOptionsLoading === "true";
    if (setup) {
      // Until choices load the connection is unknown; never offer Connect early.
      setup.hidden = loading;
      setup.textContent = { connected: "Manage GitHub connection", inactive: "Reconnect GitHub" }[connectionState(browser)] || "Connect GitHub";
      if (inline && account && connectionState(browser) === "connected") setup.textContent = `Connected as @${account}`;
    }
    const connectedActions = browser.querySelector("[data-github-connected-actions]");
    if (connectedActions) connectedActions.hidden = loading || connectionState(browser) !== "connected";
  };
  // While repositories or the account load, the list is busy: a spinner sits
  // beside the status and skeleton rows hold the place of rows not yet shown.
  const setGithubBusy = (browser, busy) => {
    const results = browser.querySelector("[data-github-results]");
    if (busy) results?.setAttribute("aria-busy", "true");
    else results?.removeAttribute("aria-busy");
    const spinner = browser.querySelector("[data-github-spinner]");
    if (spinner) spinner.hidden = !busy;
    const placeholder = browser.querySelector("[data-github-placeholder]");
    if (placeholder) placeholder.hidden = !busy || !!results?.querySelector("[data-select-github-repository]");
  };
  // One key for a repository everywhere it is compared: GitHub owner and name
  // ignore case, and a clone URL may or may not end in .git or a slash.
  const repositoryKey = (value) => typeof value === "string" ? value.trim().replace(/\/+$/, "").replace(/\.git$/i, "").toLowerCase() : "";
  const emptyRepositoryRow = (row) => ["repo_url_", "repo_branch_", "repo_mount_"].every((prefix) => !row.querySelector(`[name^="${prefix}"]`)?.value.trim());
  const repositoryLimitReached = (form) => {
    const rows = form.querySelector("[data-repository-rows]");
    const limit = Number(rows?.dataset.repositoryLimit);
    if (!rows || !Number.isSafeInteger(limit) || limit < 1) return false;
    return !Array.from(rows.querySelectorAll("[data-repository-row]")).some(emptyRepositoryRow)
      && nextIndex(rows, "[data-repository-row]") >= limit;
  };
  const isPopoverPicker = (browser) => Boolean(browser?.closest("[data-sandbox-repository-picker]"));
  const isRepositoryUrlQuery = (value) => /^(?:[a-z][a-z0-9+.-]*:|[^/\s]+@[^/\s]+:)/i.test(value);
  const validPastedRepositoryUrl = (source) => {
    if (!source || /[\\?#\s]/.test(source)) return "";
    if (/^[a-z0-9_.-]+@(?:[a-z0-9.-]+|\[[a-f0-9:]+\]):[a-z0-9_.~/-]+$/i.test(source)) return source;
    const parts = /^(https?|ssh|git):\/\/([^/]+)\/(.+)$/.exec(source);
    if (!parts || parts[2].includes("%") || parts[3].endsWith("/")) return "";
    try {
      const url = new URL(source);
      if (!url.hostname || url.password || (url.username && url.protocol !== "ssh:")) return "";
      return source;
    } catch {
      return "";
    }
  };
  const syncPopoverInputMode = (browser) => {
    if (!isPopoverPicker(browser)) return false;
    const filter = browser.querySelector("[data-github-filter]");
    const addUrl = browser.querySelector("[data-sandbox-add-url]");
    const form = browserForm(browser);
    const raw = filter?.value.trim() || "";
    const isUrl = isRepositoryUrlQuery(raw);
    const validUrl = isUrl ? validPastedRepositoryUrl(raw) : "";
    const full = Boolean(form) && repositoryLimitReached(form);
    const alreadyAdded = Boolean(validUrl && form) && Array.from(
      form.querySelectorAll('[data-repository-row] [name^="repo_url_"]'),
      (field) => repositoryKey(field.value),
    ).includes(repositoryKey(validUrl));
    browser.dataset.urlMode = String(isUrl);
    if (addUrl) {
      addUrl.hidden = !validUrl;
      addUrl.disabled = Boolean(validUrl) && (alreadyAdded || full);
    }
    if (isUrl) {
      if (full) setStatus(browser, "This Sandbox has reached its repository limit.");
      else if (validUrl && alreadyAdded) setStatus(browser, "This repository is already added.");
      else if (!validUrl) setStatus(browser, "Enter an HTTP(S), SSH, or git:// repository URL.");
      else setStatus(browser, "");
    }
    return isUrl;
  };
  // Each result says what a click does, derived from the form's repository
  // rows every time they change, so the label never disagrees with the list.
  const syncRepositoryActions = (form) => {
    if (!(form instanceof HTMLFormElement)) return;
    const selected = new Set(Array.from(form.querySelectorAll('[data-repository-row] [name^="repo_url_"]'), (field) => repositoryKey(field.value)));
    selected.delete("");
    const full = repositoryLimitReached(form);
    form.querySelectorAll("[data-github-browser]").forEach((browser) => {
      const popover = isPopoverPicker(browser);
      browser.querySelectorAll("[data-select-github-repository]").forEach((button) => {
        const chosen = selected.has(repositoryKey(button.dataset.repositoryUrl));
        const verb = button.querySelector("[data-github-repository-verb]");
        if (verb) verb.textContent = chosen ? "Remove" : "Add";
        const action = button.querySelector("[data-github-repository-action]");
        if (action) action.textContent = chosen ? "− Remove" : "+ Add";
        button.dataset.repositorySelected = String(chosen);
        button.disabled = popover
          ? chosen || button.hasAttribute("data-repository-unavailable") || full
          : !chosen && (button.hasAttribute("data-repository-unavailable") || full);
      });
      const limit = browser.querySelector("[data-github-repository-limit]");
      if (limit) limit.hidden = !full;
      if (popover && browser.dataset.urlMode === "true") syncPopoverInputMode(browser);
    });
  };
  const browserCurrent = (browser, state, sequence) => browser.isConnected
    && state.sequence === sequence
    && browserForm(browser)?.isConnected && draftIsOpen(browserForm(browser));
  const cancelBrowser = (browser, state) => {
    const busy = state.loading || !!state.retryTimer;
    state.sequence += 1;
    state.controller?.abort();
    state.controller = null;
    window.clearTimeout(state.queryTimer);
    window.clearTimeout(state.retryTimer);
    window.clearTimeout(state.slowTimer);
    state.queryTimer = 0;
    state.retryTimer = 0;
    state.slowTimer = 0;
    state.loading = false;
    // A cancelled load stays pending; opening Create again starts it over.
    if (busy) setGithubBusy(browser, false);
  };
  const popoverStateMessage = (browser) => ({
    inactive: "Reconnect GitHub to browse repositories, or paste a Git URL.",
    unavailable: "GitHub repositories are unavailable right now. Retry loading choices, or paste a Git URL.",
  })[connectionState(browser)] || "Connect GitHub to browse repositories, or paste a Git URL.";
  const resetBrowser = (browser, state) => {
    cancelBrowser(browser, state);
    state.query = browser.querySelector("[data-github-filter]")?.value.trim().toLowerCase().slice(0, 128) || "";
    state.nextToken = "";
    state.seenTokens = new Set();
    state.pages = 0;
    state.matches = 0;
    state.rendered = 0;
    state.pruned = false;
    state.complete = false;
    state.attempt = 0;
    state.pending = connectionState(browser) === "connected";
    browser.querySelector("[data-github-results]")?.replaceChildren();
    browser.querySelector("[data-github-filter-empty]")?.setAttribute("hidden", "");
    browser.querySelector("[data-github-retry]")?.setAttribute("hidden", "");
    browser.querySelector("[data-github-next]")?.setAttribute("hidden", "");
    updateConnectionStatus(browser);
    const filter = browser.querySelector("[data-github-filter]");
    const popover = isPopoverPicker(browser);
    if (filter) filter.disabled = !popover && connectionState(browser) !== "connected";
    const accountLoading = browserForm(browser)?.dataset.createOptionsLoading === "true";
    setGithubBusy(browser, accountLoading);
    if (popover && syncPopoverInputMode(browser)) {
      state.pending = false;
      return;
    }
    if (accountLoading) setStatus(browser, "Loading GitHub account…");
    else if (connectionState(browser) !== "connected") setStatus(browser, popover ? popoverStateMessage(browser) : githubStateMessage(browser, ""));
  };
  const loadingMessage = (state) => state.attempt
    ? `Repositories did not load. Retrying (${state.attempt} of ${transientRetryDelays.length})…`
    : state.query ? `Searching all accessible repositories… ${state.pages} pages checked.` : "Loading GitHub repositories…";
  const githubFailure = (message, transient) => Object.assign(new Error(message), { transient });
  const loadRepositories = async (browser, state, retrying = false) => {
    if (state.loading || state.retryTimer || state.complete || connectionState(browser) !== "connected") return;
    if (state.pages >= 10_000 || state.seenTokens.has(state.nextToken)) {
      state.pending = false;
      setStatus(browser, "Repository paging did not finish safely. Refine the search or retry from the beginning.");
      browser.querySelector("[data-github-retry]").hidden = false;
      return;
    }
    state.pending = true;
    // A closed Create drawer asks GitHub for nothing; opening it starts the load.
    if (!draftIsOpen(browserForm(browser))) return;
    if (!retrying) state.attempt = 0;
    const sequence = state.sequence;
    const token = state.nextToken;
    const controller = new AbortController();
    state.controller = controller;
    state.loading = true;
    setGithubBusy(browser, true);
    browser.querySelector("[data-github-next]").hidden = true;
    browser.querySelector("[data-github-retry]").hidden = true;
    setStatus(browser, loadingMessage(state));
    let timedOut = false;
    const timer = window.setTimeout(() => { timedOut = true; controller.abort(); }, 40_000);
    window.clearTimeout(state.slowTimer);
    state.slowTimer = window.setTimeout(() => {
      if (state.controller === controller) setStatus(browser, state.query ? `Still searching all accessible repositories… ${state.pages} pages checked.` : "Still loading repositories from GitHub…");
    }, githubSlowMs);
    try {
      const endpoint = new URL(browser.dataset.repositoriesUrl, window.location.origin);
      if (endpoint.origin !== window.location.origin || !endpoint.pathname.endsWith("/_fragments/github-repositories") || endpoint.search || endpoint.hash) throw new Error("invalid endpoint");
      const response = await fetch(endpoint, {
        method: "POST", credentials: "same-origin", redirect: "error", signal: controller.signal,
        headers: { Accept: "text/html" },
        body: new URLSearchParams({ _csrf: browserForm(browser)?.querySelector('[name="_csrf"]')?.value || "", page_token: token }),
      }).catch(() => { throw githubFailure("", true); });
      const transient = response.status >= 500 || response.status === 429;
      if (!response.headers.get("content-type")?.startsWith("text/html")) throw githubFailure("invalid content type", transient);
      const html = await readDraftHtml(response);
      if (!browserCurrent(browser, state, sequence) || controller.signal.aborted) return;
      const parsed = new DOMParser().parseFromString(html, "text/html");
      const pages = parsed.querySelectorAll("[data-github-results-page]");
      if (pages.length !== 1 || parsed.querySelector("script")) throw githubFailure("invalid repository response", transient);
      if (!response.ok) throw githubFailure(pages[0].querySelector(".cw-field-error")?.textContent?.trim().slice(0, 240) || "Repository access unavailable. Try again.", transient);
      const next = pages[0].querySelector("[data-github-next]")?.getAttribute("data-page-token") || "";
      if (next && (next === token || state.seenTokens.has(next))) throw new Error("Repository paging returned a repeated page. Retry from the beginning.");
      const page = document.importNode(pages[0], true);
      page.querySelector("[data-github-next]")?.remove();
      const entries = Array.from(page.querySelectorAll("[data-select-github-repository]"));
      entries.forEach((entry) => {
        const name = entry.dataset.repositoryName?.toLowerCase() || "";
        if (state.query && !name.includes(state.query)) entry.closest("li")?.remove();
        else state.matches += 1;
      });
      if (state.query) {
        const visible = Array.from(page.querySelectorAll("[data-select-github-repository]"));
        visible.slice(Math.max(0, 200 - state.rendered)).forEach((entry) => entry.closest("li")?.remove());
      }
      const retained = page.querySelectorAll("[data-select-github-repository]").length;
      const results = browser.querySelector("[data-github-results]");
      if (retained) {
        results.append(page);
        state.rendered += retained;
        syncRepositoryActions(browserForm(browser));
      }
      if (!state.query) {
        while (state.rendered > 200 && results.firstElementChild) {
          const first = results.firstElementChild;
          const scroll = browser.querySelector("[data-github-scroll]");
          const height = first.getBoundingClientRect().height;
          state.rendered -= first.querySelectorAll("[data-select-github-repository]").length;
          first.remove();
          state.pruned = true;
          if (scroll) scroll.scrollTop = Math.max(0, scroll.scrollTop - height);
        }
      }
      state.seenTokens.add(token);
      state.pages += 1;
      state.nextToken = next;
      state.complete = !next;
      state.attempt = 0;
      // A search keeps paging by itself; an unfiltered list waits for scroll or Load more.
      state.pending = !!state.query && !state.complete;
      const popover = isPopoverPicker(browser);
      browser.querySelector("[data-github-filter-empty]").hidden = !state.complete || state.matches !== 0 || !state.query;
      browser.querySelector("[data-github-next]").hidden = popover || state.complete || !!state.query;
      if (popover) {
        setStatus(browser, state.query && !state.complete
          ? `Searching GitHub repositories…`
          : !state.query && state.complete && state.matches === 0
            ? "No repositories are available through this GitHub connection. Use Configure GitHub access to add an organization or repositories, or paste a Git URL."
            : "");
      } else {
        setStatus(browser, state.query
          ? state.complete ? `${state.matches} matching repositories found across ${state.pages} pages.${state.matches > 200 ? " Showing the first 200; refine your search." : ""}` : `Searching all accessible repositories… ${state.pages} pages checked, ${state.matches} matches.`
          : state.complete && state.matches === 0 ? "No repositories are available through this GitHub connection. Use Configure GitHub access to add an organization or repositories, or add a repository by URL."
          : state.complete ? `${state.matches} repositories loaded. Choose one to add.${state.pruned ? " Earlier rows can be found with search." : ""}` : `${state.matches} repositories loaded. Scroll or load more.${state.pruned ? " Earlier rows can be found with search." : ""}`);
      }
    } catch (error) {
      if (!browserCurrent(browser, state, sequence)) return;
      if ((timedOut || error?.transient === true) && state.attempt < transientRetryDelays.length) {
        state.attempt += 1;
        setStatus(browser, loadingMessage(state));
        state.retryTimer = window.setTimeout(() => {
          state.retryTimer = 0;
          if (browserCurrent(browser, state, sequence)) void loadRepositories(browser, state, true);
        }, transientRetryDelays[state.attempt - 1]);
        return;
      }
      state.pending = false;
      state.attempt = 0;
      const known = error?.message && !["invalid endpoint", "invalid content type", "invalid repository response", "draft response limit"].includes(error.message);
      setStatus(browser, timedOut ? "GitHub took too long to list repositories. Retry, or use Add custom Git URL."
        : known ? error.message : "Repository access unavailable. Retry loading repositories.");
      browser.querySelector("[data-github-retry]").hidden = false;
    } finally {
      window.clearTimeout(timer);
      if (state.controller === controller) {
        window.clearTimeout(state.slowTimer);
        state.slowTimer = 0;
        state.controller = null;
        state.loading = false;
        if (!state.retryTimer) setGithubBusy(browser, false);
        if (state.query && !state.complete && !state.retryTimer && browserCurrent(browser, state, sequence) && browser.querySelector("[data-github-retry]").hidden) void loadRepositories(browser, state);
      }
    }
  };
  // Start a load that is still wanted: one deferred while Create was closed,
  // or one cancelled when it closed.
  const resumeRepositories = (browser, state) => {
    if (state.pending && !state.loading && !state.retryTimer && !state.queryTimer) void loadRepositories(browser, state);
  };
  const wireGithubBrowsers = () => {
    document.querySelectorAll("[data-github-browser]").forEach((browser) => {
      if (browsers.has(browser)) return;
      const state = { sequence: 0, controller: null, queryTimer: 0, retryTimer: 0, slowTimer: 0, attempt: 0, pending: false, awaitingAccessReturn: false, query: "", nextToken: "", seenTokens: new Set(), pages: 0, matches: 0, rendered: 0, pruned: false, complete: false, loading: false };
      browsers.set(browser, state);
      if (browser.querySelector("[data-github-results-page]")) {
        state.complete = true; // Static design fixture already contains its example rows.
        updateConnectionStatus(browser);
      } else {
        resetBrowser(browser, state);
        void loadRepositories(browser, state);
      }
      syncRepositoryActions(browserForm(browser));
      const owner = browser.closest("[data-drawer]") || browserForm(browser)?.parentElement;
      if (owner) {
        const observer = new MutationObserver(() => {
          if (!browser.isConnected) { cancelBrowser(browser, state); observer.disconnect(); }
          else if (!draftIsOpen(browserForm(browser))) cancelBrowser(browser, state);
          else resumeRepositories(browser, state);
        });
        observer.observe(owner, { childList: true, attributes: true, attributeFilter: ["hidden", "data-open"] });
      }
    });
  };
  document.addEventListener("input", (event) => {
    if (!(event.target instanceof HTMLInputElement)) return;
    if (event.target.matches('[data-repository-row] [name^="repo_url_"]')) {
      syncRepositoryActions(event.target.closest("[data-environment-form]"));
      return;
    }
    if (!event.target.matches("[data-github-filter]")) return;
    const browser = event.target.closest("[data-github-browser]");
    const state = browsers.get(browser);
    if (!state) return;
    if (syncPopoverInputMode(browser)) {
      cancelBrowser(browser, state);
      state.pending = false;
      return;
    }
    resetBrowser(browser, state);
    if (connectionState(browser) === "connected") {
      state.queryTimer = window.setTimeout(() => {
        state.queryTimer = 0;
        void loadRepositories(browser, state);
      }, 250);
    }
  });
  document.addEventListener("codewire:form-structure-edited", (event) => {
    if (event.target instanceof HTMLFormElement && event.target.matches("[data-environment-form]")) syncRepositoryActions(event.target);
  });
  document.addEventListener("submit", (event) => {
    if (event.submitter?.closest?.("[data-github-browser]")) event.preventDefault();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || !(event.target instanceof HTMLInputElement) || !event.target.matches("[data-github-filter]")) return;
    event.preventDefault();
    const browser = event.target.closest("[data-github-browser]");
    if (!isPopoverPicker(browser)) return;
    const addUrl = browser.querySelector("[data-sandbox-add-url]");
    if (addUrl && !addUrl.hidden && !addUrl.disabled) addUrl.click();
    else browser.querySelector("[data-select-github-repository]:not(:disabled)")?.click();
  });
  document.addEventListener("scroll", (event) => {
    const scroll = event.target;
    if (!(scroll instanceof Element) || !scroll.matches("[data-github-scroll]")) return;
    const browser = scroll.closest("[data-github-browser]");
    const state = browsers.get(browser);
    if (state && !state.query && scroll.scrollTop + scroll.clientHeight >= scroll.scrollHeight - 48) void loadRepositories(browser, state);
  }, true);
  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element)) return;
    const browser = event.target.closest("[data-github-browser]");
    const state = browsers.get(browser);
    if (!state) return;
    if (event.target.closest("[data-github-next]")) { void loadRepositories(browser, state); return; }
    if (event.target.closest("[data-github-access-link]")) {
      state.awaitingAccessReturn = true;
      if (!state.loading) setStatus(browser, "After updating organizations or repositories on GitHub, click Refresh to reload the list.");
      return;
    }
    if (event.target.closest("[data-github-refresh]")) {
      state.awaitingAccessReturn = false;
      resetBrowser(browser, state);
      void loadRepositories(browser, state);
      return;
    }
    if (event.target.closest("[data-github-retry]")) {
      if (state.pages >= 10_000 || state.seenTokens.has(state.nextToken)) resetBrowser(browser, state);
      void loadRepositories(browser, state);
      return;
    }
    const repository = event.target.closest("[data-select-github-repository]");
    if (!(repository instanceof HTMLButtonElement) || repository.disabled) return;
    const form = browserForm(browser);
    if (!(form instanceof HTMLFormElement) || !draftIsOpen(form)) return;
    const key = repositoryKey(repository.dataset.repositoryUrl);
    if (!key) return;
    const existing = Array.from(form.querySelectorAll("[data-repository-row]"));
    // The action follows the rows: a repository already in the list is removed.
    const chosen = existing.filter((item) => repositoryKey(item.querySelector('[name^="repo_url_"]')?.value) === key);
    if (chosen.length) {
      chosen.forEach((item) => item.remove());
      form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
      editDraft(form);
      setStatus(browser, `${repository.dataset.repositoryName || "Repository"} removed.`);
      return;
    }
    const row = existing.find(emptyRepositoryRow)
      || (!repositoryLimitReached(form) && appendTemplateRow(form, "[data-repository-template]", "[data-repository-rows]", "[data-repository-row]"));
    if (!row) return;
    row.querySelector('[name^="repo_url_"]').value = repository.dataset.repositoryUrl || "";
    if (!row.querySelector('[name^="repo_branch_"]').value) row.querySelector('[name^="repo_branch_"]').value = repository.dataset.repositoryBranch || "";
    const mount = row.querySelector('[name^="repo_mount_"]');
    if (mount && !mount.value) mount.value = repository.dataset.repositoryName?.split("/").at(-1) || "";
    form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
    editDraft(form);
    const picker = browser.closest("[data-sandbox-repository-picker]");
    if (picker) {
      picker.hidePopover();
      form.querySelector("[data-sandbox-repository-open]")?.focus({ preventScroll: true });
      return;
    }
    // Every profile includes the account's GitHub connection for checkout.
    if (!selectedProfile(browser)?.value && repository.dataset.repositoryPrivate === "true") setStatus(browser, "Repository added. Select a credential profile for private checkout.");
    row.querySelector('[name^="repo_branch_"]')?.focus();
  });
  window.addEventListener("focus", () => {
    document.querySelectorAll("[data-github-browser]").forEach((browser) => {
      const state = browsers.get(browser);
      if (!state?.awaitingAccessReturn || connectionState(browser) !== "connected" || !draftIsOpen(browserForm(browser))) return;
      state.awaitingAccessReturn = false;
      resetBrowser(browser, state);
      void loadRepositories(browser, state);
    });
  });
  // dashboard.js clears the acknowledged Create draft on every page Create
  // can land on: the Sandboxes list and the new Sandbox's own page.
  wireDraftForms();
  wireCreateOptions();
  wireGithubBrowsers();

  document.addEventListener("focusout", (event) => {
    if (!(event.target instanceof HTMLInputElement) || !event.target.matches("[data-ttl-input]")) return;
    const value = event.target.value.trim().toLocaleLowerCase();
    if (defaultTtl(value)) {
      event.target.value = "";
      return;
    }
    const duration = value.match(/^(\d+)\s*([smhd])$/);
    if (duration) event.target.value = `${duration[1]}${duration[2]}`;
  });

  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element)) return;
    const form = event.target.closest("[data-environment-form]");
    if (!(form instanceof HTMLFormElement)) return;
    const addRepository = event.target.closest("[data-add-repository]");
    if (addRepository) {
      const picker = addRepository.closest("[data-sandbox-repository-picker]");
      const pasted = picker?.querySelector("[data-sandbox-pasted-repository]");
      const browser = picker?.querySelector("[data-github-browser]");
      const value = pasted?.value.trim() || "";
      if (pasted) {
        const validUrl = validPastedRepositoryUrl(value);
        if (!validUrl) {
          if (browser) setStatus(browser, "Enter an HTTP(S), SSH, or git:// repository URL.");
          pasted.focus();
          return;
        }
        if (repositoryLimitReached(form)) {
          if (browser) setStatus(browser, "This Sandbox has reached its repository limit.");
          return;
        }
        const duplicate = Array.from(
          form.querySelectorAll('[data-repository-row] [name^="repo_url_"]'),
          (field) => repositoryKey(field.value),
        ).includes(repositoryKey(validUrl));
        if (duplicate) {
          if (browser) setStatus(browser, "This repository is already added.");
          return;
        }
      }
      const row = appendTemplateRow(form, "[data-repository-template]", "[data-repository-rows]", "[data-repository-row]");
      const urlField = row?.querySelector('[name^="repo_url_"]');
      if (pasted && urlField) {
        urlField.value = value;
        pasted.value = "";
        if (browser) syncPopoverInputMode(browser);
        picker.hidePopover();
      }
      form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
      editDraft(form);
      urlField?.focus();
    } else if (event.target.closest("[data-remove-repository]")) {
      event.target.closest("[data-repository-row]")?.remove();
      form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
      if (!form.querySelector("[data-repository-row]")) form.querySelector("[data-github-filter], [data-add-repository]")?.focus();
    } else if (event.target.closest("[data-add-app-port]")) {
      const row = appendTemplateRow(form, "[data-app-port-template]", "[data-app-port-rows]", "[data-app-port-row]");
      form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
      row?.querySelector('[name^="app_port_"]')?.focus();
    } else if (event.target.closest("[data-remove-app-port]")) {
      event.target.closest("[data-app-port-row]")?.remove();
      form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
      restoreEmptyAppPorts(form);
    } else if (event.target.closest("[data-reset-workspace-image]")) {
      const image = form.querySelector('[name="image"]');
      if (image instanceof HTMLInputElement && image.type !== "hidden" && !image.disabled) {
        image.value = image.placeholder;
        image.dispatchEvent(new Event("input", { bubbles: true }));
      }
    }
  });

  const resetCreateSubmission = (form) => {
    form.removeAttribute("data-create-submitting");
    form.querySelectorAll('[type="submit"][aria-busy], [type="submit"][aria-disabled="true"]').forEach((button) => {
      button.removeAttribute("aria-busy");
      button.removeAttribute("aria-disabled");
    });
    const progress = form.querySelector("[data-create-progress]");
    if (progress instanceof HTMLElement) progress.hidden = true;
  };
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (event.defaultPrevented || !(form instanceof HTMLFormElement) || !form.matches("[data-environment-form]")) return;
    if ((form.dataset.sandboxDetailActive && event.submitter?.name !== "save_preset") || form.dataset.createSubmitting === "true") {
      event.preventDefault();
      return;
    }
    form.dataset.createSubmitting = "true";
    const submitter = event.submitter || form.querySelector('[type="submit"]');
    submitter?.setAttribute("aria-busy", "true");
    submitter?.setAttribute("aria-disabled", "true");
    if (event.submitter?.name !== "save_preset") {
      const progress = form.querySelector("[data-create-progress]");
      if (progress instanceof HTMLElement) {
        const nameField = form.elements.namedItem("name");
        const sandboxName = nameField instanceof HTMLInputElement ? nameField.value.trim() : "";
        const title = progress.querySelector("[data-create-progress-title]");
        if (title) title.textContent = sandboxName ? `Creating ${sandboxName}…` : "Creating Sandbox…";
        progress.hidden = false;
        window.requestAnimationFrame(() => {
          if (!progress.hidden) progress.focus({ preventScroll: true });
        });
      }
    }
  }, true);
  window.addEventListener("pageshow", () => {
    document.querySelectorAll("[data-environment-form]").forEach(resetCreateSubmission);
  });

  // Workspace image choices open as a listbox on the menu surface instead of
  // the browser's datalist popup. Without scripting the datalist still works.
  // Options are read when the list opens, because Create choices load late.
  const comboboxStates = new WeakMap();
  const comboboxInput = (node) => node instanceof HTMLInputElement && node.matches("[data-combobox] input[data-combobox-options]") ? node : null;
  const enhanceComboboxes = () => {
    document.querySelectorAll("[data-combobox] input[list]").forEach((input) => {
      if (!(input instanceof HTMLInputElement) || !input.id) return;
      const listbox = document.createElement("ul");
      listbox.id = `${input.id}-choices`;
      listbox.className = "cw-combobox-list";
      listbox.setAttribute("role", "listbox");
      listbox.setAttribute("aria-label", input.closest("[data-combobox]").dataset.comboboxLabel || "Suggestions");
      listbox.hidden = true;
      input.dataset.comboboxOptions = input.getAttribute("list");
      input.removeAttribute("list");
      input.setAttribute("role", "combobox");
      input.setAttribute("aria-autocomplete", "list");
      input.setAttribute("aria-controls", listbox.id);
      input.setAttribute("aria-expanded", "false");
      input.autocomplete = "off";
      input.closest("[data-combobox]").append(listbox);
      comboboxStates.set(input, { listbox, options: [], active: -1 });
    });
  };
  const closeCombobox = (input) => {
    const state = comboboxStates.get(input);
    if (!state || state.listbox.hidden) return false;
    state.listbox.hidden = true;
    state.active = -1;
    input.setAttribute("aria-expanded", "false");
    input.removeAttribute("aria-activedescendant");
    return true;
  };
  const activateOption = (input, index) => {
    const state = comboboxStates.get(input);
    if (!state || !state.options.length) return;
    state.active = (index + state.options.length) % state.options.length;
    state.options.forEach((option, position) => option.setAttribute("aria-selected", String(position === state.active)));
    const active = state.options[state.active];
    input.setAttribute("aria-activedescendant", active.id);
    active.scrollIntoView({ block: "nearest" });
  };
  const openCombobox = (input, filter) => {
    const state = comboboxStates.get(input);
    const source = document.getElementById(input.dataset.comboboxOptions || "");
    if (!state || !(source instanceof HTMLDataListElement)) return;
    const query = filter ? input.value.trim().toLowerCase() : "";
    const found = [...source.options].filter((option) => option.value
      && (!query || option.value.toLowerCase().includes(query) || option.label.toLowerCase().includes(query)));
    // While typing, a value that already equals every match needs no suggestion.
    const matches = filter && found.every((option) => option.value === input.value) ? [] : found;
    state.options = matches.map((option, index) => {
      const item = document.createElement("li");
      item.id = `${state.listbox.id}-${index}`;
      item.className = "cw-combobox-option";
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", "false");
      item.dataset.value = option.value;
      const name = document.createElement("strong");
      name.textContent = option.label || option.value;
      if (option.dataset.official === "true") {
        const badge = document.createElement("span");
        badge.className = "cw-badge";
        badge.dataset.tone = "info";
        badge.textContent = "Official";
        name.append(" ", badge);
      }
      const reference = document.createElement("code");
      reference.textContent = option.value;
      item.append(name, reference);
      if (option.dataset.description) {
        const description = document.createElement("span");
        description.textContent = option.dataset.description;
        item.append(description);
      }
      return item;
    });
    state.listbox.replaceChildren(...state.options);
    state.active = -1;
    input.removeAttribute("aria-activedescendant");
    const open = state.options.length > 0;
    state.listbox.hidden = !open;
    input.setAttribute("aria-expanded", String(open));
  };
  const chooseOption = (input, option) => {
    closeCombobox(input);
    input.value = option.dataset.value || "";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  };
  document.addEventListener("keydown", (event) => {
    const input = comboboxInput(event.target);
    const state = input && comboboxStates.get(input);
    if (!state) return;
    const open = !state.listbox.hidden;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!open) openCombobox(input, false);
      activateOption(input, event.key === "ArrowDown" ? state.active + 1 : state.active < 0 ? -1 : state.active - 1);
    } else if (event.key === "Enter" && open && state.active >= 0) {
      event.preventDefault();
      chooseOption(input, state.options[state.active]);
    } else if (event.key === "Escape" && closeCombobox(input)) {
      // Close only the list, not the Create drawer around it.
      event.preventDefault();
      event.stopPropagation();
    } else if (event.key === "Tab") {
      closeCombobox(input);
    }
  }, true);
  document.addEventListener("input", (event) => {
    const input = comboboxInput(event.target);
    if (!input || !event.isTrusted) return;
    if (input.value.trim()) openCombobox(input, true); else closeCombobox(input);
  });
  document.addEventListener("click", (event) => {
    const input = comboboxInput(event.target);
    if (input) {
      const state = comboboxStates.get(input);
      if (state?.listbox.hidden) openCombobox(input, false); else closeCombobox(input);
      return;
    }
    const option = event.target instanceof Element ? event.target.closest(".cw-combobox-option") : null;
    const owner = option && document.querySelector(`[aria-controls="${option.parentElement?.id}"]`);
    if (option && comboboxInput(owner)) chooseOption(owner, option);
  });
  // Keep focus in the field while a pointer picks an option.
  document.addEventListener("mousedown", (event) => {
    if (event.target instanceof Element && event.target.closest(".cw-combobox-list")) event.preventDefault();
  });
  document.addEventListener("focusout", (event) => {
    const input = comboboxInput(event.target);
    if (input) closeCombobox(input);
  });
  enhanceComboboxes();
  document.addEventListener("htmx:afterSwap", enhanceComboboxes);
  window.addEventListener("pageshow", enhanceComboboxes);
})();
