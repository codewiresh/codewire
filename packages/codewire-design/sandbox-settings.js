(() => {
  const mounted = new WeakSet();
  const autoNameForms = new WeakMap();
  const adjectives = [
    "amber", "brisk", "calm", "clear", "cool", "coral", "crisp", "deep",
    "fair", "fresh", "golden", "green", "ivory", "keen", "light", "misty",
    "mossy", "pale", "quiet", "silver", "soft", "still", "warm", "wild",
  ];
  const nouns = [
    "alder", "aspen", "birch", "brook", "cedar", "cliff", "cove", "creek",
    "dune", "fern", "field", "glade", "grove", "heath", "knoll", "marsh",
    "meadow", "mesa", "peak", "pine", "ridge", "shore", "willow", "wood",
  ];
  const names = adjectives.flatMap((adjective) => nouns.map((noun) => `${adjective}-${noun}`));

  // Live Sandbox names already visible on the page so pre-filled Create names
  // never collide with an active Sandbox in the same organization.
  const existingSandboxNames = () => {
    const taken = new Set();
    document.querySelectorAll(".cw-rail-item[data-rail-sandbox-name]").forEach((item) => {
      if (!(item instanceof HTMLElement)) return;
      if (item.dataset.railSandboxDeleting === "true") return;
      if (["destroyed", "destroying"].includes(item.dataset.railSandboxState || "")) return;
      const value = (item.dataset.railSandboxName || "").trim().toLowerCase();
      if (value) taken.add(value);
    });
    document.querySelectorAll("#environment-list tr[data-environment-name]").forEach((row) => {
      if (!(row instanceof HTMLElement)) return;
      if (["destroyed", "destroying"].includes(row.dataset.environmentState || "")) return;
      const value = (row.dataset.environmentName || "").trim().toLowerCase();
      if (value) taken.add(value);
    });
    return taken;
  };

  const NETWORK_POLICY_COPY = {
    en: {
      saved: "Network policy saved.",
      failed: "The network policy could not be saved. Open Edit again to review the current policy.",
    },
    ja: {
      saved: "ネットワークポリシーを保存しました。",
      failed: "ネットワークポリシーを保存できませんでした。編集を再度開いて現在のポリシーを確認してください。",
    },
    "zh-CN": {
      saved: "网络策略已保存。",
      failed: "无法保存网络策略。请重新打开编辑以查看当前策略。",
    },
  };
  const networkPolicyCopy = () => {
    const lang = (document.documentElement.lang || "en").trim();
    if (lang.startsWith("ja")) return NETWORK_POLICY_COPY.ja;
    if (lang.startsWith("zh")) return NETWORK_POLICY_COPY["zh-CN"];
    return NETWORK_POLICY_COPY.en;
  };
  const portsSummary = (count) => count === 0 ? "No preview ports" : `${count} preview port${count === 1 ? "" : "s"}`;
  const setSpriteIcon = (useEl, iconId) => {
    if (!useEl) return;
    const base = (useEl.getAttribute("href") || "/assets/codewire/icons-v2.svg").split("#")[0];
    useEl.setAttribute("href", `${base}#${iconId}`);
  };
  const resourcesSummary = (root) => {
    const parts = [];
    for (const name of ["cpu", "memory", "disk"]) {
      const control = root.querySelector(`[name="${name}"]`);
      if (control instanceof HTMLSelectElement && control.selectedOptions[0]) {
        parts.push(control.selectedOptions[0].textContent.trim());
      }
    }
    const ttl = root.querySelector('[name="ttl"]')?.value?.trim();
    if (ttl) parts.push(`delete after ${ttl}`);
    return parts.length ? parts.join(" · ") : "Default";
  };
  const sourcesSummary = (root) => {
    const parts = [];
    const profile = root.querySelector('[name="credential_profile"]');
    if (profile instanceof HTMLSelectElement && profile.value) {
      const label = profile.selectedOptions[0]?.textContent?.trim();
      if (label) parts.push(label.split(" · ")[0].replace(/ \(default\)$/, ""));
    }
    const secretParts = [];
    const project = root.querySelector('[name="secret_project"]');
    if (project instanceof HTMLSelectElement && project.value) {
      const label = project.selectedOptions[0]?.textContent?.trim();
      if (label) secretParts.push(label);
    }
    if (root.querySelector('[name="include_org_secrets"]:checked')) secretParts.push("org");
    if (root.querySelector('[name="include_user_secrets"]:checked')) secretParts.push("personal");
    if (secretParts.length) parts.push(`${secretParts.join(" + ")} secrets`);
    return parts.length ? parts.join(" · ") : "None";
  };

  function mount(panel) {
    if (mounted.has(panel)) return;
    const form = panel.querySelector("[data-environment-form]");
    const title = panel.querySelector("[data-sandbox-settings-title]");
    const back = panel.querySelector("[data-sandbox-back]");
    const getOverviews = () => [...(form?.querySelectorAll("[data-sandbox-overview]") || [])];
    if (!form || !title || !back || !getOverviews().length) return;
    mounted.add(panel);

    const heading = title.textContent;
    const customs = [...form.querySelectorAll("[data-sandbox-manual]")];
    const image = form.querySelector("[data-advanced-image]") || form.querySelector('[name="image"]');
    const imageLocked = Boolean(image?.disabled);
    const script = form.querySelector("[data-sandbox-bash]");
    const install = form.querySelector('[name="install_command"]');
    const imageChoices = form.querySelector("[data-sandbox-image-choices]");
    const presetName = form.elements.namedItem("preset_name");
    const saveFooter = form.querySelector("[data-sandbox-save-footer]");
    const getScreens = () => [...form.querySelectorAll("[data-sandbox-detail]")];
    const getOpeners = () => [...form.querySelectorAll("[data-sandbox-open]")];
    const body = form.querySelector(".cw-drawer-body");
    let current = "";
    let overviewScroll = 0;
    let resize;

    function prepareDynamic() {
      for (const button of getOpeners()) button.hidden = false;
      for (const screen of getScreens()) {
        if (screen instanceof HTMLDetailsElement) {
          screen.open = true;
          const summaryEl = screen.querySelector("summary");
          if (summaryEl) summaryEl.hidden = true;
        }
        // The modal title names the open screen, so its own heading would repeat it.
        const own = screen.querySelector("[data-sandbox-detail-heading]");
        if (own) own.hidden = true;
      }
    }

    function refreshDescriptions() {
      for (const opener of getOpeners()) {
        const summary = opener.querySelector("[data-sandbox-summary]");
        if (!summary) continue;
        if (opener.dataset.sandboxOpen === "resources") {
          summary.textContent = resourcesSummary(form);
        }
        if (opener.dataset.sandboxOpen === "sources") {
          summary.textContent = sourcesSummary(form);
        }
        if (opener.dataset.sandboxOpen === "image") {
          const snapshotSelect = form.elements.namedItem("source_snapshot_id");
          const hasSnapshot = Boolean(snapshotSelect?.value);
          if (hasSnapshot) {
            summary.textContent = "From snapshot";
          } else if (imageLocked) {
            summary.textContent = "Codewire workspace";
          } else {
            const currentImage = (image?.value || "").trim();
            const defaultImage = (image?.placeholder || "").trim();
            const chosen = [...imageChoices.querySelectorAll("[data-image]")].find((choice) => choice.dataset.image === currentImage);
            summary.textContent = !currentImage || currentImage === defaultImage
              ? "Codewire workspace"
              : (chosen?.firstElementChild.textContent || currentImage);
          }
        }
        if (opener.dataset.sandboxOpen === "runtime") {
          summary.textContent = [install.value && "Install command", script.value && "Startup script"].filter(Boolean).join(" · ") || "Not set";
        }
        if (opener.dataset.sandboxOpen === "ports") {
          summary.textContent = portsSummary(form.querySelectorAll("[data-app-port-row]").length);
        }
        if (opener.dataset.sandboxOpen === "network") {
          const choice = form.querySelector('[name="network_policy"]:checked');
          summary.textContent = choice?.closest("label")?.querySelector(".cw-sandbox-policy-copy span")?.textContent || "Hosted default";
        }
        if (opener.dataset.sandboxOpen === "tailscale") {
          const choice = form.querySelector('[name="tailscale_selection"]:checked');
          summary.textContent = choice?.closest("label")?.querySelector("[data-tailscale-option-name]")?.textContent || "Off";
        }
        if (opener.dataset.sandboxOpen === "isolation") {
          const select = form.elements.namedItem("isolation_tier");
          summary.textContent = (select instanceof HTMLSelectElement && select.selectedOptions[0]?.textContent?.trim()) || "Standard";
        }
        if (opener.dataset.sandboxOpen === "privacy") {
          const choice = form.querySelector('[name="visibility"]:checked');
          const isOrg = choice?.value === "organization";
          const privacyScreen = form.querySelector('[data-sandbox-detail="privacy"]');
          const orgName = privacyScreen?.dataset.orgName || "Organization";
          const icon = opener.querySelector("[data-privacy-summary-icon]");
          const text = opener.querySelector("[data-privacy-summary-text]");
          if (icon) setSpriteIcon(icon, isOrg ? "icon-eye" : "icon-eye-off");
          if (text) text.textContent = isOrg ? `Organization · ${orgName}` : "Private · Only you";
          const hasPersonalCreds = Boolean(form.querySelector('[name="credential_profile"]')?.value);
          const hasPersonalSecrets = Boolean(form.querySelector('[name="include_user_secrets"]:checked'));
          const warning = privacyScreen?.querySelector("[data-privacy-warning]");
          const helper = privacyScreen?.querySelector("[data-privacy-helper]");
          const members = privacyScreen?.querySelector("[data-privacy-access-members]");
          const admins = privacyScreen?.querySelector("[data-privacy-access-admins]");
          if (warning) warning.hidden = !(isOrg && (hasPersonalCreds || hasPersonalSecrets));
          if (helper) helper.hidden = isOrg;
          if (members) members.textContent = isOrg ? "Open, terminal, files, ports, start" : "No access unless explicitly granted";
          if (admins) admins.textContent = isOrg ? "Full access" : "Billing, audit logs, Stop and Delete only";
        }
      }
      for (const choice of imageChoices.querySelectorAll("button")) {
        choice.setAttribute("aria-pressed", String(choice.dataset.image === image.value));
      }
      const registryHint = form.querySelector("[data-custom-image-registry-hint]");
      if (registryHint instanceof HTMLElement && image) {
        const currentImage = image.value.trim();
        const defaultImage = (image.placeholder || "").trim();
        registryHint.hidden = imageLocked || !currentImage || currentImage === defaultImage;
      }
    }

    function syncPlacementConstraints() {
      const placementSelect = form.elements.namedItem("placement");
      const isHost = Boolean(
        placementSelect instanceof HTMLSelectElement && placementSelect.value.startsWith("host:")
      );
      const placementHelp = form.querySelector("[data-placement-host-help]");
      if (placementHelp instanceof HTMLElement) placementHelp.hidden = !isHost;

      const snapshotSelect = form.elements.namedItem("source_snapshot_id");
      if (snapshotSelect instanceof HTMLSelectElement) {
        if (isHost && snapshotSelect.value) snapshotSelect.value = "";
        if (form.dataset.createOptionsLoading !== "true") {
          snapshotSelect.disabled = isHost;
        }
      }

      const isolationSelect = form.elements.namedItem("isolation_tier");
      if (isolationSelect instanceof HTMLSelectElement) {
        for (const option of isolationSelect.options) {
          if (option.value === "confidential" && !option.dataset.baseDisabled) {
            option.dataset.baseDisabled = String(option.disabled);
          }
          if (option.value === "gvisor" || option.value === "confidential") {
            if (isHost) {
              option.disabled = true;
            } else if (option.value === "gvisor") {
              option.disabled = false;
            }
          }
        }
        if (isHost && isolationSelect.value !== "standard") {
          isolationSelect.value = "standard";
        }
      }

      return isHost;
    }

    function syncSnapshotConstraints(isHost) {
      const snapshotSelect = form.elements.namedItem("source_snapshot_id");
      const selectedOption = snapshotSelect instanceof HTMLSelectElement
        ? snapshotSelect.options[snapshotSelect.selectedIndex]
        : null;
      const hasSnapshot = Boolean(snapshotSelect instanceof HTMLSelectElement && snapshotSelect.value);
      const minDiskGib = hasSnapshot ? Number(selectedOption?.dataset.snapshotSizeGib || 0) : 0;

      const snapshotHelp = form.querySelector("[data-snapshot-selection-help]");
      if (snapshotHelp instanceof HTMLElement) snapshotHelp.hidden = !hasSnapshot;

      const repositories = form.querySelector("[data-create-repositories]");
      if (repositories instanceof HTMLElement) {
        repositories.hidden = hasSnapshot;
        for (const field of repositories.querySelectorAll("input, select, textarea, button")) {
          if (field instanceof HTMLInputElement || field instanceof HTMLSelectElement || field instanceof HTMLTextAreaElement || field instanceof HTMLButtonElement) {
            field.disabled = hasSnapshot;
          }
        }
      }

      const diskSelect = form.elements.namedItem("disk");
      if (diskSelect instanceof HTMLSelectElement) {
        let firstEligible = null;
        for (const option of diskSelect.options) {
          const gib = Number(option.value || 0);
          const tooSmall = minDiskGib > 0 && gib > 0 && gib < minDiskGib;
          option.disabled = tooSmall;
          if (!tooSmall && firstEligible === null) firstEligible = option.value;
        }
        const currentGib = Number(diskSelect.value || 0);
        if (minDiskGib > 0 && currentGib < minDiskGib && firstEligible !== null) {
          diskSelect.value = firstEligible;
        }
      }

      const diskHelp = form.querySelector("[data-snapshot-disk-help]");
      if (diskHelp instanceof HTMLElement) {
        diskHelp.hidden = !(minDiskGib > 0);
        if (minDiskGib > 0) {
          diskHelp.textContent = `Minimum ${minDiskGib} GiB required for the selected snapshot.`;
        }
      }

      const isolationSelect = form.elements.namedItem("isolation_tier");
      if (isolationSelect instanceof HTMLSelectElement) {
        const confidentialOption = [...isolationSelect.options].find((option) => option.value === "confidential");
        if (confidentialOption) {
          if (!confidentialOption.dataset.baseDisabled) {
            confidentialOption.dataset.baseDisabled = String(confidentialOption.disabled);
          }
          confidentialOption.disabled = isHost || hasSnapshot || confidentialOption.dataset.baseDisabled === "true";
          if (hasSnapshot && isolationSelect.value === "confidential") {
            isolationSelect.value = "standard";
          }
        }
      }

      const presetSelect = form.elements.namedItem("preset_id");
      const presetOption = presetSelect instanceof HTMLSelectElement
        ? presetSelect.options[presetSelect.selectedIndex]
        : null;
      const presetHasRepos = presetOption?.dataset.presetHasRepos === "true";
      const conflictNote = form.querySelector("[data-snapshot-preset-conflict]");
      if (conflictNote instanceof HTMLElement) {
        conflictNote.hidden = !(hasSnapshot && presetHasRepos);
      }

      const submitIdle = form.querySelector("[data-create-footer] .cw-submit-idle");
      if (submitIdle instanceof HTMLElement) {
        submitIdle.textContent = hasSnapshot ? "Create from snapshot" : "Create Sandbox";
      }

      return hasSnapshot;
    }

    function syncRegionControls(isHost, hasSnapshot, inDetail) {
      const regionWrap = form.querySelector("[data-create-region]");
      const regionSelect = form.elements.namedItem("region");
      const hasMultipleRegions = regionSelect instanceof HTMLSelectElement && regionSelect.options.length > 1;
      const hidden = inDetail || !hasMultipleRegions || isHost || hasSnapshot;
      if (regionWrap instanceof HTMLElement) regionWrap.hidden = hidden;
      if (regionSelect instanceof HTMLSelectElement) {
        regionSelect.disabled = !hasMultipleRegions || isHost || hasSnapshot || form.dataset.createOptionsLoading === "true";
      }
      const previewPattern = form.querySelector("[data-create-preview-hint] .cw-preview-pattern");
      if (previewPattern instanceof HTMLElement && previewPattern.dataset.previewOrgSlug) {
        const selectedDomain = !isHost && !hasSnapshot && hasMultipleRegions
          ? regionSelect.options[regionSelect.selectedIndex]?.dataset.regionPreviewDomain || ""
          : "";
        const activeDomain = selectedDomain || previewPattern.dataset.defaultPreviewDomain || "";
        if (activeDomain) {
          previewPattern.textContent = `https://{label}-{sandbox-id-prefix}-${previewPattern.dataset.previewOrgSlug}.${activeDomain}`;
        }
      }
    }

    function render() {
      prepareDynamic();
      const preset = form.elements.namedItem("preset_id");
      const chosen = Boolean(preset?.value);
      const isHost = syncPlacementConstraints();
      const hasSnapshot = syncSnapshotConstraints(isHost);
      const screens = getScreens();
      const active = screens.find((screen) => screen.dataset.sandboxDetail === current);
      for (const custom of customs) {
        custom.disabled = chosen;
        // A fieldset with only overview rows has nothing to show on a detail screen.
        custom.hidden = chosen || Boolean(current && !custom.contains(active));
      }
      const isolationWrap = form.querySelector("[data-create-isolation]");
      if (isolationWrap && isolationWrap.querySelector("[data-sandbox-detail]")) {
        isolationWrap.hidden = Boolean(current && !isolationWrap.contains(active));
      }
      form.dataset.sandboxDetailActive = current;
      for (const primary of form.querySelectorAll("[data-sandbox-primary]")) primary.hidden = Boolean(current);
      syncRegionControls(isHost, hasSnapshot, Boolean(current));
      for (const overview of getOverviews()) overview.hidden = Boolean(current);
      back.hidden = !current;
      for (const screen of screens) screen.hidden = screen !== active;
      const footer = form.querySelector("[data-create-footer]");
      footer.toggleAttribute("data-sandbox-detail-active", Boolean(current));
      const save = footer.querySelector("[data-sandbox-preset-open]");
      if (save) save.hidden = chosen || hasSnapshot || isHost || form.dataset.createOptionsLoading === "true";
      if (saveFooter) saveFooter.hidden = current !== "preset";
      refreshDescriptions();
    }

    function show(key) {
      if (key === current) return;
      const previous = current;
      if (!previous) overviewScroll = body.scrollTop;
      resize?.cancel();
      const before = panel.getBoundingClientRect().height;
      current = key;
      render();
      const active = key || previous;
      const opener = active === "preset" ? form.querySelector("[data-sandbox-preset-open]") : getOpeners().find((button) => button.dataset.sandboxOpen === active);
      title.textContent = key ? (opener?.querySelector(".cw-sandbox-section-name") || opener)?.textContent || "Save as preset" : heading;
      body.scrollTop = key ? 0 : overviewScroll;
      (key === "preset" ? presetName : key ? title : opener)?.focus({ preventScroll: true });
      const after = panel.getBoundingClientRect().height;
      if (before && before !== after && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
        resize = panel.animate([{ height: `${before}px` }, { height: `${after}px` }], { duration: 160, easing: "ease-out" });
      }
    }

    function populateImages() {
      if (imageLocked) {
        imageChoices.replaceChildren();
        imageChoices.hidden = true;
        return;
      }
      const catalog = form.querySelector("[data-create-image-options]");
      const unique = new Map([[image.placeholder, "Codewire workspace"]]);
      for (const option of catalog.options) {
        if (option.value && option.value !== image.placeholder && !unique.has(option.value)) unique.set(option.value, option.label);
      }
      imageChoices.replaceChildren();
      for (const [value, label] of unique) {
        const item = document.createElement("li");
        const button = document.createElement("button");
        button.type = "button";
        button.className = "cw-row-button cw-sandbox-image-option";
        button.dataset.image = value;
        const name = document.createElement("span");
        name.textContent = label;
        const reference = document.createElement("small");
        reference.textContent = value;
        button.append(name, reference);
        item.append(button);
        imageChoices.append(item);
      }
    }

    const name = form.elements.namedItem("name");
    const generate = panel.querySelector("[data-sandbox-name]");
    let autoGeneratedName = "";
    function newName() {
      const taken = existingSandboxNames();
      const current = (name?.value || "").trim().toLowerCase();
      const choices = names.filter((candidate) => candidate !== current && !taken.has(candidate));
      if (choices.length) return choices[Math.floor(Math.random() * choices.length)];
      const base = names[Math.floor(Math.random() * names.length)];
      for (let suffix = 2; suffix < 10_000; suffix += 1) {
        const candidate = `${base}-${suffix}`;
        if (candidate !== current && !taken.has(candidate)) return candidate;
      }
      return `${base}-${Date.now().toString(36)}`;
    }
    const reconcileAutoName = (force = false) => {
      if (!(name instanceof HTMLInputElement) || !autoGeneratedName || name.value !== autoGeneratedName) return;
      if (form.dataset.createSubmitting === "true") return;
      if (!force && !existingSandboxNames().has(autoGeneratedName.toLowerCase())) return;
      autoGeneratedName = newName();
      name.defaultValue = name.value = autoGeneratedName;
    };
    autoNameForms.set(form, reconcileAutoName);
    if (name instanceof HTMLInputElement && !name.value && !name.hasAttribute("aria-invalid")) {
      autoGeneratedName = newName();
      name.defaultValue = name.value = autoGeneratedName;
    }
    name?.addEventListener("input", () => {
      if (name.value !== autoGeneratedName) autoGeneratedName = "";
    });
    generate.hidden = false;
    generate.addEventListener("click", () => {
      autoGeneratedName = newName();
      name.value = autoGeneratedName;
      name.dispatchEvent(new Event("input", { bubbles: true }));
    });

    back.addEventListener("click", () => show(""));
    form.addEventListener("click", (event) => {
      if (event.target.closest("[data-sandbox-preset-open]") && form.reportValidity()) {
        show("preset");
        return;
      }
      const openButton = event.target.closest("[data-sandbox-open]");
      if (openButton && form.contains(openButton)) {
        show(openButton.dataset.sandboxOpen);
        return;
      }
      const jumpButton = event.target.closest("[data-sandbox-jump]");
      if (jumpButton && form.contains(jumpButton)) show(jumpButton.dataset.sandboxJump);
    });
    presetName?.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        form.requestSubmit(saveFooter.querySelector("button"));
      }
    });
    prepareDynamic();

    const repositoryPicker = form.querySelector("[data-sandbox-repository-picker]");
    const repositoryOpen = form.querySelector("[data-sandbox-repository-open]");
    repositoryPicker.setAttribute("popover", "auto");
    repositoryOpen.hidden = false;
    form.querySelector("[data-sandbox-repository-manual]").hidden = true;
    repositoryPicker.addEventListener("beforetoggle", ({ newState }) => {
      const input = repositoryPicker.querySelector("[data-github-filter]");
      if (newState === "open") {
        window.requestAnimationFrame(() => input?.focus({ preventScroll: true }));
      } else if (input && input.value) {
        input.value = "";
        input.dispatchEvent(new Event("input", { bubbles: true }));
      }
    });
    for (const row of form.querySelectorAll("[data-repository-row]")) {
      if ([...row.querySelectorAll("input")].every((field) => !field.value)) row.remove();
    }

    if (!imageLocked) {
      image.removeAttribute("list");
      imageChoices.hidden = false;
      imageChoices.addEventListener("click", (event) => {
        const button = event.target.closest("[data-image]");
        if (!button) return;
        image.value = button.dataset.image;
        image.dispatchEvent(new Event("input", { bubbles: true }));
      });
    }
    mountBashEditor(script, { example: "#!/usr/bin/env bash\nnpm run dev", copyLabel: "Copy startup script", maxBytes: 16 * 1024 });
    panel.querySelector(".cw-bash-footer span").textContent = "Files up to 16 KB";
    form.addEventListener("input", refreshDescriptions);
    form.addEventListener("codewire:form-structure-edited", refreshDescriptions);
    form.addEventListener("change", (event) => {
      if (event.target.name === "preset_id" || event.target.name === "source_snapshot_id" || event.target.name === "placement" || event.target.name === "region") render();
      else refreshDescriptions();
    });
    form.addEventListener("invalid", (event) => {
      const detail = event.target.closest("[data-sandbox-detail]");
      if (detail?.hidden) show(detail.dataset.sandboxDetail);
    }, true);
    form.addEventListener("codewire:sandbox-choices-loaded", () => {
      populateImages();
      render();
    });
    populateImages();
    render();
    if (form.querySelector("[data-sandbox-show-on-load]")) show("preset");
    else if (!form.querySelector("[data-sandbox-manual]:disabled")) {
      const refused = getScreens().find((screen) => screen.dataset.sandboxDetail !== "preset" && screen.querySelector('[aria-invalid="true"]'));
      if (refused) show(refused.dataset.sandboxDetail);
    }
  }

  const workspaceDialogs = new WeakMap();
  function ensureWorkspaceDialog(dialog) {
    if (!dialog || workspaceDialogs.has(dialog)) return;
    const state = { onBack: null, onOpen: null, onClose: null, onBeforeSwap: null };
    workspaceDialogs.set(dialog, state);
    dialog.querySelector("[data-workspace-back]")?.addEventListener("click", () => state.onBack?.());
    dialog.addEventListener("codewire:dialog-open", () => state.onOpen?.());
    dialog.addEventListener("close", () => state.onClose?.());
    dialog.addEventListener("htmx:beforeSwap", (event) => state.onBeforeSwap?.(event));
  }

  function mountWorkspace(content) {
    const overview = content.querySelector("[data-workspace-settings-overview]");
    const details = [...content.querySelectorAll("[data-workspace-detail]")];
    if (!overview || !details.length || mounted.has(overview)) return;
    mounted.add(overview);
    const dialog = content.closest("dialog");
    ensureWorkspaceDialog(dialog);
    const dialogState = dialog ? workspaceDialogs.get(dialog) : null;
    const headerBack = dialog?.querySelector("[data-workspace-back]");
    const headerTitle = dialog?.querySelector("[data-workspace-settings-title]");
    const defaultTitle = headerTitle?.dataset.defaultTitle || headerTitle?.textContent?.trim() || "Edit Sandbox";
    if (headerTitle && !headerTitle.dataset.defaultTitle) headerTitle.dataset.defaultTitle = defaultTitle;
    const save = content.querySelector("[data-workspace-network-save]");
    const summary = overview.querySelector("[data-workspace-network-summary]");
    const network = details.find((detail) => detail.dataset.workspaceDetail === "network");
    const sources = details.find((detail) => detail.dataset.workspaceDetail === "sources");
    const sourcesValue = overview.querySelector("[data-workspace-sources-summary]");
    let initial = network?.querySelector('[name="network_policy"]:checked')?.value;
    const networkForm = network?.querySelector("#workspace-network-policy");
    const networkStatus = network?.querySelector("[data-workspace-network-status]");
    const opener = (key) => overview.querySelector(`[data-workspace-detail-open="${key}"]`);
    const resizeDialog = document.getElementById("sandbox-resize");
    const resizeSlot = content.querySelector("[data-workspace-resize-slot]");
    let current = "";
    let embeddedResize = false;

    const attachResize = () => {
      if (embeddedResize || !resizeDialog || !resizeSlot) return;
      const resizeContent = resizeDialog.querySelector("[data-resize-content]");
      const resizeActions = resizeDialog.querySelector(".cw-dialog-actions");
      if (!resizeContent || !resizeActions) return;
      const fallback = resizeSlot.querySelector("[data-workspace-resize-fallback]");
      if (fallback) fallback.hidden = true;
      resizeSlot.append(resizeContent, resizeActions);
      embeddedResize = true;
      resizeDialog.dispatchEvent(new Event("codewire:resize-embed-open"));
    };
    const detachResize = () => {
      if (!embeddedResize || !resizeDialog || !resizeSlot) return;
      const resizeContent = resizeSlot.querySelector("[data-resize-content]");
      const resizeActions = resizeSlot.querySelector(".cw-dialog-actions");
      if (resizeContent) resizeDialog.append(resizeContent);
      if (resizeActions) resizeDialog.append(resizeActions);
      const fallback = resizeSlot.querySelector("[data-workspace-resize-fallback]");
      if (fallback) fallback.hidden = false;
      embeddedResize = false;
      resizeDialog.dispatchEvent(new Event("codewire:resize-embed-close"));
    };

    const show = (key) => {
      if (current === "resources" && key !== "resources") detachResize();
      current = key;
      overview.hidden = Boolean(key);
      for (const detail of details) detail.hidden = detail.dataset.workspaceDetail !== key;
      if (key === "resources") attachResize();
      if (headerBack) headerBack.hidden = !key;
      if (headerTitle) {
        const activeOpener = key ? opener(key) : null;
        const activeDetail = key ? details.find((detail) => detail.dataset.workspaceDetail === key) : null;
        const fallbackTitle = headerTitle.dataset.defaultTitle || defaultTitle;
        headerTitle.textContent = key
          ? activeOpener?.querySelector(".cw-sandbox-section-name")?.textContent?.trim()
            || activeDetail?.querySelector("h3")?.textContent?.trim()
            || fallbackTitle
          : fallbackTitle;
      }
      content.scrollTop = 0;
    };

    const goBack = () => {
      if (current === "resources" && embeddedResize) {
        const reviewBack = resizeDialog?.querySelector("[data-resize-back]:not([hidden])");
        if (reviewBack instanceof HTMLButtonElement) {
          reviewBack.click();
          return;
        }
      }
      const previous = current;
      show("");
      opener(previous)?.focus({ preventScroll: true });
    };

    const applyPending = () => {
      if (!overview.isConnected) return;
      const pendingDetail = content.dataset.workspaceInitialDetail || dialog?.dataset.pendingWorkspaceDetail || "";
      if (content.dataset.workspaceInitialDetail) content.dataset.workspaceInitialDetail = "";
      if (dialog?.dataset.pendingWorkspaceDetail) delete dialog.dataset.pendingWorkspaceDetail;
      if (pendingDetail && details.some((detail) => detail.dataset.workspaceDetail === pendingDetail)) {
        show(pendingDetail);
        (headerTitle || details.find((detail) => detail.dataset.workspaceDetail === pendingDetail)?.querySelector("h3"))?.focus({ preventScroll: true });
      } else {
        show("");
      }
    };

    if (dialogState) {
      dialogState.onBack = () => { if (overview.isConnected) goBack(); };
      dialogState.onOpen = applyPending;
      dialogState.onClose = () => { if (overview.isConnected) show(""); };
      dialogState.onBeforeSwap = (event) => {
        if (event.target === content) detachResize();
      };
    }

    overview.addEventListener("click", (event) => {
      const open = event.target.closest("[data-workspace-detail-open]");
      if (!open) return;
      const key = open.dataset.workspaceDetailOpen;
      show(key);
      (headerTitle || details.find((detail) => detail.dataset.workspaceDetail === key)?.querySelector("h3"))?.focus({ preventScroll: true });
    });
    for (const detail of details) {
      detail.querySelector("[data-workspace-detail-back]")?.addEventListener("click", goBack);
    }
    sources?.addEventListener("change", () => {
      if (sourcesValue) sourcesValue.textContent = sourcesSummary(sources);
    });
    network?.addEventListener("change", (event) => {
      if (event.target.name !== "network_policy") return;
      if (networkStatus) {
        networkStatus.hidden = true;
        networkStatus.textContent = "";
      }
      if (save) save.hidden = event.target.value === initial;
      if (summary) summary.textContent = event.target.closest("label").querySelector(".cw-sandbox-policy-copy span").textContent;
    });
    // Save network policy in place so open terminal/agent/desktop tabs on the
    // Sandbox page are never reloaded or torn down by a 303 form navigation.
    networkForm?.addEventListener("submit", async (event) => {
      if (!(networkForm instanceof HTMLFormElement)) return;
      event.preventDefault();
      if (save?.getAttribute("aria-disabled") === "true") return;
      let endpoint;
      try {
        endpoint = new URL(networkForm.action, window.location.origin);
      } catch {
        return;
      }
      if (endpoint.origin !== window.location.origin) return;
      const checked = network?.querySelector('[name="network_policy"]:checked');
      const selectedValue = checked instanceof HTMLInputElement ? checked.value : "";
      const selectedLabel = checked?.closest("label")?.querySelector(".cw-sandbox-policy-copy span")?.textContent?.trim() || "";
      const copy = networkPolicyCopy();
      if (save) save.setAttribute("aria-disabled", "true");
      if (networkStatus) {
        networkStatus.hidden = true;
        networkStatus.textContent = "";
      }
      try {
        const body = new URLSearchParams();
        for (const [key, value] of new FormData(networkForm).entries()) {
          if (typeof value === "string") body.append(key, value);
        }
        const response = await fetch(endpoint.href, {
          method: "POST",
          credentials: "same-origin",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
          },
          body,
        });
        if (response.status === 401) {
          const target = new URL("/login", window.location.origin);
          target.searchParams.set("return_to", `${window.location.pathname}${window.location.search}`);
          window.location.replace(target.href);
          return;
        }
        let payload = null;
        try {
          payload = await response.json();
        } catch {
          payload = null;
        }
        if (response.ok && payload?.ok) {
          initial = selectedValue;
          if (save) save.hidden = true;
          if (summary && selectedLabel) summary.textContent = selectedLabel;
          if (selectedLabel) {
            document.querySelectorAll("[data-sandbox-network-policy]").forEach((node) => {
              node.textContent = selectedLabel;
            });
          }
          if (networkStatus) {
            networkStatus.className = "cw-alert";
            networkStatus.setAttribute("role", "status");
            networkStatus.textContent = copy.saved;
            networkStatus.hidden = false;
          }
          return;
        }
        if (networkStatus) {
          networkStatus.className = "cw-alert cw-alert--error";
          networkStatus.setAttribute("role", "alert");
          networkStatus.textContent = copy.failed;
          networkStatus.hidden = false;
        }
      } catch {
        if (networkStatus) {
          networkStatus.className = "cw-alert cw-alert--error";
          networkStatus.setAttribute("role", "alert");
          networkStatus.textContent = copy.failed;
          networkStatus.hidden = false;
        }
      } finally {
        save?.removeAttribute("aria-disabled");
      }
    });
    const privacy = details.find((detail) => detail.dataset.workspaceDetail === "privacy");
    const privacySave = privacy?.querySelector("[data-workspace-privacy-save]");
    const initialPrivacy = privacy?.querySelector('[name="visibility"]:checked')?.value;
    privacy?.addEventListener("change", (event) => {
      if (event.target.name !== "visibility") return;
      const isOrg = event.target.value === "organization";
      const orgName = privacy.dataset.orgName || "Organization";
      const hasPersonal = privacy.dataset.hasPersonalSources === "true";
      if (privacySave) privacySave.hidden = event.target.value === initialPrivacy;
      const icon = overview.querySelector("[data-workspace-privacy-icon]");
      const text = overview.querySelector("[data-workspace-privacy-text]");
      if (icon) setSpriteIcon(icon, isOrg ? "icon-eye" : "icon-eye-off");
      if (text) text.textContent = isOrg ? `Organization · ${orgName}` : "Private · Only you";
      const warning = privacy.querySelector("[data-workspace-privacy-warning]");
      const helper = privacy.querySelector("[data-workspace-privacy-helper]");
      const members = privacy.querySelector("[data-workspace-privacy-members]");
      const admins = privacy.querySelector("[data-workspace-privacy-admins]");
      if (warning) warning.hidden = !(isOrg && hasPersonal);
      if (helper) {
        helper.textContent = isOrg
          ? "Switching to Private immediately ends other members' active sessions on this Sandbox."
          : "Organization owners and admins can still see Private Sandboxes in billing and audit logs, and may Stop or Delete them, but cannot open sessions or edit settings.";
      }
      if (members) members.textContent = isOrg ? "Open, terminal, files, ports, start" : "No access unless explicitly granted";
      if (admins) admins.textContent = isOrg ? "Full access" : "Billing, audit logs, Stop and Delete only";
    });
    applyPending();
    const ports = content.querySelector("#sandbox-ports-content");
    const portsValue = overview.querySelector("[data-workspace-ports-summary]");
    const countPorts = () => {
      // The fragment is still loading until its list arrives.
      if (portsValue && ports?.querySelector(".cw-port-list")) portsValue.textContent = portsSummary(ports.querySelectorAll(".cw-port-row").length);
    };
    ports?.addEventListener("htmx:afterSwap", countPorts);
    for (const failure of ["htmx:responseError", "htmx:sendError", "htmx:timeout"]) {
      ports?.addEventListener(failure, (event) => {
        if (portsValue && event.detail?.elt === ports) portsValue.textContent = "Preview ports could not be loaded";
      });
    }
    countPorts();
  }

  const wire = () => {
    document.querySelectorAll(".cw-sandbox-settings").forEach(mount);
    document.querySelectorAll("#sandbox-settings-content").forEach(mountWorkspace);
  };
  const openInventorySettings = (trigger, { detail = "" } = {}) => {
    const dialog = document.getElementById("sandbox-ports");
    if (!(dialog instanceof HTMLDialogElement) || dialog.open) return false;
    const settingsUrl = trigger.dataset.settingsUrl || "";
    const name = (trigger.dataset.environmentName || "").trim();
    const openMenu = trigger.closest("details.cw-menu[open]");
    if (openMenu instanceof HTMLDetailsElement) openMenu.open = false;

    const headerTitle = dialog.querySelector("[data-workspace-settings-title]");
    const headerBack = dialog.querySelector("[data-workspace-back]");
    const baseTitle = name ? `Edit ${name}` : "Edit Sandbox";
    if (headerTitle) {
      headerTitle.dataset.defaultTitle = baseTitle;
      headerTitle.textContent = detail === "ports" ? "Ports" : baseTitle;
    }
    if (headerBack) headerBack.hidden = true;
    if (detail) dialog.dataset.pendingWorkspaceDetail = detail;
    else delete dialog.dataset.pendingWorkspaceDetail;

    if (settingsUrl && /^\/[a-z0-9][a-z0-9-]*\/[0-9a-f-]{36}\/_fragments\/sandbox-settings$/.test(settingsUrl)) {
      dialog.setAttribute("hx-get", settingsUrl);
      const content = dialog.querySelector("#sandbox-settings-content");
      if (content) {
        const loading = document.createElement("p");
        loading.setAttribute("role", "status");
        loading.textContent = detail === "ports" ? "Loading preview ports…" : "Loading Sandbox settings…";
        content.replaceChildren(loading);
      }
      window.htmx?.process(dialog);
    }

    document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog, opener: trigger } }));
    return true;
  };

  document.addEventListener("click", (event) => {
    const inventoryTrigger = event.target instanceof Element
      ? event.target.closest("[data-inventory-edit], [data-inventory-ports]")
      : null;
    if (inventoryTrigger instanceof HTMLButtonElement) {
      const detail = inventoryTrigger.hasAttribute("data-inventory-ports") ? "ports" : "";
      if (openInventorySettings(inventoryTrigger, { detail })) {
        event.preventDefault();
        return;
      }
    }
    const trigger = event.target instanceof Element ? event.target.closest("[data-open-workspace-detail]") : null;
    if (!trigger) return;
    const dialogId = trigger.dataset.dialogOpen;
    const dialog = dialogId ? document.getElementById(dialogId) : null;
    if (dialog) dialog.dataset.pendingWorkspaceDetail = trigger.dataset.openWorkspaceDetail;
  }, true);
  const reconcileAllAutoNames = (force = false) => {
    document.querySelectorAll("[data-environment-form]").forEach((form) => {
      autoNameForms.get(form)?.(force);
    });
  };
  document.addEventListener("htmx:afterSwap", (event) => {
    wire();
    const target = event.target instanceof Element ? event.target : null;
    if (target?.matches("[data-sandbox-rail], #environment-list")) reconcileAllAutoNames(false);
  });
  document.addEventListener("codewire:row-replaced", () => reconcileAllAutoNames(false));
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) reconcileAllAutoNames(true);
  });
  document.addEventListener("codewire:drawer-replaced", wire);
  wire();
  const params = new URLSearchParams(window.location.search);
  if (params.get("edit") === "1") {
    const dialog = document.getElementById("sandbox-ports");
    if (dialog instanceof HTMLDialogElement) {
      params.delete("edit");
      const query = params.toString();
      window.history.replaceState(window.history.state, "", `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`);
      const openEditDialog = () => {
        window.htmx?.process(dialog);
        document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog } }));
      };
      // htmx parses its config and processes the DOM on DOMContentLoaded.
      // Deferring until DOMContentLoaded guarantees codewire:dialog-open
      // fires after htmx has bound the dialog's hx-get trigger.
      if (document.readyState === "complete") {
        window.requestAnimationFrame(openEditDialog);
      } else {
        document.addEventListener("DOMContentLoaded", () => {
          window.requestAnimationFrame(openEditDialog);
        }, { once: true });
      }
    }
  }
})();
