(() => {
  const mounted = new WeakSet();
  const adjectives = ["amber", "brisk", "calm", "golden", "misty", "silver", "still"];
  const nouns = ["cedar", "creek", "fern", "meadow", "ridge", "willow", "wood"];
  const names = adjectives.flatMap((adjective) => nouns.map((noun) => `${adjective}-${noun}`));

  function mount(panel) {
    if (mounted.has(panel)) return;
    const form = panel.querySelector("[data-environment-form]");
    const title = panel.querySelector("[data-sandbox-settings-title]");
    const back = panel.querySelector("[data-sandbox-back]");
    const overview = form?.querySelector("[data-sandbox-overview]");
    if (!form || !title || !back || !overview) return;
    mounted.add(panel);

    const heading = title.textContent;
    const custom = form.querySelector("[data-sandbox-manual]");
    const image = form.querySelector('[name="image"]');
    const script = form.querySelector("[data-sandbox-bash]");
    const install = form.querySelector('[name="install_command"]');
    const imageChoices = form.querySelector("[data-sandbox-image-choices]");
    const presetName = form.elements.namedItem("preset_name");
    const saveFooter = form.querySelector("[data-sandbox-save-footer]");
    const screens = [...form.querySelectorAll("[data-sandbox-detail]")];
    const openers = [...form.querySelectorAll("[data-sandbox-open]")];
    const body = form.querySelector(".cw-drawer-body");
    let current = "";
    let overviewScroll = 0;
    let resize;

    function refreshDescriptions() {
      for (const opener of openers) {
        const summary = opener.querySelector("[data-sandbox-summary]");
        if (opener.dataset.sandboxOpen === "image") {
          const chosen = [...imageChoices.querySelectorAll("[data-image]")].find((choice) => choice.dataset.image === image.value);
          summary.textContent = chosen?.firstElementChild.textContent || image.value || "From repository";
        }
        if (opener.dataset.sandboxOpen === "runtime") {
          summary.textContent = [install.value && "Install command", script.value && "Startup script"].filter(Boolean).join(" · ") || "Not set";
        }
        if (opener.dataset.sandboxOpen === "network") {
          const choice = form.querySelector('[name="network_policy"]:checked');
          summary.textContent = choice?.closest("label")?.querySelector(".cw-sandbox-policy-copy span")?.textContent || "Hosted default";
        }
      }
      for (const choice of imageChoices.querySelectorAll("button")) {
        choice.setAttribute("aria-pressed", String(choice.dataset.image === image.value));
      }
    }

    function render() {
      const preset = form.elements.namedItem("preset_id");
      const chosen = Boolean(preset?.value);
      custom.disabled = chosen;
      custom.hidden = chosen;
      form.dataset.sandboxDetailActive = current;
      for (const primary of form.querySelectorAll("[data-sandbox-primary]")) primary.hidden = Boolean(current);
      overview.hidden = Boolean(current);
      back.hidden = !current;
      for (const screen of screens) screen.hidden = screen.dataset.sandboxDetail !== current;
      const footer = form.querySelector("[data-create-footer]");
      footer.toggleAttribute("data-sandbox-detail-active", Boolean(current));
      const save = footer.querySelector("[data-sandbox-preset-open]");
      if (save) save.hidden = chosen || form.dataset.createOptionsLoading === "true";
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
      const opener = active === "preset" ? form.querySelector("[data-sandbox-preset-open]") : openers.find((button) => button.dataset.sandboxOpen === active);
      title.textContent = key ? (opener?.querySelector(".cw-sandbox-section-name") || opener)?.textContent || "Save as preset" : heading;
      body.scrollTop = key ? 0 : overviewScroll;
      (key === "preset" ? presetName : key ? title : opener)?.focus({ preventScroll: true });
      const after = panel.getBoundingClientRect().height;
      if (before && before !== after && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
        resize = panel.animate([{ height: `${before}px` }, { height: `${after}px` }], { duration: 160, easing: "ease-out" });
      }
    }

    function populateImages() {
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
    function newName() {
      const choices = names.filter((candidate) => candidate !== name.value);
      return choices[Math.floor(Math.random() * choices.length)];
    }
    if (!name.value && !name.hasAttribute("aria-invalid")) name.defaultValue = name.value = newName();
    generate.hidden = false;
    generate.addEventListener("click", () => {
      name.value = newName();
      name.dispatchEvent(new Event("input", { bubbles: true }));
    });

    back.addEventListener("click", () => show(""));
    form.addEventListener("click", (event) => {
      if (event.target.closest("[data-sandbox-preset-open]") && form.reportValidity()) show("preset");
    });
    presetName?.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        form.requestSubmit(saveFooter.querySelector("button"));
      }
    });
    for (const button of openers) {
      button.hidden = false;
      button.addEventListener("click", () => show(button.dataset.sandboxOpen));
    }
    for (const screen of screens) {
      if (screen instanceof HTMLDetailsElement) {
        screen.open = true;
        screen.querySelector("summary").hidden = true;
      }
    }

    const repositoryPicker = form.querySelector("[data-sandbox-repository-picker]");
    const repositoryOpen = form.querySelector("[data-sandbox-repository-open]");
    repositoryPicker.setAttribute("popover", "auto");
    repositoryOpen.hidden = false;
    form.querySelector("[data-sandbox-repository-manual]").hidden = true;
    const pastedRepository = repositoryPicker.querySelector("[data-sandbox-pasted-repository]");
    pastedRepository.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        repositoryPicker.querySelector("[data-sandbox-add-url]").click();
      }
    });
    for (const row of form.querySelectorAll("[data-repository-row]")) {
      if ([...row.querySelectorAll("input")].every((field) => !field.value)) row.remove();
    }

    image.removeAttribute("list");
    imageChoices.hidden = false;
    imageChoices.addEventListener("click", (event) => {
      const button = event.target.closest("[data-image]");
      if (!button) return;
      image.value = button.dataset.image;
      image.dispatchEvent(new Event("input", { bubbles: true }));
    });
    mountBashEditor(script, { example: "#!/usr/bin/env bash\nnpm run dev", copyLabel: "Copy startup script", maxBytes: 16 * 1024 });
    panel.querySelector(".cw-bash-footer span").textContent = "Files up to 16 KB";
    form.addEventListener("input", refreshDescriptions);
    form.addEventListener("change", (event) => {
      if (event.target.name === "preset_id") render();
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
    else if (image.hasAttribute("aria-invalid") && !custom.hidden) show("image");
  }

  function mountWorkspace(content) {
    const overview = content.querySelector("[data-workspace-settings-overview]");
    const detail = content.querySelector("[data-workspace-network-detail]");
    if (!overview || !detail || mounted.has(overview)) return;
    mounted.add(overview);
    const open = overview.querySelector("[data-workspace-network-open]");
    const back = detail.querySelector("[data-workspace-network-back]");
    const save = overview.querySelector("[data-workspace-network-save]");
    const summary = overview.querySelector("[data-workspace-network-summary]");
    const initial = detail.querySelector('[name="network_policy"]:checked')?.value;
    open.addEventListener("click", () => {
      overview.hidden = true;
      detail.hidden = false;
      detail.querySelector("h3").focus();
    });
    back.addEventListener("click", () => {
      detail.hidden = true;
      overview.hidden = false;
      open.focus();
    });
    detail.addEventListener("change", (event) => {
      if (event.target.name !== "network_policy") return;
      save.hidden = event.target.value === initial;
      summary.textContent = event.target.closest("label").querySelector(".cw-sandbox-policy-copy span").textContent;
    });
  }

  const wire = () => {
    document.querySelectorAll(".cw-sandbox-settings").forEach(mount);
    document.querySelectorAll("#sandbox-settings-content").forEach(mountWorkspace);
  };
  document.addEventListener("htmx:afterSwap", wire);
  document.addEventListener("codewire:drawer-replaced", wire);
  wire();
})();
