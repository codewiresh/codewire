const standardSandbox = {
  cpu: "2", memory: "8", disk: "80", image: "workspace", ttl: "", install: "", startup: "",
};

const exampleSandboxPresets = [
  {
    id: "team-web", name: "Team web", description: "Web development with Redis tools.",
    settings: { ...standardSandbox, memory: "16", ttl: "4h", install: "sudo apt-get install -y redis-tools" },
  },
  {
    id: "build-worker", name: "Build worker", description: "Extra CPU and disk for builds and test suites.",
    settings: { ...standardSandbox, cpu: "4", memory: "16", disk: "120", ttl: "2h" },
  },
];

const runtimeFields = {
  cpu: "cpu", memory: "memory", disk: "disk", image: "image",
  ttl: "ttl", install: "install_command", startup: "startup_script",
};
const projectChoices = ["secret_project", "include_org_secrets", "include_user_secrets", "credential_profile"];

function runtimeSummary(settings) {
  return `${settings.cpu} vCPU · ${settings.memory} GiB RAM · ${settings.disk} GiB disk`;
}

function sameRuntime(first, second) {
  return Object.keys(standardSandbox).every((key) => first[key] === second[key]);
}

function hasNamedSandboxPreset(sandbox) {
  return !["standard", "custom"].includes(sandbox.presetId);
}

function renderPresetPicker(picker, presets, sandbox) {
  const current = presets.find((preset) => preset.id === sandbox.presetId);
  const hasPreset = hasNamedSandboxPreset(sandbox);
  const options = presets.map((preset) => new Option(preset.name, preset.id));
  if (hasPreset && !current) options.push(new Option(sandbox.presetName, sandbox.presetId));
  const placeholder = new Option(picker.required ? "Choose a preset" : "No preset", "");
  placeholder.disabled = picker.required;
  picker.replaceChildren(placeholder, ...options);
  picker.value = hasPreset ? sandbox.presetId : "";
}

async function loadSandboxFixture() {
  const response = await fetch("create-sandbox.html");
  if (!response.ok) throw new Error("Create Sandbox fixture could not load.");
  const parsed = new DOMParser().parseFromString(await response.text(), "text/html");
  const body = parsed.querySelector("[data-environment-form] .cw-drawer-body");
  document.body.append(document.importNode(parsed.querySelector("[data-app-port-template]"), true));
  return body;
}

function namespaceIds(root, prefix) {
  for (const node of root.querySelectorAll("[id]")) node.id = `${prefix}-${node.id}`;
  for (const attr of ["for", "list", "popovertarget", "aria-describedby", "aria-labelledby", "aria-controls"]) {
    for (const node of root.querySelectorAll(`[${attr}]`)) {
      node.setAttribute(attr, node.getAttribute(attr).split(/\s+/).map((id) => `${prefix}-${id}`).join(" "));
    }
  }
}

function makeRuntimeEditor(container, { inlineResources = false } = {}) {
  const fields = Object.fromEntries(Object.entries(runtimeFields).map(([key, name]) => [
    key, container.querySelector(`[name="${name}"]`),
  ]));
  const workspaceImage = fields.image.defaultValue;
  fields.image.placeholder = workspaceImage;
  const resourceLabels = {
    cpu: (value) => `${Number(value) / 1000} vCPU`,
    memory: (value) => `${Number(value) / 1024} GiB${inlineResources ? " RAM" : ""}`,
    disk: (value) => `${value} GiB${inlineResources ? " disk" : ""}`,
  };
  for (const [key, choices] of [
    ["cpu", ["4000", "8000", "16000"]],
    ["memory", ["16384", "32768", "65536"]],
    ["disk", []],
  ]) {
    const field = fields[key];
    for (const value of choices) field.add(new Option(resourceLabels[key](value), value));
    if (inlineResources) {
      for (const option of field.options) option.text = resourceLabels[key](option.value);
    }
  }

  function selectResource(key, value) {
    const field = fields[key];
    if (![...field.options].some((option) => option.value === value)) {
      field.add(new Option(resourceLabels[key](value), value));
    }
    field.value = value;
  }

  return {
    read() {
      return {
        cpu: String(Number(fields.cpu.value) / 1000),
        memory: String(Number(fields.memory.value) / 1024),
        disk: fields.disk.value,
        image: fields.image.value === workspaceImage ? "workspace" : fields.image.value.trim(),
        ttl: fields.ttl.value.trim(), install: fields.install.value.trim(), startup: fields.startup.value.trim(),
      };
    },
    load(settings) {
      selectResource("cpu", String(Number(settings.cpu) * 1000));
      selectResource("memory", String(Number(settings.memory) * 1024));
      selectResource("disk", settings.disk);
      fields.image.value = settings.image === "workspace" ? workspaceImage : settings.image;
      fields.image.dispatchEvent(new Event("codewire:workspace-image-loaded"));
      fields.ttl.value = settings.ttl;
      fields.install.value = settings.install;
      fields.startup.value = settings.startup;
      fields.startup.dispatchEvent(new Event("codewire:bash-script-loaded"));
      const commands = container.querySelector("[data-create-runtime]");
      if (commands instanceof HTMLDetailsElement) commands.open = !!(settings.install || settings.startup);
    },
  };
}

function mountPresetEditor(container, source) {
  for (const selector of [".cw-create-resources", '[name="image"]', "[data-create-runtime]"]) {
    const original = source.querySelector(selector);
    const section = selector === '[name="image"]' ? original.closest(".cw-field") : original;
    container.append(document.importNode(section, true));
  }
  namespaceIds(container, "preset-editor");
  return makeRuntimeEditor(container);
}

function rowFields(container, selector) {
  return [...container.querySelectorAll(selector)].map((row) =>
    [...row.querySelectorAll("[name]")].map((field) => field.value));
}

function fillFixtureRows(root, selector, template, values) {
  const list = root.querySelector(selector);
  list.replaceChildren();
  values.forEach((rowValues, index) => {
    const fragment = document.querySelector(template).content.cloneNode(true);
    fragment.querySelectorAll("[data-name-prefix]").forEach((field, position) => {
      field.name = field.dataset.namePrefix + index;
      field.value = rowValues[position];
      field.removeAttribute("data-name-prefix");
    });
    list.append(fragment);
  });
  if (!values.length && selector === "[data-app-port-rows]") {
    const empty = document.createElement("li");
    empty.className = "cw-empty-inline";
    empty.dataset.emptyAppPorts = "";
    empty.textContent = "No preview ports configured";
    list.append(empty);
  }
}

function mountSandboxName(input) {
  const adjectives = ["amber", "brisk", "calm", "frosty", "golden", "misty", "silver", "still"];
  const nouns = ["cedar", "creek", "fern", "meadow", "pebble", "ridge", "willow", "wood"];
  const names = adjectives.flatMap((adjective) => nouns.map((noun) => `${adjective}-${noun}`));
  const control = document.getElementById("sandbox-name-control").content.firstElementChild.cloneNode(true);
  input.before(control);
  control.prepend(input);

  function regenerate() {
    const candidates = names.filter((name) => name !== input.value.trim());
    input.value = candidates[Math.floor(Math.random() * candidates.length)];
  }

  regenerate();
  input.defaultValue = input.value;
  control.querySelector("[data-generate-sandbox-name]").addEventListener("click", () => {
    regenerate();
    control.querySelector("[data-sandbox-name-announcement]").textContent = input.value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

function arrangeSandboxFields(fields) {
  const headings = [
    'label[for="environment-name"]',
    "#create-resources-title",
    'label[for="fixture-image"]',
    "#create-repositories-title",
  ];
  for (const heading of fields.querySelectorAll(headings.join(", "))) {
    heading.classList.add("cw-sandbox-section-title");
  }

  const resources = fields.querySelector(".cw-create-resources");
  for (const row of resources.querySelectorAll(".cw-field-label-row")) {
    const label = row.querySelector("label");
    label.classList.add("cw-sr-only");
    row.replaceWith(label);
  }
  for (const control of resources.querySelectorAll("select, input")) {
    control.classList.add("cw-sandbox-resource-text");
    control.removeAttribute("aria-describedby");
  }
  resources.querySelector('[name="ttl"]').placeholder = "Delete after";

  arrangeSandboxSourceFields(fields, "environment-create");
}

function mountBashEditor(script, { example, copyLabel, rows = 7, enabled = true }) {
  const editor = document.getElementById("bash-editor-template").content.firstElementChild.cloneNode(true);
  const fileInput = editor.querySelector("[data-bash-editor-file]");
  const numbers = editor.querySelector(".cw-bash-numbers");
  const copy = editor.querySelector("[data-copy-bash]");
  const feedback = editor.querySelector("[data-bash-editor-feedback]");
  const plainText = { placeholder: script.placeholder, rows: script.rows, wrap: script.wrap };
  let fileRevision = 0;
  copy.setAttribute("aria-label", copyLabel);

  function refresh() {
    fileRevision++;
    numbers.textContent = (script.value || example).split("\n").map((_, index) => index + 1).join("\n");
    numbers.scrollTop = script.scrollTop;
    copy.disabled = !script.value;
    feedback.textContent = "";
  }

  function setEnabled(active) {
    if (editor.contains(script) === active) return;
    if (active) {
      script.before(editor);
      editor.querySelector(".cw-bash-rows").append(script);
      script.classList.add("cw-bash-input");
      Object.assign(script, { placeholder: example, rows, wrap: "off" });
      refresh();
    } else {
      fileRevision++;
      editor.replaceWith(script);
      script.classList.remove("cw-bash-input");
      Object.assign(script, plainText);
    }
  }

  script.addEventListener("input", refresh);
  script.addEventListener("codewire:bash-script-loaded", refresh);
  script.addEventListener("scroll", () => { numbers.scrollTop = script.scrollTop; });
  editor.querySelector("[data-choose-bash-file]").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", async () => {
    const [file] = fileInput.files;
    if (!file) return;
    fileInput.value = "";
    const revision = ++fileRevision;
    if (file.size > 64 * 1024) {
      feedback.textContent = "Choose a file up to 64 KB.";
      return;
    }
    try {
      const content = await file.text();
      if (revision !== fileRevision) return;
      script.value = content;
      script.dispatchEvent(new Event("input", { bubbles: true }));
      feedback.textContent = "Script loaded.";
    } catch {
      if (revision === fileRevision) feedback.textContent = "The script could not be read.";
    }
  });
  copy.addEventListener("click", async () => {
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(script.value);
      } else {
        script.select();
        const copied = document.execCommand("copy");
        copy.focus({ preventScroll: true });
        if (!copied) throw new Error("Clipboard unavailable");
      }
      feedback.textContent = "Copied.";
    } catch {
      feedback.textContent = "Copy unavailable. Select the script to copy it manually.";
    }
  });
  setEnabled(enabled);
  return { setEnabled, refresh };
}

function mountSandboxImageList(panel) {
  const input = panel.querySelector('[name="image"]');
  const label = panel.querySelector('label[for="fixture-image"]');
  const wrapper = input.closest("[data-combobox]");
  const choices = panel.querySelector("#workspace-image-options");
  label.textContent = "Selected image";
  label.classList.remove("cw-sr-only");
  input.removeAttribute("list");
  wrapper.removeAttribute("data-combobox");
  wrapper.classList.remove("cw-combobox");
  wrapper.querySelector("[data-reset-workspace-image]").remove();

  const list = document.createElement("ul");
  list.className = "cw-sandbox-option-list";
  list.setAttribute("aria-label", "Available workspace images");
  const options = [...choices.options].map((choice) => {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "cw-row-button cw-sandbox-image-option";
    const name = document.createElement("span");
    name.textContent = choice.label;
    const reference = document.createElement("small");
    reference.textContent = choice.value;
    button.append(name, reference);
    button.addEventListener("click", () => {
      input.value = choice.value;
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    row.append(button);
    list.append(row);
    return { button, value: choice.value };
  });

  function selectCurrentImage() {
    for (const { button, value } of options) button.setAttribute("aria-pressed", String(value === input.value.trim()));
  }
  choices.replaceWith(list);
  input.addEventListener("input", selectCurrentImage);
  input.addEventListener("codewire:workspace-image-loaded", selectCurrentImage);
  selectCurrentImage();
}

function setupSandboxPortSection(section) {
  section.classList.replace("cw-create-panel", "cw-sandbox-section");
  section.querySelector("h3").classList.add("cw-sandbox-section-title");
  section.querySelector("[data-app-port-rows]").classList.add("cw-sandbox-list-box");
  const add = section.querySelector("[data-add-app-port]");
  add.classList.replace("cw-button--ghost", "cw-button--outline");
  add.classList.add("cw-button--pill");
  add.querySelector("span").textContent = "Add port";
}

function labelSandboxPortRows(container, prefix) {
  for (const field of container.querySelectorAll("[data-app-port-row] [name]")) {
    field.id = `${prefix}-${field.name.replaceAll("_", "-")}`;
    const label = field.closest(".cw-field")?.querySelector("label");
    if (label) label.htmlFor = field.id;
  }
}

function createSandboxDetail(key, title, panel, template = document.getElementById("sandbox-section-summary")) {
  panel.id = `sandbox-panel-${key}`;
  panel.dataset.sandboxPanel = key;
  panel.hidden = true;
  const toggle = template.content.firstElementChild.cloneNode(true);
  toggle.setAttribute("aria-controls", panel.id);
  toggle.querySelector(".cw-sandbox-section-name").textContent = title;
  return { title, panel, toggle, value: toggle.querySelector(".cw-sandbox-section-value") };
}

function renderSandboxNetworkPolicy(section) {
  const selected = section.panel.querySelector('[name="network_policy"]:checked');
  const label = selected.labels[0];
  const name = label.querySelector(".cw-sandbox-policy-copy > span").textContent;
  const details = label.querySelector("small").textContent;
  section.value.textContent = selected.value ? `${name} · ${details}` : name;
}

function createSandboxSections(fields) {
  const overview = document.createElement("div");
  overview.className = "cw-sandbox-modal-overview";
  overview.dataset.sandboxOverview = "";
  const list = document.createElement("ul");
  list.className = "cw-sandbox-editor-sections";
  const sectionFields = [
    ["resources", "#create-resources-title", "section", "inline"],
    ["repositories", "#create-repositories-title", "section", "inline"],
    ["credentials", "#environment-create-credentials-title", "section", "inline"],
    ["secrets", "#environment-create-secrets-title", "section", "inline"],
    ["ports", "#ports-title", "section", "inline"],
    ...(fields.querySelector("#sandbox-network-policy-title")
      ? [["network", "#sandbox-network-policy-title", "section"]] : []),
    ["image", 'label[for="fixture-image"]', ".cw-field"],
    ["commands", "[data-create-runtime] > summary", "details"],
  ];
  const sections = Object.fromEntries(sectionFields.map(([key, selector, target, placement]) => {
    const heading = fields.querySelector(selector);
    const title = heading.textContent.trim();
    let panel = heading.closest(target);
    const item = document.createElement("li");
    if (placement === "inline") {
      item.className = "cw-sandbox-inline-section";
      item.append(panel);
      list.append(item);
      return [key, { title, panel }];
    }
    if (key === "commands") {
      const commands = document.createElement("section");
      commands.className = "cw-sandbox-section";
      commands.dataset.createRuntime = "";
      heading.remove();
      commands.append(...panel.childNodes);
      panel.remove();
      panel = commands;
      mountBashEditor(panel.querySelector('[name="startup_script"]'), {
        example: "#!/usr/bin/env bash\nnpm run dev &",
        copyLabel: "Copy startup script",
      });
    } else {
      heading.classList.add("cw-sr-only");
    }

    const section = createSandboxDetail(key, title, panel);
    item.append(section.toggle);
    list.append(item);
    return [key, section];
  }));
  fields.querySelector("[data-create-optional-options]").remove();
  const settings = document.createElement("fieldset");
  settings.className = "cw-sandbox-editor-panels";
  settings.setAttribute("aria-label", "Custom Sandbox settings");
  settings.append(list);

  const panels = document.createElement("fieldset");
  panels.className = "cw-sandbox-editor-panels";
  panels.hidden = true;
  panels.setAttribute("aria-label", "Sandbox settings");
  overview.append(...fields.childNodes);
  overview.append(settings);
  panels.append(...Object.values(sections).filter(({ toggle }) => toggle).map(({ panel }) => panel));
  const namePanel = document.getElementById("sandbox-preset-name-template").content.firstElementChild.cloneNode(true);
  fields.append(overview, panels, namePanel);
  return { sections, settings, panels, namePanel };
}

const sandboxModalAnimations = new WeakMap();

function resizeSandboxModal(dialog, update) {
  const previous = sandboxModalAnimations.get(dialog);
  if (!dialog?.open || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    previous?.cancel();
    update();
    return;
  }
  const start = dialog.getBoundingClientRect().height;
  previous?.cancel();
  update();
  const end = dialog.getBoundingClientRect().height;
  if (Math.abs(end - start) < 1) return;
  sandboxModalAnimations.set(dialog, dialog.animate(
    [{ height: `${start}px` }, { height: `${end}px` }],
    { duration: 180, easing: "ease-out" },
  ));
}

function connectSandboxSections(form, sections, panels, { namePanel, savePreset, onScreenChange } = {}) {
  const dialog = form.closest("dialog");
  const overview = dialog.querySelector("[data-sandbox-overview]");
  const title = dialog.querySelector("[data-sandbox-modal-title]");
  const overviewTitle = title.textContent;
  const back = dialog.querySelector("[data-sandbox-section-back]");
  const scroller = dialog.querySelector(".cw-drawer-body");
  const mainActions = form.querySelector("[data-sandbox-main-actions]");
  const mainButtons = mainActions.querySelectorAll("button");
  const nameActions = form.querySelector("[data-sandbox-name-actions]");
  const naming = namePanel ? { title: "Save as preset", panel: namePanel } : null;
  let active;
  let returnTo;
  let overviewScroll = 0;

  function showSection(key, focus = true) {
    if (key === active) return;
    const previous = active === "preset-name" ? naming : sections[active];
    const section = key === "preset-name" ? naming : sections[key];
    if (!previous) overviewScroll = scroller.scrollTop;
    resizeSandboxModal(dialog, () => {
      dialog.querySelector("[popover]:popover-open")?.hidePopover();
      if (previous) previous.panel.hidden = true;
      overview.hidden = !!section;
      panels.hidden = !section || section === naming;
      mainActions.hidden = !!section;
      for (const button of mainButtons) button.disabled = !!section;
      if (nameActions) nameActions.hidden = section !== naming;
      if (section) section.panel.hidden = false;
      title.textContent = section?.title ?? overviewTitle;
      back.hidden = !section;
      active = key;
      onScreenChange?.();
    });
    scroller.scrollTop = section ? 0 : overviewScroll;
    if (focus) {
      const target = section && section === naming ? namePanel.querySelector("input")
        : section ? title : previous?.toggle ?? title;
      target.focus({ preventScroll: true });
    }
  }

  for (const [key, { toggle }] of Object.entries(sections)) {
    toggle?.addEventListener("click", () => showSection(key));
  }
  back.addEventListener("click", () => showSection(active === "preset-name" ? returnTo : undefined));
  dialog.addEventListener("close", () => {
    if (!dialog.open) showSection(undefined, false);
  });
  form.addEventListener("invalid", (event) => {
    const first = form.querySelector(":is(input, select, textarea):invalid");
    if (event.target === first) showSection(first.closest("[data-sandbox-panel]")?.dataset.sandboxPanel, false);
  }, true);

  if (!naming) return;
  const name = namePanel.querySelector("input");
  const error = namePanel.querySelector("[data-sandbox-preset-name-error]");
  const cancelNaming = () => showSection(returnTo);
  nameActions.querySelector("[data-cancel-preset-name]").addEventListener("click", cancelNaming);
  function confirmName() {
    const trimmed = name.value.trim();
    if (!trimmed) {
      error.hidden = false;
      name.setAttribute("aria-invalid", "true");
      name.focus();
      return;
    }
    savePreset(trimmed);
    if (dialog.open) showSection();
  }
  nameActions.querySelector("[data-confirm-preset-name]").addEventListener("click", confirmName);
  name.addEventListener("input", () => {
    error.hidden = true;
    name.removeAttribute("aria-invalid");
  });
  name.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    confirmName();
  });
  return () => {
    returnTo = active;
    name.value = "";
    error.hidden = true;
    name.removeAttribute("aria-invalid");
    showSection("preset-name");
  };
}

function mountSandboxSetup(container, source, prefix, { listPresets, savePreset }) {
  const fields = document.importNode(source, true);
  const sectionSelectors = [
    "[data-create-resources]",
    "[data-create-runtime]",
  ];
  for (const selector of sectionSelectors) {
    fields.querySelector(selector).classList.replace("cw-create-panel", "cw-sandbox-section");
  }
  arrangeSandboxFields(fields);
  fields.querySelector("[data-create-runtime]").classList.remove("cw-runtime-options");
  setupSandboxPortSection(fields.querySelector('[aria-labelledby="ports-title"]'));
  for (const selector of ["[data-create-credit]", ".cw-create-draft-tools"]) fields.querySelector(selector)?.remove();
  const sandboxName = fields.querySelector('[name="name"]');
  sandboxName.required = true;
  mountSandboxName(sandboxName);
  const presetSection = document.getElementById("sandbox-preset-template").content.cloneNode(true);
  fields.querySelector("[data-create-resources]").before(presetSection);
  const networkSection = document.getElementById("sandbox-network-policy-template").content.cloneNode(true);
  fields.querySelector("[data-create-runtime]").before(networkSection);
  const { sections, settings, panels, namePanel } = createSandboxSections(fields);
  mountSandboxImageList(sections.image.panel);
  const repositoryPicker = mountSandboxRepositories(sections.repositories.panel);
  namespaceIds(fields, prefix);
  container.append(...fields.childNodes);

  const form = container.closest("form");
  const beginNaming = connectSandboxSections(form, sections, panels, { namePanel, savePreset });
  const editor = makeRuntimeEditor(container, { inlineResources: true });
  const presetPicker = container.querySelector("[data-sandbox-presets]");
  const presetSummary = container.querySelector("[data-sandbox-preset-summary]");
  const presetDivider = container.querySelector("[data-sandbox-preset-divider]");
  const savePresetButton = form.querySelector("#save-sandbox-preset");
  const reset = container.querySelector("[data-sandbox-reset]");
  const apply = container.querySelector("[data-sandbox-apply]");
  const profile = container.querySelector('[name="credential_profile"]');
  profile.options[1].value = "work";
  profile.add(new Option("reports · revision 2 · 1 identity", "reports"));
  let selection;

  form.addEventListener("codewire:form-structure-edited", () => labelSandboxPortRows(container, prefix));

  const defaultProject = {
    repositories: repositoryPicker.initial,
    ports: [],
    choices: {},
    profile: "",
  };

  function usingPreset() {
    return !!presetPicker && hasNamedSandboxPreset(selection);
  }

  function readProject() {
    if (usingPreset()) {
      const preset = listPresets().find(({ id }) => id === selection.presetId);
      return {
        repositories: preset?.project?.repositories ?? [],
        ports: preset?.project?.ports ?? [],
        choices: {}, profile: "",
      };
    }
    const values = new FormData(form);
    return {
      repositories: repositoryPicker.read(),
      ports: rowFields(container, "[data-app-port-row]"),
      choices: Object.fromEntries(projectChoices.map((name) => [name, values.getAll(name)])),
      profile: profile.value,
    };
  }

  function renderSummaries() {
    const settings = editor.read();
    sections.image.value.textContent = settings.image === "workspace"
      ? "Codewire workspace" : settings.image || "Repository configuration";
    sections.commands.value.textContent = [settings.install && "Install command", settings.startup && "Startup script"]
      .filter(Boolean).join(" · ") || "Not set";
    if (sections.network) renderSandboxNetworkPolicy(sections.network);
  }

  function loadProject(project = defaultProject) {
    repositoryPicker.load(project.repositories);
    fillFixtureRows(container, "[data-app-port-rows]", "[data-app-port-template]", project.ports);
    for (const name of projectChoices) {
      const values = project.choices[name] ?? [];
      for (const field of container.querySelectorAll(`[name="${name}"]`)) {
        if (field.type === "checkbox") field.checked = values.includes(field.value);
        else field.value = values[0] ?? "";
      }
    }
    profile.value = project.profile;
    form.dispatchEvent(new Event("codewire:form-structure-edited", { bubbles: true }));
  }

  function currentSelection(id) {
    const chosen = listPresets().find((preset) => preset.id === id);
    const defaults = chosen?.settings ?? standardSandbox;
    return {
      presetId: chosen?.id ?? "standard",
      presetName: chosen?.name ?? "Standard workspace",
      defaults: { ...defaults }, settings: { ...defaults },
    };
  }

  function renderSelection() {
    renderSummaries();
    if (!presetPicker) return;
    const presetSelected = usingPreset();
    settings.hidden = presetSelected;
    settings.disabled = presetSelected;
    panels.disabled = presetSelected;
    savePresetButton.hidden = presetSelected;
    presetSummary.hidden = !presetSelected;
    presetDivider.hidden = presetSelected;
    if (presetSelected) {
      const runtime = selection.settings;
      const { repositories, ports } = readProject();
      const repository = repositories.length > 1
        ? `${repositories.length} repositories`
        : repositories[0] && repositoryDisplayName(repositories[0][0]);
      presetSummary.textContent = [
        runtimeSummary(runtime),
        runtime.ttl && `Delete after ${runtime.ttl}`,
        repository,
        ports.length && `${ports.length} ${ports.length === 1 ? "port" : "ports"}`,
      ].filter(Boolean).join(" · ");
    }
    const modified = !presetSelected && !sameRuntime(editor.read(), selection.defaults);
    const currentPreset = listPresets().find(({ id }) => id === selection.presetId);
    const updated = currentPreset && !sameRuntime(selection.defaults, currentPreset.settings);
    container.querySelector("[data-sandbox-preset-actions]").hidden = !modified && !updated;
    container.querySelector("[data-sandbox-preset-status]").textContent = updated
      ? "The preset has changed. Your saved values are still in use."
      : "Customized for this Sandbox.";
    reset.hidden = !modified;
    reset.textContent = selection.presetId === "standard" ? "Reset to defaults" : "Reset to preset";
    apply.hidden = !updated;
  }

  function load(saved = currentSelection("standard")) {
    selection = saved;
    if (!usingPreset()) editor.load(saved.settings);
    if (presetPicker) renderPresetPicker(presetPicker, listPresets(), selection);
    renderSelection();
  }

  if (presetPicker) {
    presetPicker.addEventListener("change", () => resizeSandboxModal(form.closest("dialog"), () => {
      selection = currentSelection(presetPicker.value);
      renderSelection();
    }));
    apply.addEventListener("click", () => {
      load(currentSelection(selection.presetId));
      presetPicker.focus();
    });
    reset.addEventListener("click", () => {
      editor.load(selection.defaults);
      renderSelection();
      presetPicker.focus();
    });
  }
  container.addEventListener("input", renderSelection);
  container.addEventListener("change", renderSelection);

  savePresetButton?.addEventListener("click", () => {
    sandboxName.required = false;
    const valid = form.reportValidity();
    sandboxName.required = true;
    if (valid) beginNaming();
  });
  return {
    load, loadProject, currentSelection, readProject,
    read: () => usingPreset() ? selection : { ...selection, settings: editor.read() },
  };
}
