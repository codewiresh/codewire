const editor = document.getElementById("source-editor");
const launch = document.getElementById("open-source-editor");
const feedback = document.getElementById("source-editor-feedback");
const panels = document.getElementById("source-editor-panels");
const restart = document.getElementById("source-editor-restart");
const form = editor.querySelector("form");
const save = form.querySelector('button[type="submit"]');
const confirmation = form.elements.namedItem("allow_restart");
const overviewActions = form.querySelector("[data-sandbox-main-actions]");

async function readFixture(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error("The Sandbox settings could not be loaded.");
  return new DOMParser().parseFromString(await response.text(), "text/html");
}

async function addSettings() {
  const [sourceFixture, createFields, prototype] = await Promise.all([
    readFixture("edit-sandbox-sources.html"),
    loadSandboxFixture(),
    readFixture("sandbox-preview.html"),
  ]);
  const { credentials, secrets } = arrangeSandboxSourceFields(sourceFixture, "environment-edit");
  const ports = createFields.querySelector('[aria-labelledby="ports-title"]');
  setupSandboxPortSection(ports);
  ports.querySelector("[data-create-preview-hint]").remove();
  const list = document.getElementById("source-editor-sections");
  for (const section of [credentials, secrets, ports]) {
    const item = document.createElement("li");
    item.className = "cw-sandbox-inline-section";
    item.append(section);
    list.append(item);
  }
  const networkPanel = prototype.getElementById("sandbox-network-policy-template").content.firstElementChild.cloneNode(true);
  const network = createSandboxDetail("network", "Network policy", networkPanel, prototype.getElementById("sandbox-section-summary"));
  const item = document.createElement("li");
  item.append(network.toggle);
  list.append(item);
  panels.append(network.panel);
  return network;
}

function showFeedback(message, tone) {
  feedback.textContent = message;
  feedback.className = `cw-alert cw-alert--${tone}`;
  feedback.hidden = false;
}

function connectEditor(network) {
  const controls = ["credential_profile", "secret_project", "include_org_secrets", "include_user_secrets"]
    .map((name) => form.elements.namedItem(name));
  const profile = controls[0];
  const captions = [...profile.options].map((option) => option.textContent.replace(" · current bound revision", ""));
  const policy = form.elements.namedItem("network_policy");
  const readSettings = () => ({
    sources: controls.map((control) => control.type === "checkbox" ? control.checked : control.value),
    ports: rowFields(form, "[data-app-port-row]"),
    policy: policy.value,
  });
  let saved = { ...readSettings(), ports: [["3000", "web", "creator"]] };

  function refresh() {
    const current = readSettings();
    const sourcesChanged = current.sources.some((value, index) => value !== saved.sources[index]);
    const portsChanged = JSON.stringify(current.ports) !== JSON.stringify(saved.ports);
    const changed = sourcesChanged || portsChanged || current.policy !== saved.policy;
    restart.hidden = !sourcesChanged;
    confirmation.required = sourcesChanged;
    if (!sourcesChanged) confirmation.checked = false;
    save.disabled = overviewActions.hidden || !changed || (sourcesChanged && !confirmation.checked);
    renderSandboxNetworkPolicy(network);
  }

  function restore() {
    for (const [index, option] of [...profile.options].entries()) {
      const isBound = option.value && option.value === saved.sources[0];
      option.textContent = isBound ? `${captions[index]} · current` : captions[index];
    }
    controls.forEach((control, index) => {
      if (control.type === "checkbox") control.checked = saved.sources[index];
      else control.value = saved.sources[index];
    });
    fillFixtureRows(form, "[data-app-port-rows]", "[data-app-port-template]", saved.ports);
    labelSandboxPortRows(form, "edit-sandbox");
    policy.value = saved.policy;
    confirmation.checked = false;
    refresh();
  }

  connectSandboxSections(form, { network }, panels, { onScreenChange: refresh });
  form.addEventListener("input", refresh);
  form.addEventListener("codewire:form-structure-edited", () => {
    labelSandboxPortRows(form, "edit-sandbox");
    refresh();
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    delete form.dataset.createSubmitting;
    save.removeAttribute("aria-busy");
    if (save.disabled) return;
    saved = readSettings();
    showFeedback("Sandbox settings saved in this preview.", "success");
    editor.close();
  });

  launch.addEventListener("click", () => editor.showModal());
  for (const button of editor.querySelectorAll("[data-close-source-editor]")) {
    button.addEventListener("click", () => editor.close());
  }
  editor.addEventListener("close", () => {
    restore();
    launch.focus();
  });
  restore();
  launch.disabled = false;
  if (location.hash === "#edit") editor.showModal();
}

try {
  const network = await addSettings();
  await import("../../environments.js");
  connectEditor(network);
} catch {
  showFeedback("The Sandbox settings could not be loaded.", "error");
}
