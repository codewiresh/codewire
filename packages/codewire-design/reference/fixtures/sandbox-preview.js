const byId = (id) => document.getElementById(id);
const drawer = byId("sandbox-drawer");
const createForm = byId("sandbox-create-form");
const presetForm = byId("preset-edit-form");
const screens = [...document.querySelectorAll("[data-screen]")];
const storageKey = "codewire-sandbox-preview-presets";
const presets = JSON.parse(sessionStorage.getItem(storageKey)) ?? structuredClone(exampleSandboxPresets);
const savePresets = () => sessionStorage.setItem(storageKey, JSON.stringify(presets));
const source = await loadSandboxFixture();
const runtime = mountPresetEditor(byId("preset-runtime-fields"), source);
let activePreset;

function newPreset(name, description, settings) {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const id = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return { id, name, description, settings };
}

const setup = mountSandboxSetup(byId("standalone-sandbox-setup"), source, "standalone", {
  listPresets: () => presets,
  savePreset(name) {
    const preset = newPreset(name, "", setup.read().settings);
    const { repositories, ports } = setup.readProject();
    preset.project = structuredClone({ repositories, ports });
    presets.push(preset);
    savePresets();
    setup.load(setup.currentSelection(preset.id));
  },
});
setup.load();
setup.loadProject();

function showPresetList() {
  const rows = presets.map((preset) => {
    const row = byId("preset-table-row").content.firstElementChild.cloneNode(true);
    row.querySelector("th strong").textContent = preset.name;
    const description = row.querySelector("th small");
    description.textContent = preset.description;
    description.hidden = !preset.description;
    const edit = row.querySelector("a");
    edit.href = `#preset/${preset.id}`;
    edit.setAttribute("aria-label", `Edit ${preset.name}`);
    row.querySelector("td span").textContent = runtimeSummary(preset.settings);
    row.querySelector("td small").textContent = preset.settings.ttl
      ? `Delete after ${preset.settings.ttl}` : "No automatic deletion";
    return row;
  });
  byId("preset-rows").replaceChildren(...rows);
}

function showPresetEditor(id) {
  activePreset = presets.find((preset) => preset.id === id);
  presetForm.reset();
  byId("preset-edit-title").textContent = activePreset ? "Edit preset" : "New preset";
  presetForm.elements.namedItem("name").value = activePreset?.name ?? "";
  presetForm.elements.namedItem("description").value = activePreset?.description ?? "";
  runtime.load(activePreset?.settings ?? standardSandbox);
}

function render(focus = false) {
  const [requested, id] = location.hash.slice(1).split("/");
  const active = screens.find((screen) => screen.dataset.screen === requested) ?? screens[0];
  const view = active.dataset.screen;
  const creating = view === "sandbox";
  for (const screen of screens) {
    screen.hidden = screen !== active && !(creating && screen.dataset.screen === "sandboxes");
  }
  if (creating && !drawer.open) {
    setup.load(setup.read());
    drawer.showModal();
  } else if (!creating && drawer.open) drawer.close();
  if (view === "presets") showPresetList();
  if (view === "preset") showPresetEditor(id);
  const heading = active.querySelector("h1");
  document.title = `${heading.textContent} · Codewire`;
  if (focus) heading.focus({ preventScroll: true });
}

createForm.addEventListener("submit", (event) => {
  event.preventDefault();
  delete createForm.dataset.createSubmitting;
  createForm.querySelector('button[type="submit"]').removeAttribute("aria-busy");
  const name = createForm.elements.namedItem("name");
  name.value = name.value.trim();
  if (!name.reportValidity()) return;
  const policy = new FormData(createForm).get("network_policy");
  const policyStatus = policy ? ` Network policy ${policy} is selected.` : "";
  const feedback = byId("sandbox-create-feedback");
  feedback.textContent = `${name.value} is configured for ${runtimeSummary(setup.read().settings)}.${policyStatus}`;
  feedback.hidden = false;
});

presetForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const name = presetForm.elements.namedItem("name");
  name.value = name.value.trim();
  if (!name.reportValidity()) return;
  const description = presetForm.elements.namedItem("description").value.trim();
  const settings = runtime.read();
  if (activePreset) Object.assign(activePreset, { name: name.value, description, settings });
  else presets.push(newPreset(name.value, description, settings));
  savePresets();
  location.hash = "#presets";
});

drawer.addEventListener("cancel", (event) => {
  event.preventDefault();
  location.hash = "#sandboxes";
});

await import("../../environments.js");
window.addEventListener("hashchange", () => render(true));
render();
