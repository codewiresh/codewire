import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const design = new URL("../../../../packages/codewire-design/", import.meta.url);
const deviceScript = readFileSync(new URL("device.js", design), "utf8");

type Listener = (event: unknown) => void;

class FakeClassList {
  private values = new Set<string>();
  constructor(initial: string[] = []) {
    for (const name of initial) this.values.add(name);
  }
  add(name: string) { this.values.add(name); }
  remove(name: string) { this.values.delete(name); }
  contains(name: string) { return this.values.has(name); }
}

class FakeElement {
  value = "";
  textContent = "";
  hidden = false;
  dataset: Record<string, string | undefined> = {};
  classList: FakeClassList;
  attributes = new Map<string, string>();
  listeners = new Map<string, Listener[]>();
  focused = false;
  selected = false;

  constructor(classes: string[] = []) {
    this.classList = new FakeClassList(classes);
  }

  addEventListener(type: string, listener: Listener) {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  dispatch(type: string, event: Record<string, unknown> = {}) {
    for (const listener of this.listeners.get(type) ?? []) {
      listener(event);
    }
  }

  getAttribute(name: string) { return this.attributes.get(name) ?? null; }
  setAttribute(name: string, value: string) { this.attributes.set(name, value); }
  removeAttribute(name: string) { this.attributes.delete(name); }
  focus() { this.focused = true; }
  select() { this.selected = true; }
}

class FakeInputElement extends FakeElement {}

type DeviceCodeApi = {
  normalizeDeviceCode(value: unknown): string[] | null;
  formatDeviceCode(values: unknown): string;
  invalidPasteMessage: string;
  attachDeviceCodeField(field: unknown): void;
};

function loadDeviceModule(options: {
  initialSlots?: string[];
  clipboardWrites?: string[];
  clipboardReject?: boolean;
  secureContext?: boolean;
  selection?: {
    isCollapsed: boolean;
    rangeCount: number;
    text: string;
    intersectsSlots: boolean;
  } | null;
} = {}) {
  const inputs = Array.from({ length: 8 }, (_, index) => {
    const input = new FakeInputElement(["cw-input", "cw-device-code-slot"]);
    input.value = options.initialSlots?.[index] ?? "";
    input.setAttribute("maxlength", "1");
    return input;
  });
  const slotsContainer = new FakeElement(["cw-device-code"]);
  const help = new FakeElement(["cw-field-help"]);
  help.textContent = "Enter the 8-character code. The separator is added automatically.";
  const copyLabel = new FakeElement();
  copyLabel.textContent = "Copy code";
  const copyUse = new FakeElement();
  copyUse.setAttribute("href", "/assets/codewire/icons-v2.svg#icon-copy");
  const copyButton = new FakeElement(["cw-button", "cw-device-code-copy"]);
  copyButton.hidden = true;
  (copyButton as FakeElement & { querySelector(selector: string): FakeElement | null }).querySelector = (selector: string) => {
    if (selector === "span") return copyLabel;
    if (selector === "use") return copyUse;
    return null;
  };

  const field = new FakeElement(["cw-field", "cw-device-code-field"]) as FakeElement & {
    querySelectorAll(selector: string): FakeElement[];
    querySelector(selector: string): FakeElement | null;
  };
  field.querySelectorAll = (selector: string) => (selector === "[data-device-code-slot]" ? inputs : []);
  field.querySelector = (selector: string) => {
    if (selector === "[data-device-code-slots]") return slotsContainer;
    if (selector === "[data-device-code-help]" || selector === ".cw-field-help") return help;
    if (selector === "[data-device-code-copy]") return copyButton;
    return null;
  };

  const docListeners = new Map<string, Listener[]>();
  const pendingTimers: Array<{ id: number; fn: () => void; ms: number }> = [];
  let nextTimerId = 1;
  const clipboardWrites = options.clipboardWrites ?? [];
  let selection = options.selection ?? null;

  const mockDocument = {
    querySelectorAll: (selector: string) => (selector === "[data-device-code]" ? [field] : []),
    addEventListener: (type: string, listener: Listener) => {
      const list = docListeners.get(type) ?? [];
      list.push(listener);
      docListeners.set(type, list);
    },
    dispatch: (type: string, event: Record<string, unknown>) => {
      for (const listener of docListeners.get(type) ?? []) listener(event);
    },
  };

  const scope: Record<string, unknown> = {
    HTMLInputElement: FakeInputElement,
    document: mockDocument,
    isSecureContext: options.secureContext ?? true,
    navigator: options.secureContext === false ? {} : {
      clipboard: {
        writeText: async (text: string) => {
          if (options.clipboardReject) throw new Error("denied");
          clipboardWrites.push(text);
        },
      },
    },
    getSelection: () => {
      if (!selection) return null;
      return {
        isCollapsed: selection.isCollapsed,
        rangeCount: selection.rangeCount,
        toString: () => selection?.text ?? "",
        getRangeAt: () => ({
          intersectsNode: (node: unknown) => node === slotsContainer && Boolean(selection?.intersectsSlots),
        }),
      };
    },
    setTimeout: (fn: () => void, ms: number) => {
      const id = nextTimerId++;
      pendingTimers.push({ id, fn, ms });
      return id;
    },
    clearTimeout: (id: number) => {
      const idx = pendingTimers.findIndex((timer) => timer.id === id);
      if (idx >= 0) pendingTimers.splice(idx, 1);
    },
  };
  scope.globalThis = scope;
  runInNewContext(deviceScript, scope);

  const api = scope.CodewireDeviceCode as DeviceCodeApi;
  return {
    api,
    inputs,
    field,
    help,
    copyButton,
    copyLabel,
    copyUse,
    clipboardWrites,
    pendingTimers,
    mockDocument,
    setSelection: (next: typeof selection) => { selection = next; },
    slotValues: () => inputs.map((input) => input.value),
    pasteInto: (slotIndex: number, text: string) => {
      const event = {
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        clipboardData: { getData: () => text },
      };
      inputs[slotIndex].dispatch("paste", event);
      return event;
    },
    copyFromSlot: (slotIndex: number) => {
      const written = new Map<string, string>();
      const event = {
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        clipboardData: { setData: (type: string, data: string) => { written.set(type, data); } },
      };
      inputs[slotIndex].dispatch("copy", event);
      return { event, written };
    },
    copyFromDocument: () => {
      const written = new Map<string, string>();
      const event = {
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        clipboardData: { setData: (type: string, data: string) => { written.set(type, data); } },
      };
      mockDocument.dispatch("copy", event);
      return { event, written };
    },
  };
}

test("normalizeDeviceCode accepts every forgiving paste form", () => {
  const { api } = loadDeviceModule();
  const mfgp = ["M", "F", "G", "P", "T", "J", "K", "L"];
  const bcdf = ["B", "C", "D", "F", "G", "H", "J", "K"];

  for (const input of [
    "MFGP-TJKL",
    "mfgp-tjkl",
    "MFGPTJKL",
    "  MFGP-TJKL  ",
    "**MFGP-TJKL**",
    " **MFGP-TJKL** ",
    "*MFGP-TJKL*",
    "MFGP TJKL",
    "MFGP - TJKL",
    "MFGP\u2013TJKL", // en dash
    "MFGP\u2014TJKL", // em dash
    "MFGP\u2212TJKL", // minus sign
    "MFGP\u2011TJKL", // non-breaking hyphen
    "MFGP\nTJKL",
    "MFGP-\r\nTJKL",
    "MF\nGP-TJ\nKL", // terminal line wrap inside a 4-letter group
    '"MFGP-TJKL"',
    "'MFGP-TJKL'",
    "`MFGP-TJKL`",
    "\u201cMFGP-TJKL\u201d",
    "\u2018MFGP-TJKL\u2019",
    "Your code: MFGP-TJKL",
    "Enter this code:\n  **MFGP-TJKL**\n",
    "https://codewire.sh/device?user_code=MFGP-TJKL",
    "If browser doesn't open, visit: https://codewire.sh/device?user_code=MFGP-TJKL\nYour code: MFGP-TJKL\n",
    "Code is \"MFGP\u2013TJKL\" (expires in 10 min)",
  ]) {
    const parsed = api.normalizeDeviceCode(input);
    assert.ok(parsed !== null, `expected valid parse for ${JSON.stringify(input)}`);
    assert.deepEqual(Array.from(parsed), mfgp, `expected valid parse for ${JSON.stringify(input)}`);
  }

  assert.deepEqual(Array.from(api.normalizeDeviceCode("bcdf ghjk") ?? []), bcdf);
  assert.deepEqual(Array.from(api.normalizeDeviceCode("B C D F G H J K") ?? []), bcdf);
});

test("normalizeDeviceCode rejects unreadable, invalid-alphabet, or ambiguous pastes", () => {
  const { api } = loadDeviceModule();
  for (const input of [
    "",
    "   ",
    "hello world",
    "ABCD-EFGH", // vowels A and E are outside the alphabet
    "BCDF-1234", // digits are outside the alphabet
    "BCDF-GHJ", // 7 characters
    "BCDF-GHJKL", // 9 characters
    "bcdf!ghjk", // invalid separator
    "bcdf-ghjkx", // extra trailing letter
    "xbcdf-ghjk", // extra leading letter
    "BCDF-GHJK-LMNP", // 12-letter hyphenated token
    "First MFGP-TJKL or BCDF-GHJK", // two distinct codes
    "https://codewire.sh/device",
  ]) {
    assert.equal(api.normalizeDeviceCode(input), null, `expected rejection for ${JSON.stringify(input)}`);
  }
});

test("invalid paste shows the help-line error without wiping existing slots, and valid input clears it", () => {
  const env = loadDeviceModule({ initialSlots: ["B", "C", "D", "F", "G", "H", "J", "K"] });
  assert.equal(env.copyButton.hidden, false);

  const bad = env.pasteInto(0, "not a code");
  assert.equal(bad.defaultPrevented, true);
  assert.deepEqual(env.slotValues(), ["B", "C", "D", "F", "G", "H", "J", "K"]);
  assert.equal(env.help.textContent, "That doesn't look like an 8-letter code");
  assert.equal(env.help.classList.contains("cw-field-error"), true);
  assert.equal(env.help.dataset.deviceCodeError, "true");

  const good = env.pasteInto(3, "**MFGP-TJKL**");
  assert.equal(good.defaultPrevented, true);
  assert.deepEqual(env.slotValues(), ["M", "F", "G", "P", "T", "J", "K", "L"]);
  assert.equal(env.help.textContent, "Enter the 8-character code. The separator is added automatically.");
  assert.equal(env.help.classList.contains("cw-field-error"), false);
  assert.equal(env.help.dataset.deviceCodeError, undefined);

  // Another bad paste, then typing a valid character clears the error.
  env.pasteInto(0, "First MFGP-TJKL or BCDF-GHJK");
  assert.equal(env.help.textContent, "That doesn't look like an 8-letter code");
  env.inputs[0].value = "b";
  env.inputs[0].dispatch("input");
  assert.equal(env.help.textContent, "Enter the 8-character code. The separator is added automatically.");
  assert.equal(env.help.classList.contains("cw-field-error"), false);
});

test("copying from a slot, dragging across the slots, and clicking Copy code all copy XXXX-XXXX", async () => {
  const env = loadDeviceModule({ initialSlots: ["M", "F", "G", "P", "T", "J", "K", "L"] });
  assert.equal(env.copyButton.hidden, false);

  // Ctrl+C / Cmd+C while focused in any slot copies the full formatted code.
  const slotCopy = env.copyFromSlot(5);
  assert.equal(slotCopy.event.defaultPrevented, true);
  assert.equal(slotCopy.written.get("text/plain"), "MFGP-TJKL");

  // Dragging across the eight boxes (browser selection sees only "-" or whitespace) copies the full code.
  env.setSelection({ isCollapsed: false, rangeCount: 1, text: "-", intersectsSlots: true });
  const dragCopy = env.copyFromDocument();
  assert.equal(dragCopy.event.defaultPrevented, true);
  assert.equal(dragCopy.written.get("text/plain"), "MFGP-TJKL");

  // Selecting prose elsewhere on the page leaves normal browser copy alone.
  env.setSelection({ isCollapsed: false, rangeCount: 1, text: "Authorize a device", intersectsSlots: false });
  const proseCopy = env.copyFromDocument();
  assert.equal(proseCopy.event.defaultPrevented, false);
  assert.equal(proseCopy.written.size, 0);

  // Clicking the Copy code button writes the formatted code and flashes "Copied".
  env.copyButton.dispatch("click");
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.deepEqual(env.clipboardWrites, ["MFGP-TJKL"]);
  assert.equal(env.copyLabel.textContent, "Copied");
  assert.equal(env.copyUse.getAttribute("href"), "/assets/codewire/icons-v2.svg#icon-check");
  assert.equal(env.pendingTimers.length, 1);
  env.pendingTimers[0].fn();
  assert.equal(env.copyLabel.textContent, "Copy code");
  assert.equal(env.copyUse.getAttribute("href"), "/assets/codewire/icons-v2.svg#icon-copy");
});

test("Copy code button stays hidden until all 8 characters are filled and explains clipboard failures", async () => {
  const empty = loadDeviceModule();
  assert.equal(empty.copyButton.hidden, true);
  empty.pasteInto(0, "MFGP-TJKL");
  assert.equal(empty.copyButton.hidden, false);

  const blocked = loadDeviceModule({
    initialSlots: ["M", "F", "G", "P", "T", "J", "K", "L"],
    clipboardReject: true,
  });
  blocked.copyButton.dispatch("click");
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(blocked.help.textContent, "Couldn't copy automatically. Press Ctrl+C to copy.");
  assert.equal(blocked.help.classList.contains("cw-field-error"), true);
  assert.equal(blocked.inputs[0].focused, true);
});
