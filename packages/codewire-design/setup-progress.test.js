// Regression tests for setup-progress.js cold-start polling and confidential
// boot-step stability (For #76, For #2321).
import { expect, test } from 'bun:test';

const ENV_ID = '11111111-2222-3333-4444-555555555555';
const ORG_SLUG = 'acme-corp';

function toAttrName(prop) {
  return `data-${prop.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
}

function toDatasetProp(attr) {
  return attr.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

class FakeElement {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.attributes = new Map();
    this.children = [];
    this.parentNode = null;
    this.hidden = false;
    this.id = '';
    this.className = '';
    this.style = {};
    this.scrollTop = 0;
    this.clientHeight = 200;
    this.offsetTop = 0;
    this.offsetHeight = 24;
    this._textContent = '';
    this.dataset = new Proxy({}, {
      get: (_, prop) => {
        if (typeof prop !== 'string') return undefined;
        return this.attributes.get(toAttrName(prop));
      },
      set: (_, prop, value) => {
        if (typeof prop !== 'string') return false;
        this.attributes.set(toAttrName(prop), String(value));
        return true;
      },
      deleteProperty: (_, prop) => {
        if (typeof prop !== 'string') return false;
        this.attributes.delete(toAttrName(prop));
        return true;
      },
      has: (_, prop) => typeof prop === 'string' && this.attributes.has(toAttrName(prop)),
      ownKeys: () => [...this.attributes.keys()].filter((k) => k.startsWith('data-')).map(toDatasetProp),
    });
  }

  get textContent() {
    if (this.children.length === 0) return this._textContent;
    return this.children.map((c) => c.textContent).join('');
  }

  set textContent(value) {
    this.children = [];
    this._textContent = String(value);
  }

  get firstChild() {
    return this.children[0] ?? null;
  }

  get firstElementChild() {
    return this.children[0] ?? null;
  }

  get lastElementChild() {
    return this.children.at(-1) ?? null;
  }

  setAttribute(name, value) {
    if (name === 'class') this.className = String(value);
    if (name === 'id') this.id = String(value);
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  hasAttribute(name) {
    return this.attributes.has(name);
  }

  toggleAttribute(name, force) {
    if (force === undefined) {
      if (this.attributes.has(name)) {
        this.attributes.delete(name);
        return false;
      }
      this.attributes.set(name, '');
      return true;
    }
    if (force) {
      this.attributes.set(name, '');
      return true;
    }
    this.attributes.delete(name);
    return false;
  }

  append(...nodes) {
    for (const node of nodes) {
      if (node.parentNode) node.remove();
      node.parentNode = this;
      this.children.push(node);
    }
  }

  prepend(...nodes) {
    for (let i = nodes.length - 1; i >= 0; i -= 1) {
      const node = nodes[i];
      if (node.parentNode) node.remove();
      node.parentNode = this;
      this.children.unshift(node);
    }
  }

  insertBefore(node, ref) {
    if (node.parentNode) node.remove();
    node.parentNode = this;
    const idx = ref ? this.children.indexOf(ref) : -1;
    if (idx === -1) this.children.push(node);
    else this.children.splice(idx, 0, node);
    return node;
  }

  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx !== -1) this.parentNode.children.splice(idx, 1);
    this.parentNode = null;
  }

  replaceChildren(...nodes) {
    for (const child of this.children) child.parentNode = null;
    this.children = [];
    this.append(...nodes);
  }

  scrollTo({ top }) {
    this.scrollTop = top;
  }

  matches(selector) {
    const attrMatch = /^\[([a-z0-9-]+)\]$/.exec(selector);
    if (attrMatch) return this.hasAttribute(attrMatch[1]);
    if (selector.startsWith('.')) return this.className.split(/\s+/).includes(selector.slice(1));
    return this.tagName === selector.toUpperCase();
  }

  querySelector(selector) {
    for (const child of this.children) {
      if (child.matches(selector)) return child;
      const nested = child.querySelector(selector);
      if (nested) return nested;
    }
    return null;
  }

  querySelectorAll(selector) {
    const out = [];
    for (const child of this.children) {
      if (child.matches(selector)) out.push(child);
      out.push(...child.querySelectorAll(selector));
    }
    return out;
  }
}

class FakeOListElement extends FakeElement {
  constructor() {
    super('ol');
  }
}

let caseId = 0;

async function mountSetupProgress({ ssrSection = true, confidential = false, starting = true } = {}) {
  const listeners = new Map();
  const sources = [];

  class FakeEventSource {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSED = 2;

    constructor(url) {
      this.url = url;
      this.readyState = FakeEventSource.OPEN;
      this.closed = false;
      this._listeners = new Map();
      sources.push(this);
    }

    addEventListener(type, fn) {
      const list = this._listeners.get(type) ?? [];
      list.push(fn);
      this._listeners.set(type, list);
    }

    emit(type, data) {
      const payload = typeof data === 'string' ? data : JSON.stringify(data);
      for (const fn of this._listeners.get(type) ?? []) fn({ data: payload });
    }

    close() {
      this.closed = true;
      this.readyState = FakeEventSource.CLOSED;
    }
  }

  const root = new FakeElement('section');
  root.setAttribute('data-terminal-readiness', '');
  root.dataset.terminalEnvironmentId = ENV_ID;
  root.dataset.terminalOrgSlug = ORG_SLUG;
  root.dataset.terminalConfidential = confidential ? 'true' : 'false';

  const notice = new FakeElement('section');
  notice.setAttribute('data-sandbox-notice', '');
  root.append(notice);

  let section = null;
  if (ssrSection) {
    section = new FakeElement('section');
    section.className = 'cw-setup-progress';
    section.setAttribute('data-setup-progress', '');
    if (confidential) section.setAttribute('data-setup-confidential', '');
    if (starting) {
      section.setAttribute('data-setup-starting', '');
      section.dataset.setupSince = new Date().toISOString();
    }
    section.dataset.setupEnvironmentId = ENV_ID;
    section.dataset.setupOrgSlug = ORG_SLUG;

    const h2 = new FakeElement('h2');
    h2.textContent = 'Starting your Sandbox';
    const announce = new FakeElement('p');
    announce.setAttribute('data-setup-announce', '');
    const status = new FakeElement('p');
    status.setAttribute('data-setup-status', '');
    const failure = new FakeElement('p');
    failure.setAttribute('data-setup-failure', '');
    failure.hidden = true;
    const win = new FakeElement('div');
    win.setAttribute('data-setup-window', '');
    win.hidden = true;
    const ol = new FakeOListElement();
    ol.setAttribute('data-setup-stages', '');
    win.append(ol);
    const bar = new FakeElement('div');
    bar.setAttribute('data-setup-bar', '');
    bar.hidden = true;
    bar.append(new FakeElement('span'));
    section.append(h2, announce, status, failure, win, bar);
    notice.append(section);
  }

  const docRoot = new FakeElement('body');
  docRoot.append(root);

  const mockDocument = {
    querySelector: (sel) => docRoot.querySelector(sel),
    createElement: (tag) => (tag.toLowerCase() === 'ol' ? new FakeOListElement() : new FakeElement(tag)),
    createElementNS: (_, tag) => new FakeElement(tag),
    addEventListener: (type, fn) => {
      const list = listeners.get(type) ?? [];
      list.push(fn);
      listeners.set(type, list);
    },
    dispatchEvent: (event) => {
      for (const fn of listeners.get(event.type) ?? []) fn(event);
      return true;
    },
  };

  globalThis.HTMLElement = FakeElement;
  globalThis.HTMLOListElement = FakeOListElement;
  globalThis.EventSource = FakeEventSource;
  globalThis.CustomEvent = class {
    constructor(type, init = {}) {
      this.type = type;
      this.detail = init.detail;
    }
  };
  globalThis.document = mockDocument;
  globalThis.window = {
    location: { href: `https://codewire.sh/${ORG_SLUG}/${ENV_ID}/` },
    history: { state: null, replaceState: () => {} },
    matchMedia: () => ({ matches: false }),
  };
  const timers = [];
  globalThis['setInterval'] = (fn) => {
    const id = timers.length + 1;
    timers.push(fn);
    return id;
  };
  globalThis['clearInterval'] = () => {};

  await import(`./setup-progress.js?case=${++caseId}`);

  const dispatchStatus = (detail) => {
    mockDocument.dispatchEvent(new CustomEvent('codewire:sandbox-status', {
      detail: { environmentId: ENV_ID, ...detail },
    }));
  };

  const dispatchSetupStart = (detail = {}) => {
    mockDocument.dispatchEvent(new CustomEvent('codewire:setup-start', {
      detail: { environmentId: ENV_ID, waking: false, ...detail },
    }));
  };

  const stageLabels = () => {
    const sec = docRoot.querySelector('[data-setup-progress]');
    if (!sec) return [];
    return sec.querySelectorAll('.cw-setup-stage-label').map((el) => el.textContent);
  };

  return { docRoot, sources, dispatchStatus, dispatchSetupStart, stageLabels };
}

test('repeated starting status polls after enterColdStart do not wipe coldStages or close EventSource', async () => {
  const { sources, dispatchStatus, stageLabels } = await mountSetupProgress({
    ssrSection: true,
    confidential: false,
    starting: true,
  });

  // Initial status poll opens the EventSource.
  dispatchStatus({ starting: true, setupComplete: false, setupFailed: false });
  expect(sources).toHaveLength(1);
  expect(sources[0].closed).toBe(false);
  expect(stageLabels()).toEqual(['Starting the Sandbox']);

  // Cold-start event transitions from single startRow to the 4 cold stages.
  sources[0].emit('stage', {
    phase: 'create_claim',
    status: 'started',
    label: 'Creating workspace volume',
    startPath: 'cold',
    coldReason: 'no_ready_sandbox',
  });
  expect(stageLabels()).toEqual([
    'Creating workspace volume',
    'Placing on a host',
    'Booting VM & workspace daemon',
    'Securing SSH & network access',
  ]);

  // Repeated starting polls MUST NOT re-trigger activateStart(), close the
  // EventSource, or flash back to "Starting the Sandbox".
  for (let i = 0; i < 4; i += 1) {
    dispatchStatus({ starting: true, setupComplete: false, setupFailed: false });
  }
  expect(sources).toHaveLength(1);
  expect(sources[0].closed).toBe(false);
  expect(stageLabels()).toEqual([
    'Creating workspace volume',
    'Placing on a host',
    'Booting VM & workspace daemon',
    'Securing SSH & network access',
  ]);
});

test('confidential cold-start boot steps remain visible continuously across repeated starting polls', async () => {
  const { sources, dispatchStatus, stageLabels } = await mountSetupProgress({
    ssrSection: true,
    confidential: true,
    starting: true,
  });

  dispatchStatus({ starting: true, setupComplete: false, setupFailed: false });
  expect(sources).toHaveLength(1);

  sources[0].emit('stage', {
    phase: 'create_claim',
    status: 'started',
    label: 'Provisioning confidential VM',
    startPath: 'cold',
    coldReason: 'confidential_tier',
  });
  sources[0].emit('stage', {
    phase: 'confidential_capacity',
    status: 'completed',
    label: 'Checking confidential node capacity',
  });
  sources[0].emit('stage', {
    phase: 'confidential_vm_boot',
    status: 'started',
    label: 'Booting AMD SEV-SNP VM',
  });

  // Poll repeatedly while VM is booting.
  dispatchStatus({ starting: true, setupComplete: false, setupFailed: false });
  dispatchStatus({ starting: true, setupComplete: false, setupFailed: false });

  expect(sources).toHaveLength(1);
  expect(sources[0].closed).toBe(false);
  const labels = stageLabels();
  expect(labels).toContain('Creating workspace volume');
  expect(labels).toContain('Checking confidential node capacity');
  expect(labels).toContain('Booting AMD SEV-SNP VM');
  expect(labels).not.toContain('Starting the Sandbox');
});

test('stopping and restarting after completion still resets cleanly via activateStart', async () => {
  const { docRoot, sources, dispatchStatus, stageLabels } = await mountSetupProgress({
    ssrSection: true,
    confidential: false,
    starting: true,
  });

  dispatchStatus({ starting: true, setupComplete: false, setupFailed: false });
  sources[0].emit('stage', {
    phase: 'create_claim',
    status: 'started',
    label: 'Cold start',
    startPath: 'cold',
  });
  // Complete the run.
  dispatchStatus({ running: true, setupComplete: true, setupFailed: false });
  expect(sources[0].closed).toBe(true);

  // Later, sandbox is unhidden and enters starting again (ended === true).
  const sec = docRoot.querySelector('[data-setup-progress]');
  sec.hidden = false;
  dispatchStatus({ starting: true, setupComplete: true, setupFailed: false });
  expect(stageLabels()).toEqual(['Starting the Sandbox']);
});

test('in-place restart of confidential sandbox preserves data-setup-confidential via ensureSetupSection', async () => {
  const { docRoot, sources, dispatchStatus, dispatchSetupStart, stageLabels } = await mountSetupProgress({
    ssrSection: false,
    confidential: true,
    starting: false,
  });

  // Trigger lazy mount on in-place Start.
  dispatchSetupStart({ waking: false });
  const sec = docRoot.querySelector('[data-setup-progress]');
  expect(sec).not.toBeNull();
  expect(sec.hasAttribute('data-setup-confidential')).toBe(true);
  sec.hidden = false;

  // Setup already completed on an earlier run; confidential sandbox should
  // open the stream in confidentialBootOnly mode.
  dispatchStatus({ starting: true, setupComplete: true, setupFailed: false });
  expect(sources).toHaveLength(1);

  sources[0].emit('stage', {
    phase: 'confidential_attestation',
    status: 'started',
    label: 'Attesting hardware with Trustee KBS',
    createdAt: new Date().toISOString(),
  });
  // Non-boot setup row should be ignored in confidentialBootOnly mode.
  sources[0].emit('stage', {
    phase: 'git_clone',
    status: 'completed',
    label: 'Cloning repositories',
  });

  expect(stageLabels()).toContain('Attesting hardware with Trustee KBS');
  expect(stageLabels()).not.toContain('Cloning repositories');
});
