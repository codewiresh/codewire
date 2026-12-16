(() => {
  "use strict";

  const P = globalThis.CodewireTerminalProtocol;
  const styleNonce = document.currentScript?.nonce || "";
  const storagePrefix = "codewire:terminal:v1:";
  const maxTabs = 8;
  const validLabel = (value) => typeof value === "string" && value.length > 0 && value.length <= 64
    && value.isWellFormed() && value === value.trim()
    && !/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/u.test(value);
  const live = (state) => ["starting", "running"].includes(state);
  // Session states in plain words; an exit code is shown only when known.
  const stateLabel = (state, exitCode) => ({
    starting: "Starting…", running: "Running", stopping: "Stopping…", stopped: "Stopped",
    failed: "Failed", interrupted: "Interrupted",
    exited: exitCode === undefined ? "Exited" : `Exited with code ${exitCode}`,
  })[state] ?? state;
  const ended = (state) => !["starting", "running", "stopping"].includes(state);
  // The status bar's dot: green while a live session is attached, amber while
  // it is on its way back, red when it cannot continue without help.
  const stateTone = (state) => live(state) ? "success" : state === "stopping" ? "warning"
    : ["failed", "interrupted"].includes(state) ? "danger" : "neutral";
  // Automatic re-attachment waits 1, 2, 4 and 8 s, then 15 s, while the tab is
  // wanted and the page is visible. Only a connection that stays open resets it.
  const retryBaseMs = 1000;
  const retryMaxMs = 15000;
  const stableMs = 5000;
  const revalidateEvery = 3;
  const svgNs = "http://www.w3.org/2000/svg";
  const desktopLive = (state) => ["starting", "connecting", "connected", "lost"].includes(state);
  const agentCatalog = [
    {
      id: "agy", name: "Antigravity", icon: "icon-antigravity", cmd: "agy", ready: true,
      models: [
        { id: "gemini-4-neon-high", label: "Gemini 4 Neon", icon: "icon-antigravity" },
        { id: "gemini-3.8-flash-high", label: "Gemini 3.8 Flash", icon: "icon-antigravity" },
        { id: "claude-opus-5-5-high", label: "Opus 5.5", icon: "icon-claude" },
        { id: "claude-sonnet-5-5-high", label: "Sonnet 5.5", icon: "icon-claude" },
      ],
    },
    {
      id: "claude", name: "Claude Code", icon: "icon-claude", cmd: "claude", ready: true,
      models: [
        { id: "claude-opus-5-5", label: "Opus 5.5", icon: "icon-claude" },
        { id: "claude-sonnet-5-5", label: "Sonnet 5.5", icon: "icon-claude" },
        { id: "claude-haiku-5-5", label: "Haiku 5.5", icon: "icon-claude" },
      ],
    },
    {
      id: "codex", name: "Codex", icon: "icon-codex", cmd: "codex", ready: true,
      models: [
        { id: "gpt-6.1-sol", label: "GPT-6.1 Sol", icon: "icon-codex" },
        { id: "gpt-6.0-codex", label: "GPT-6.0 Codex", icon: "icon-codex" },
      ],
    },
    {
      id: "pi", name: "Pi Durable", icon: "icon-pi", cmd: "pi", ready: true,
      models: [
        { id: "claude-opus-5-5", label: "Opus 5.5", icon: "icon-claude" },
        { id: "claude-sonnet-5-5", label: "Sonnet 5.5", icon: "icon-claude" },
        { id: "gpt-6.1-sol", label: "GPT-6.1 Sol", icon: "icon-codex" },
        { id: "gemini-4-neon-high", label: "Gemini 4 Neon", icon: "icon-antigravity" },
      ],
    },
  ];
  const agentEfforts = ["Default", "Low", "Medium", "High", "Max"];

  function spriteIcon(iconsBase, symbol) {
    const svg = document.createElementNS(svgNs, "svg");
    svg.setAttribute("class", "cw-icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(svgNs, "use");
    use.setAttribute("href", `${iconsBase}#${symbol}`);
    svg.append(use);
    return svg;
  }

  function clientUuid() {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
      return crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function safeExternalHref(raw) {
    try {
      const url = new URL(raw);
      if (url.protocol === "https:" || url.protocol === "http:" || url.protocol === "mailto:") {
        return { href: url.toString(), external: url.protocol !== "mailto:" };
      }
      return null;
    } catch {
      return null;
    }
  }

  // CSP-safe DOM Markdown renderer (zero innerHTML, zero raw HTML pass-through,
  // zero inline style attributes).
  function appendInlineMarkdown(parent, text, allowLinks = true) {
    const pattern = /(``(?:(?!``)[^\n])+``|`[^`\n]+`|\[[^\]\n]+\]\(([^)\s]+)\)|\*\*\*[^*\n]+\*\*\*|___[^_\n]+___|\*\*[^*\n]+\*\*|__[^_\n]+__|~~[^~\n]+~~|\*[^*\n]+\*|(?<![\w*])_[^_\n]+_(?![\w*]))/g;
    let last = 0;
    let match;
    while ((match = pattern.exec(text)) !== null) {
      if (match.index > last) parent.append(document.createTextNode(text.slice(last, match.index)));
      const token = match[0];
      if (token.startsWith("``")) {
        const code = document.createElement("code");
        code.textContent = token.slice(2, -2);
        parent.append(code);
      } else if (token.startsWith("`")) {
        const code = document.createElement("code");
        code.textContent = token.slice(1, -1);
        parent.append(code);
      } else if (token.startsWith("[")) {
        const closeBracket = token.indexOf("](");
        const label = token.slice(1, closeBracket);
        const parsedHref = allowLinks ? safeExternalHref(match[2]) : null;
        if (parsedHref) {
          const a = document.createElement("a");
          a.href = parsedHref.href;
          if (parsedHref.external) {
            a.target = "_blank";
            a.rel = "noopener noreferrer";
          }
          appendInlineMarkdown(a, label, false);
          parent.append(a);
        } else {
          appendInlineMarkdown(parent, label, false);
        }
      } else if (token.startsWith("***") || token.startsWith("___")) {
        const strong = document.createElement("strong");
        const em = document.createElement("em");
        appendInlineMarkdown(em, token.slice(3, -3), allowLinks);
        strong.append(em);
        parent.append(strong);
      } else if (token.startsWith("**") || token.startsWith("__")) {
        const strong = document.createElement("strong");
        appendInlineMarkdown(strong, token.slice(2, -2), allowLinks);
        parent.append(strong);
      } else if (token.startsWith("~~")) {
        const del = document.createElement("del");
        appendInlineMarkdown(del, token.slice(2, -2), allowLinks);
        parent.append(del);
      } else if (token.startsWith("*") || token.startsWith("_")) {
        const em = document.createElement("em");
        appendInlineMarkdown(em, token.slice(1, -1), allowLinks);
        parent.append(em);
      }
      last = pattern.lastIndex;
    }
    if (last < text.length) parent.append(document.createTextNode(text.slice(last)));
  }

  function isHorizontalRule(line) {
    return /^\s*(?:-\s*-\s*-[-\s]*|\*\s*\*\s*\*[\*\s]*|_\s*_\s*_[_\s]*)$/.test(line);
  }

  function splitTableCells(line) {
    let trimmed = line.trim();
    if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
    if (trimmed.endsWith("|") && !trimmed.endsWith("\\|")) trimmed = trimmed.slice(0, -1);
    const cells = [];
    let current = "";
    let inCode = false;
    for (let idx = 0; idx < trimmed.length; idx += 1) {
      const ch = trimmed[idx];
      if (ch === "\\" && idx + 1 < trimmed.length && trimmed[idx + 1] === "|") {
        current += "|";
        idx += 1;
        continue;
      }
      if (ch === "`") {
        inCode = !inCode;
        current += ch;
        continue;
      }
      if (ch === "|" && !inCode) {
        cells.push(current.trim());
        current = "";
        continue;
      }
      current += ch;
    }
    cells.push(current.trim());
    return cells;
  }

  function parseTableAlignments(line, expectedCols) {
    if (!line || !line.includes("|")) return null;
    const cells = splitTableCells(line);
    if (cells.length === 0 || cells.length !== expectedCols) return null;
    const aligns = [];
    for (const cell of cells) {
      if (!/^:?-{3,}:?$/.test(cell)) return null;
      const left = cell.startsWith(":");
      const right = cell.endsWith(":");
      aligns.push(left && right ? "center" : right ? "end" : "start");
    }
    return aligns;
  }

  function parseListLine(line) {
    const ul = line.match(/^(\s*)[-*+]\s+(.*)$/);
    if (ul) return { ordered: false, indent: ul[1].replace(/\t/g, "  ").length, content: ul[2] };
    const ol = line.match(/^(\s*)\d+[.)]\s+(.*)$/);
    if (ol) return { ordered: true, indent: ol[1].replace(/\t/g, "  ").length, content: ol[2] };
    return null;
  }

  function buildListItemContent(li, rawText, ordered) {
    if (!ordered) {
      const task = rawText.match(/^\[([ xX])\]\s+(.*)$/);
      if (task) {
        const checked = task[1].toLowerCase() === "x";
        li.className = "cw-agent-task-item";
        const box = document.createElement("span");
        box.className = "cw-agent-task-box";
        box.dataset.checked = String(checked);
        box.setAttribute("aria-hidden", "true");
        box.textContent = checked ? "✓" : "";
        const sr = document.createElement("span");
        sr.className = "cw-sr-only";
        sr.textContent = checked ? "Completed: " : "Todo: ";
        const textWrap = document.createElement("span");
        appendInlineMarkdown(textWrap, task[2]);
        li.append(box, sr, textWrap);
        return;
      }
    }
    appendInlineMarkdown(li, rawText);
  }

  const markdownBlockKeys = new WeakMap();

  function renderMarkdown(container, markdown) {
    const lines = String(markdown || "").replace(/\r\n/g, "\n").split("\n");
    const blocks = [];
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) { i += 1; continue; }
      const start = i;
      const fence = line.match(/^(`{3,}|~{3,})(.*)$/);
      if (fence) {
        const fenceSeq = fence[1];
        const fenceChar = fenceSeq[0];
        const fenceLen = fenceSeq.length;
        const closeRe = new RegExp(`^\\s*${fenceChar}{${fenceLen},}\\s*$`);
        const lang = fence[2].trim().split(/\s+/)[0] || "code";
        const codeLines = [];
        i += 1;
        while (i < lines.length && !closeRe.test(lines[i])) {
          codeLines.push(lines[i]);
          i += 1;
        }
        if (i < lines.length) i += 1;
        const codeText = codeLines.join("\n");
        const key = lines.slice(start, i).join("\n");
        blocks.push({
          key,
          build() {
            const wrap = document.createElement("div");
            wrap.className = "cw-agent-codeblock";
            const head = document.createElement("div");
            head.className = "cw-agent-codeblock-head";
            const langEl = document.createElement("span");
            langEl.textContent = lang;
            const copyBtn = document.createElement("button");
            copyBtn.type = "button";
            copyBtn.className = "cw-link-button";
            copyBtn.textContent = "Copy";
            copyBtn.addEventListener("click", () => {
              navigator.clipboard?.writeText(codeText).then(() => {
                copyBtn.textContent = "Copied";
              }, () => {});
            });
            head.append(langEl, copyBtn);
            const pre = document.createElement("pre");
            const code = document.createElement("code");
            code.textContent = codeText;
            pre.append(code);
            wrap.append(head, pre);
            return wrap;
          },
        });
        continue;
      }
      if (isHorizontalRule(line)) {
        i += 1;
        blocks.push({
          key: "---",
          build() {
            const hr = document.createElement("hr");
            hr.className = "cw-agent-hr";
            return hr;
          },
        });
        continue;
      }
      const heading = line.match(/^(#{1,6})\s+(.*)$/);
      if (heading) {
        const level = heading[1].length;
        const text = heading[2];
        i += 1;
        if (!text.trim()) continue;
        blocks.push({
          key: line,
          build() {
            const h = document.createElement(`h${level}`);
            appendInlineMarkdown(h, text);
            return h;
          },
        });
        continue;
      }
      if (line.includes("|") && i + 1 < lines.length) {
        const headers = splitTableCells(line);
        const aligns = headers.length > 0 ? parseTableAlignments(lines[i + 1], headers.length) : null;
        if (aligns) {
          i += 2;
          const rows = [];
          while (
            i < lines.length
            && lines[i].trim()
            && lines[i].includes("|")
            && !/^(`{3,}|~{3,})/.test(lines[i])
          ) {
            rows.push(splitTableCells(lines[i]));
            i += 1;
          }
          const key = lines.slice(start, i).join("\n");
          blocks.push({
            key,
            build() {
              const wrap = document.createElement("div");
              wrap.className = "cw-agent-table-wrap";
              const table = document.createElement("table");
              table.className = "cw-agent-table";
              const thead = document.createElement("thead");
              const headRow = document.createElement("tr");
              headers.forEach((cell, colIdx) => {
                const th = document.createElement("th");
                th.setAttribute("scope", "col");
                if (aligns[colIdx] !== "start") th.dataset.align = aligns[colIdx];
                appendInlineMarkdown(th, cell);
                headRow.append(th);
              });
              thead.append(headRow);
              table.append(thead);
              if (rows.length > 0) {
                const tbody = document.createElement("tbody");
                for (const row of rows) {
                  const tr = document.createElement("tr");
                  headers.forEach((_, colIdx) => {
                    const td = document.createElement("td");
                    if (aligns[colIdx] !== "start") td.dataset.align = aligns[colIdx];
                    appendInlineMarkdown(td, row[colIdx] || "");
                    tr.append(td);
                  });
                  tbody.append(tr);
                }
                table.append(tbody);
              }
              wrap.append(table);
              return wrap;
            },
          });
          continue;
        }
      }
      if (/^>\s?/.test(line)) {
        const quoteParas = [[]];
        while (i < lines.length && /^>\s?/.test(lines[i])) {
          const stripped = lines[i].replace(/^>\s?/, "");
          if (!stripped.trim()) {
            if (quoteParas[quoteParas.length - 1].length > 0) quoteParas.push([]);
          } else {
            quoteParas[quoteParas.length - 1].push(stripped);
          }
          i += 1;
        }
        const nonEmpty = quoteParas.filter((p) => p.length > 0);
        const key = lines.slice(start, i).join("\n");
        blocks.push({
          key,
          build() {
            const quote = document.createElement("blockquote");
            for (const para of nonEmpty) {
              const p = document.createElement("p");
              appendInlineMarkdown(p, para.join(" "));
              quote.append(p);
            }
            return quote;
          },
        });
        continue;
      }
      const firstList = parseListLine(line);
      if (firstList) {
        const parsedItems = [];
        while (i < lines.length && !isHorizontalRule(lines[i])) {
          const item = parseListLine(lines[i]);
          if (!item) break;
          if (item.indent <= firstList.indent && item.ordered !== firstList.ordered) break;
          parsedItems.push(item);
          i += 1;
        }
        const key = lines.slice(start, i).join("\n");
        blocks.push({
          key,
          build() {
            const rootList = document.createElement(firstList.ordered ? "ol" : "ul");
            let lastTopLi = null;
            let nestedList = null;
            let nestedOrdered = null;
            for (const item of parsedItems) {
              if (item.indent >= firstList.indent + 2 && lastTopLi) {
                if (!nestedList || nestedOrdered !== item.ordered) {
                  nestedList = document.createElement(item.ordered ? "ol" : "ul");
                  nestedOrdered = item.ordered;
                  lastTopLi.append(nestedList);
                }
                const subLi = document.createElement("li");
                buildListItemContent(subLi, item.content, item.ordered);
                nestedList.append(subLi);
              } else {
                nestedList = null;
                nestedOrdered = null;
                const li = document.createElement("li");
                buildListItemContent(li, item.content, item.ordered);
                rootList.append(li);
                lastTopLi = li;
              }
            }
            return rootList;
          },
        });
        continue;
      }
      const paraLines = [];
      while (
        i < lines.length
        && lines[i].trim()
        && !/^(`{3,}|~{3,})/.test(lines[i])
        && !isHorizontalRule(lines[i])
        && !/^#{1,6}\s+/.test(lines[i])
        && !/^>\s?/.test(lines[i])
        && !parseListLine(lines[i])
        && !(
          lines[i].includes("|")
          && i + 1 < lines.length
          && parseTableAlignments(lines[i + 1], splitTableCells(lines[i]).length)
        )
      ) {
        paraLines.push(lines[i]);
        i += 1;
      }
      if (i === start) {
        paraLines.push(lines[i]);
        i += 1;
      }
      const key = lines.slice(start, i).join("\n");
      blocks.push({
        key,
        build() {
          const p = document.createElement("p");
          appendInlineMarkdown(p, paraLines.join(" "));
          return p;
        },
      });
    }
    // Keep unchanged prefix blocks mounted so streaming never tears down earlier
    // paragraphs, breaks text selection, or resets Copy buttons on code blocks.
    const prevKeys = markdownBlockKeys.get(container) || [];
    let prefix = 0;
    while (
      prefix < blocks.length
      && prefix < prevKeys.length
      && prefix < container.childNodes.length
      && prevKeys[prefix] === blocks[prefix].key
    ) {
      prefix += 1;
    }
    if (prefix === blocks.length && container.childNodes.length === blocks.length) return;
    while (container.childNodes.length > prefix) {
      container.lastChild.remove();
    }
    if (prefix < blocks.length) {
      const fragment = document.createDocumentFragment();
      for (let idx = prefix; idx < blocks.length; idx += 1) {
        fragment.append(blocks[idx].build());
      }
      container.append(fragment);
    }
    markdownBlockKeys.set(container, blocks.map((b) => b.key));
  }

  function clearReferences() {
    try {
      for (let index = sessionStorage.length - 1; index >= 0; index -= 1) {
        const key = sessionStorage.key(index);
        if (key?.startsWith(storagePrefix)) sessionStorage.removeItem(key);
      }
    } catch { /* Storage can be unavailable; terminal output is never stored. */ }
  }

  const mountedControllers = new WeakMap();

  function mount(root) {
    if (mountedControllers.has(root)) return mountedControllers.get(root);
    const workspace = root.closest(".cw-workspace") || document;
    const isWorkspaceActive = () => !(workspace instanceof HTMLElement && workspace.hidden);
    const disposeController = new AbortController();
    const { signal: mountSignal } = disposeController;
    let disposed = false;
    let stripObserver = null;
    const tabs = new Map();
    const tabList = root.querySelector("[data-terminal-tabs]");
    const panels = root.querySelector("[data-terminal-panels]");
    // Each tab also owns its status-bar group and its terminal-menu actions.
    const statuses = root.querySelector("[data-terminal-statuses]");
    const tabActions = root.querySelector("[data-terminal-tab-actions]");
    const template = root.querySelector("[data-terminal-tab-template]");
    const homeTemplate = root.querySelector("[data-home-tab-template]");
    const desktopTemplate = root.querySelector("[data-desktop-tab-template]");
    const agentTemplate = root.querySelector("[data-agent-tab-template]");
    const desktopPanel = root.querySelector("[data-desktop-panel]");
    const desktopCloseDialog = root.querySelector("[data-desktop-close-dialog]");
    const iconsHref = root.querySelector("use[href*='#']")?.getAttribute("href") || "/assets/codewire/icons-v2.svg#icon-plus";
    const iconsBase = iconsHref.split("#")[0];
    const newButton = root.querySelector("[data-terminal-new]");
    const limitNote = root.querySelector("[data-terminal-limit]");
    const renameButton = root.querySelector("[data-terminal-rename]");
    const refreshButton = root.querySelector("[data-terminal-refresh]");
    const message = root.querySelector("[data-terminal-message]");
    // With no tab open: what happens next, or why it failed beside Retry.
    const empty = root.querySelector("[data-terminal-empty]");
    const emptyState = root.querySelector("[data-terminal-empty-state]") || empty;
    const retryButton = root.querySelector("[data-terminal-retry]");
    const existing = root.querySelector("[data-terminal-existing]");
    const existingForm = root.querySelector("[data-terminal-existing-form]");
    const dialog = root.querySelector("[data-terminal-close-dialog]");
    const confirm = dialog.querySelector("[data-terminal-confirm-close]");
    const renameDialog = root.querySelector("[data-terminal-rename-dialog]");
    const renameForm = renameDialog.querySelector("form");
    const renameInput = renameForm.querySelector("[data-terminal-name]");
    const renameSave = renameForm.querySelector('[type="submit"]');
    const org = root.dataset.terminalOrgId;
    const environment = root.dataset.terminalEnvironmentId;
    const slug = root.dataset.terminalOrgSlug;
    const agentChatEnabled = root.dataset.agentChatEnabled === "true";
    const csrf = root.querySelector('[name="_csrf"]')?.value;
    let account = null;
    let active = null;
    let authorized = false;
    let suspended = false;
    let pending = false;
    let uncertain = false;
    let needsReload = false;
    let epoch = 0;
    let number = 0;
    let tabSeq = 0;
    let sessionsVisible = false;
    let desktopState = desktopPanel?.dataset.desktopState || "loading";
    let desktopCloseReturn = null;
    let inventory = [];
    let agentInventory = [];
    let agentInventoryLoaded = false;
    let agentSupportById = new Map();
    let initialAgentsHydrated = false;
    let desktopDismissed = false;
    let autoHomeTabId = null;
    const dismissedAgentIds = new Set();
    let agentRequestController = null;
    const terminalTabs = () => [...tabs.values()].filter((tab) => tab.kind === "terminal");
    let closeTarget = null;
    // Where focus returns when the Close dialog closes: the tab's close
    // button, or the tab itself when Delete opened it from the keyboard.
    let closeReturn = null;
    let renameTarget = null;
    let renameOpener = null;
    let renameReturn = null;
    let requestController = null;
    let foregroundCheck = false;
    // Readiness returned while another request was pending: re-list before
    // re-attaching, because the Sandbox may have restarted.
    let relist = false;
    // Opening the page opens one terminal. "armed" until the first session
    // list while the Sandbox is ready decides, "opening" while that launch
    // runs, then "off": once per page load, and never again after this page
    // has shown a terminal, so closing the last one does not start another.
    let autoOpen = "armed";
    // Why the session list or a launch failed while no tab is open. It takes
    // the empty state's place beside Retry; rearm lets Retry open a terminal
    // again after a failed launch.
    let failure = null;
    let retryFocus = false;
    // Rendered lifecycle state is not fresh setup readiness. Wait for the
    // authenticated status controller before opening a transport or a shell.
    let runtimeAvailable = false;
    let runtimeRunning = false;
    let runtimeSuspended = root.dataset.terminalSuspended === "true";
    let runtimeHibernating = false;
    let runtimeHibernated = false;
    let runtimeStopping = false;
    let runtimeStarting = false;
    // Setup completed, or failed with nothing owning the Sandbox: terminals
    // open either way (#4767).
    let setupSettled = false;
    let initialStatusReceived = false;
    // Readiness that arrived while a list was in flight. The status is sent
    // when the Sandbox changes, not again on a timer, so the restoration it
    // asked for runs when that list settles (#4762).
    let initialOwed = false;
    let runtimeChecking = true;
    const runtimeControlReady = () => runtimeAvailable && runtimeRunning
      && !runtimeSuspended && !runtimeHibernating && !runtimeStopping;
    const runtimeReady = () => runtimeControlReady() && setupSettled;
    // Known not ready: the status says the Sandbox is stopped, suspended, or
    // still setting up. An unknown status, such as one failed poll, is not
    // evidence of that, so an open terminal keeps its socket and its input;
    // the socket itself reports a Sandbox that went away.
    const runtimeBlocked = () => runtimeAvailable && !runtimeReady();
    const readinessMessage = () => runtimeChecking ? "Checking Sandbox status before restoring terminals…"
      : !runtimeAvailable ? "Sandbox status is unavailable. Terminal controls are paused."
      : runtimeHibernating ? "Hibernating…"
      : runtimeStopping ? "Stopping…"
      : runtimeHibernated ? "Sandbox is hibernated. Wake to reconnect terminals."
      : runtimeSuspended ? "Sandbox is suspended. Resume to reconnect terminals."
      : !runtimeRunning ? runtimeStarting ? "This Sandbox is starting. Terminals open when it is ready."
        : "Start this Sandbox to use its terminals."
        : "Sandbox setup is not complete. Terminal controls will be available when setup completes.";
    const readinessTone = () => runtimeAvailable
      && (!runtimeRunning || runtimeSuspended || runtimeHibernated || runtimeHibernating || runtimeStopping)
      ? "neutral" : "warning";

    function announce(text) { message.textContent = text; }
    // The empty state never invites an action the page cannot take: it
    // explains readiness, a failure (with Retry), a reload, the automatic
    // terminal on its way, or New terminal when this page has none to open.
    function renderEmpty() {
      const ready = runtimeReady();
      const text = !ready ? readinessMessage()
        : failure ? failure.text
          : needsReload ? "Reload this page to open a tab."
            : autoOpen !== "off" ? (homeTemplate ? "Loading workspace…" : "Opening a terminal…")
              : "No tab is open. Choose New tab to start an agent, terminal, or desktop.";
      // Unchanged text is not rewritten, so the live region speaks only on change.
      if (empty.textContent !== text) empty.textContent = text;
      const loading = runtimeChecking || pending || (ready && !failure && !needsReload && autoOpen !== "off");
      emptyState.dataset.loading = String(loading);
      emptyState.hidden = tabs.size > 0;
      if (!retryButton) return;
      retryButton.hidden = !ready || !failure?.retry;
      retryButton.disabled = pending || suspended;
      // Retry hides while it re-lists and its status line holds focus (#4533). If it fails again, focus
      // returns to Retry; if it worked, to the terminal it opens, which can arrive with a later launch.
      if (retryFocus && !pending) {
        const lost = [null, document.body, retryButton, empty].includes(document.activeElement);
        const tab = tabs.get(active);
        if (!lost) retryFocus = false;
        else if (!retryButton.hidden && !emptyState.hidden) { retryFocus = false; retryButton.focus(); }
        else if (tab) { retryFocus = false; tab.button.focus(); }
      }
    }
    // Output, status-bar groups and tab actions are shown or withheld together.
    function showSessions(visible) {
      sessionsVisible = visible;
      const showingDesktop = tabs.get(active)?.kind === "desktop";
      panels.hidden = !visible || showingDesktop;
      if (desktopPanel) desktopPanel.hidden = !visible || !showingDesktop;
      statuses.hidden = !visible;
      tabActions.hidden = !visible;
    }
    function storageKey() { return `${storagePrefix}${account}:${org}:${environment}`; }
    function store() {
      if (!authorized || !account) return;
      try {
        sessionStorage.setItem(`${storagePrefix}account`, account);
        const terms = terminalTabs();
        // Before this tab has shown a terminal there is nothing to remember.
        // An empty record would stop the next load re-attaching a live
        // session, such as one an interrupted automatic launch started.
        if (!terms.length && !references()) return;
        const activeTerm = tabs.get(active)?.kind === "terminal" ? active : (terms[0]?.id ?? null);
        sessionStorage.setItem(storageKey(), JSON.stringify({ version: 1, accountId: account,
          organizationId: org, environmentId: environment, sessions: terms.map((tab) => tab.id), activeSessionId: activeTerm,
          labels: terms.map((tab) => ({ sessionId: tab.id, label: tab.label })) }));
      } catch { /* An unavailable store does not prevent an explicit terminal. */ }
    }
    function references() {
      try {
        const raw = sessionStorage.getItem(storageKey());
        if (!raw || raw.length > 4096) return null;
        const value = JSON.parse(raw);
        if (!P.closed(value, ["version", "accountId", "organizationId", "environmentId", "sessions", "activeSessionId"], ["labels"])
          || value.version !== 1 || value.accountId !== account || value.organizationId !== org
          || value.environmentId !== environment || !Array.isArray(value.sessions) || value.sessions.length > maxTabs
          || value.sessions.some((id) => !P.sessionId(id)) || new Set(value.sessions).size !== value.sessions.length
          || (value.activeSessionId !== null && !value.sessions.includes(value.activeSessionId))) return null;
        // Display labels never confer session authority. Ignore malformed
        // optional labels without discarding valid, scoped session references.
        const labels = value.labels;
        const labelsValid = Array.isArray(labels) && labels.length <= maxTabs
          && labels.every((item) => P.closed(item, ["sessionId", "label"])
            && value.sessions.includes(item.sessionId) && validLabel(item.label))
          && new Set(labels.map((item) => item.sessionId)).size === labels.length;
        return { ...value, labels: labelsValid ? labels : [] };
      } catch { return null; }
    }
    function updateControls() {
      const stateBlocked = !authorized || pending || uncertain || needsReload || suspended;
      const controlBlocked = stateBlocked || !runtimeControlReady();
      const blocked = controlBlocked || !setupSettled;
      // An open terminal keeps typing and can disconnect through an unknown
      // status; only a Sandbox known not to be ready stops it.
      const openBlocked = stateBlocked || runtimeBlocked();
      tabList.hidden = !authorized || suspended;
      // A control waiting on a session request is aria-disabled, not disabled, so a focused one keeps its
      // keyboard focus (#4533); every handler already ignores presses while pending.
      renameSave.disabled = !authorized || uncertain || needsReload || suspended;
      renameSave.setAttribute("aria-disabled", String(pending));
      renameButton.disabled = renameSave.disabled || tabs.get(active)?.kind !== "terminal";
      renameButton.setAttribute("aria-disabled", String(pending));
      root.querySelector("[data-terminal-reload]").hidden = !needsReload;
      newButton.disabled = blocked || tabs.size >= maxTabs;
      // Explain the tab limit where it applies instead of only disabling New.
      const atLimit = authorized && !suspended && tabs.size >= maxTabs;
      if (limitNote) {
        limitNote.hidden = !atLimit;
        if (atLimit) newButton.setAttribute("aria-describedby", limitNote.id);
        else newButton.removeAttribute("aria-describedby");
      }
      refreshButton.disabled = suspended;
      refreshButton.setAttribute("aria-disabled", String(pending));
      existing.disabled = blocked || tabs.size >= maxTabs || existing.options.length <= 1;
      existingForm.querySelector("button").disabled = existing.disabled || !existing.value;
      for (const tab of tabs.values()) {
        if (tab.kind === "home") {
          const termBtn = tab.panel.querySelector('[data-home-open="terminal"]');
          if (termBtn) termBtn.disabled = blocked;
          continue;
        }
        if (tab.kind !== "terminal") continue;
        // An ended session has nothing to reconnect to; Replay still shows its output.
        const open = tab.socket?.readyState === WebSocket.OPEN;
        tab.toggle.disabled = blocked || !tab.available || tab.renderFailed || ended(tab.state);
        tab.reset.disabled = blocked || !tab.available;
        const removable = !tab.available || ended(tab.state);
        tab.close.hidden = removable;
        tab.close.disabled = controlBlocked || removable;
        tab.remove.hidden = !removable;
        tab.remove.disabled = !authorized || suspended;
        tab.remove.setAttribute("aria-disabled", String(pending));
        tab.presentation.terminal.options.disableStdin = openBlocked || !open || !live(tab.state);
      }
      renderEmpty();
    }
    function clearRename() {
      renameTarget = null;
      renameInput.value = "";
      renameInput.setCustomValidity("");
    }
    function invalidateRename() {
      clearRename();
      renameOpener = null;
      renameDialog.close();
    }
    function label(tab, text) {
      tab.label = text;
      tab.labelNode.textContent = text;
      tab.panel.querySelector("h2").textContent = text;
      tab.close.setAttribute("aria-label", `Close ${text}`);
      tab.remove.setAttribute("aria-label", `Remove ${text} tab`);
    }
    // Keep the selected tab in view inside the tab strip, which scrolls on its
    // own; never scroll the page for it.
    function reveal(tab) {
      const strip = tabList.closest("nav");
      if (!strip) return;
      const box = tab.item.getBoundingClientRect();
      const view = strip.getBoundingClientRect();
      if (box.left < view.left) strip.scrollLeft -= view.left - box.left;
      else if (box.right > view.right) strip.scrollLeft += box.right - view.right;
    }
    function choose(id, focus = false) {
      if (!tabs.has(id)) {
        if (!tabs.size) {
          active = null;
          if (desktopPanel) desktopPanel.hidden = true;
          panels.hidden = true;
          updateControls();
          store();
          syncLatency();
        }
        return;
      }
      active = id;
      const showingDesktop = tabs.get(id)?.kind === "desktop";
      for (const tab of tabs.values()) {
        const selected = tab.id === id;
        tab.button.setAttribute("aria-selected", String(selected));
        tab.button.tabIndex = selected ? 0 : -1;
        if (tab.panel) tab.panel.hidden = !selected;
        if (tab.status) tab.status.hidden = !selected;
        if (tab.actions) tab.actions.hidden = !selected;
        if (selected) {
          if (tab.kind === "terminal") tab.presentation.fitAndResize();
          reveal(tab);
          if (focus) tab.button.focus();
        }
      }
      panels.hidden = !sessionsVisible || showingDesktop;
      if (desktopPanel) desktopPanel.hidden = !sessionsVisible || !showingDesktop;
      updateControls();
      store();
      syncLatency();
      const activeTab = tabs.get(id);
      if (activeTab && isWorkspaceActive()) {
        const sessionId = activeTab.kind === "agent"
          ? activeTab.agentSession?.sessionId || null
          : activeTab.kind === "desktop"
            ? "desktop"
            : activeTab.kind === "terminal"
              ? activeTab.id
              : null;
        document.dispatchEvent(new CustomEvent("codewire:workspace:active-session", {
          detail: { environmentId: environment, kind: activeTab.kind, sessionId },
        }));
      }
    }
    function connectionText(tab, text, tone = "neutral") {
      tab.connectionLabel.textContent = text;
      tab.connection.dataset.tone = tone;
    }
    function finalAfterRender(tab, text, tone) {
      const renderEpoch = tab.renderEpoch;
      const attempt = tab.attempt;
      void tab.writes.then(() => {
        if (!tab.disposed && !tab.renderFailed && renderEpoch === tab.renderEpoch && attempt === tab.attempt) {
          connectionText(tab, text, tone);
          tab.root.dataset.terminalSettled = "true";
        }
      });
    }
    function discardInput(tab) {
      clearTimeout(tab.inputTimer);
      tab.inputTimer = null;
      tab.stagedInput = null;
    }
    // Refusals no retry can change (#3586): no Retry and no reconnect. Signing
    // in again can't restore a membership, so its line doesn't ask (#6407).
    const organizationDeleting = "This organization is being deleted, so its Sandboxes can't open terminals.";
    const membershipEnded = "You're no longer a member of this organization.";
    // However the page learns of it (Refresh sessions, a reconnect's check or a
    // return to the page), every open terminal says so and stops. As for a
    // revoked tab, nothing later replaces that line or offers Reconnect, which
    // could not succeed (#5944).
    function endAll(line) {
      for (const tab of terminalTabs()) {
        tab.ended = line;
        detach(tab);
      }
    }
    const organizationDeleted = () => endAll(organizationDeleting);
    // Once the server revoked a tab's access, nothing later on the page, such
    // as the status feed failing with the same sign-in, replaces that line or
    // offers Reconnect: the page holds the line briefly so it is readable, then
    // moves to sign-in (#5943, #6338).
    const accessRevoked = "Access revoked. Sign in again to continue.";
    const revokedRedirectMs = 1500;
    let accessRevokedState = false;
    let revokedRedirectTimer = null;
    function signInHref() {
      const target = new URL("/login", window.location.origin);
      target.searchParams.set("return_to", `${window.location.pathname}${window.location.search}`);
      return target.href;
    }
    function revokeAccess() {
      accessRevokedState = true;
      epoch += 1;
      authorized = false;
      requestController?.abort();
      agentRequestController?.abort();
      for (const tab of terminalTabs()) {
        tab.revoked = true;
        detach(tab);
      }
      updateControls();
      if (revokedRedirectTimer === null) {
        revokedRedirectTimer = setTimeout(() => {
          revokedRedirectTimer = null;
          window.location.replace(signInHref());
        }, revokedRedirectMs);
      }
    }
    function detach(tab, text = "Disconnected", keepWanted = false, tone = "neutral") {
      if (!keepWanted) {
        tab.wanted = false;
        tab.failures = 0;
      }
      clearTimeout(tab.retryTimer);
      tab.retryTimer = null;
      clearTimeout(tab.stableTimer);
      tab.stableTimer = null;
      tab.attempt += 1;
      const socket = tab.socket;
      tab.socket = null;
      clearTimeout(tab.sendTimer);
      tab.sendTimer = null;
      tab.sendQueue = [];
      tab.queuedBytes = 0;
      discardInput(tab);
      tab.localEcho?.reset();
      if (socket && [WebSocket.OPEN, WebSocket.CONNECTING].includes(socket.readyState)) socket.close(1000, "browser detached");
      tab.toggle.hidden = tab.revoked === true || tab.ended !== undefined;
      tab.root.dataset.terminalSettled = String(tab.pendingFrames === 0);
      tab.presentation.terminal.options.disableStdin = true;
      if (tab.revoked) connectionText(tab, accessRevoked, "warning");
      else if (tab.ended) connectionText(tab, tab.ended, "warning");
      else connectionText(tab, text, tone);
      stopLatency(tab);
    }
    const latencyNodes = Array.from(workspace.querySelectorAll("[data-sandbox-latency]"));
    const latencyPingIntervalMs = 3000;
    const latencyPingTimeoutMs = 5000;
    function renderLatency(ms) {
      for (const node of latencyNodes) {
        if (typeof ms !== "number" || !Number.isFinite(ms)) {
          node.hidden = true;
          node.textContent = "";
          delete node.dataset.tone;
          node.removeAttribute("title");
          node.removeAttribute("aria-label");
          continue;
        }
        const rounded = Math.max(0, Math.round(ms));
        const tone = rounded >= 250 ? "danger" : rounded >= 100 ? "warning" : "good";
        node.textContent = `· ${rounded} ms`;
        node.dataset.tone = tone;
        node.title = `Terminal round-trip latency: ${rounded} ms`;
        node.setAttribute("aria-label", `Latency ${rounded} milliseconds`);
        node.hidden = false;
      }
    }
    function syncLatency() {
      if (!latencyNodes.length) return;
      if (suspended || document.hidden || !authorized) {
        renderLatency(null);
        return;
      }
      const activeTab = active ? tabs.get(active) : null;
      if (activeTab && activeTab.socket && activeTab.socket.readyState === WebSocket.OPEN && typeof activeTab.latencyMs === "number") {
        renderLatency(activeTab.latencyMs);
        return;
      }
      for (const tab of tabs.values()) {
        if (tab.socket && tab.socket.readyState === WebSocket.OPEN && typeof tab.latencyMs === "number") {
          renderLatency(tab.latencyMs);
          return;
        }
      }
      renderLatency(null);
    }
    function stopLatency(tab) {
      clearTimeout(tab.pingTimer);
      tab.pingTimer = null;
      tab.pendingPing = null;
      tab.latencyMs = null;
      syncLatency();
    }
    function startLatency(tab, socket) {
      clearTimeout(tab.pingTimer);
      tab.pingTimer = null;
      tab.pendingPing = null;
      const probe = () => {
        if (tab.socket !== socket || socket.readyState !== WebSocket.OPEN || suspended || document.hidden || !authorized) return;
        const now = performance.now();
        if (tab.pendingPing && now - tab.pendingPing.sentAt >= latencyPingTimeoutMs) {
          tab.latencyMs = null;
          tab.pendingPing = null;
          syncLatency();
        }
        if (!tab.pendingPing) {
          tab.pingSeq = (tab.pingSeq || 0) + 1;
          tab.pendingPing = { id: tab.pingSeq, sentAt: now };
          send(tab, socket, { type: "ping", id: tab.pingSeq });
        }
        tab.pingTimer = setTimeout(probe, latencyPingIntervalMs);
      };
      probe();
    }
    // Transport loss is not a decision to stop. Re-attach the same wanted
    // session automatically; a final status, unverifiable output, render
    // failure and unavailable sessions stay manual. Nothing here launches a
    // shell, and input is never resent.
    function automatic(tab) {
      return tab.wanted && tab.available && !tab.disposed && !tab.renderFailed && !ended(tab.state);
    }
    function scheduleReconnect(tab) {
      clearTimeout(tab.retryTimer);
      tab.retryTimer = null;
      if (!automatic(tab) || suspended || document.hidden) return;
      const delay = Math.min(retryBaseMs * 2 ** Math.min(tab.failures, 4), retryMaxMs);
      tab.failures += 1;
      tab.retryTimer = setTimeout(() => {
        tab.retryTimer = null;
        retry(tab);
      }, delay);
    }
    function lose(tab, text) {
      const automatically = automatic(tab);
      detach(tab, `${text} ${automatically ? "Reconnecting…" : "Reconnect to resume this terminal."}`, automatically,
        automatically ? "warning" : "neutral");
      if (automatically) scheduleReconnect(tab);
    }
    function retry(tab) {
      // Foreground and readiness recovery own hidden, suspended and not-ready
      // waits; each reconnects wanted tabs when it completes.
      if (!automatic(tab) || tab.socket || suspended || document.hidden) return;
      if (!runtimeReady()) detach(tab, readinessMessage(), true, readinessTone());
      else if (pending) scheduleReconnect(tab);
      else if (!authorized || relist) void refresh();
      else if (tab.failures % revalidateEvery === 0) void revalidate(tab);
      else void connect(tab);
    }
    // Identity checks pause every transport. Wanted tabs reconnect when the
    // check completes; the others keep their last state.
    function pauseForIdentity(tab) {
      detach(tab, tab.wanted ? "Checking account…" : tab.connection.textContent, true,
        tab.wanted ? "warning" : tab.connection.dataset.tone);
    }
    function sendDeadline(tab) {
      return Math.min(tab.stagedInput?.deadline ?? Infinity, ...tab.sendQueue.map((frame) => frame.deadline));
    }
    function pauseInput(tab) {
      lose(tab, "Connection paused. Some input may not have arrived and will not be resent.");
      return false;
    }
    function reconcileSendQueue(tab, socket) {
      const buffered = socket.bufferedAmount;
      if (buffered > tab.queuedBytes) {
        return pauseInput(tab);
      }
      let drained = tab.queuedBytes - buffered;
      while (drained > 0 && tab.sendQueue.length) {
        const oldest = tab.sendQueue[0];
        if (drained < oldest.bytes) { oldest.bytes -= drained; break; }
        drained -= oldest.bytes;
        tab.sendQueue.shift();
      }
      tab.queuedBytes = buffered;
      if (sendDeadline(tab) <= performance.now()) return pauseInput(tab);
      return true;
    }
    function watchSendQueue(tab, socket) {
      clearTimeout(tab.sendTimer);
      tab.sendTimer = null;
      const deadline = sendDeadline(tab);
      if (!Number.isFinite(deadline)) return;
      tab.sendTimer = setTimeout(() => {
        if (tab.socket !== socket) return;
        tab.sendTimer = null;
        if (reconcileSendQueue(tab, socket)) watchSendQueue(tab, socket);
      }, Math.max(1, deadline - performance.now()));
    }
    function send(tab, socket, frame, deadline = performance.now() + 5000) {
      if (suspended || !authorized || tab.socket !== socket || socket.readyState !== WebSocket.OPEN) return false;
      let encoded;
      try { encoded = P.encodeClient(frame); } catch {
        connectionText(tab, "Input is too large to send. Paste a smaller amount.", "warning");
        return false;
      }
      if (!reconcileSendQueue(tab, socket)) return false;
      const bytes = P.bytes(encoded);
      if (tab.queuedBytes + bytes + (tab.stagedInput?.bytes ?? 0) > P.limits.pendingInputBytes
        || tab.sendQueue.length + (tab.stagedInput ? 1 : 0) >= P.limits.pendingInputFrames) return pauseInput(tab);
      try { socket.send(encoded); } catch {
        lose(tab, "Connection closed. Input will not be resent.");
        return false;
      }
      // Metadata only: drained bytes are not a receipt, and input is never replayed.
      tab.sendQueue.push({ bytes, deadline });
      tab.queuedBytes += bytes;
      watchSendQueue(tab, socket);
      return true;
    }
    function flushInput(tab, socket) {
      if (tab.socket !== socket) return false;
      if (socket.readyState !== WebSocket.OPEN || suspended || !authorized || runtimeBlocked() || !live(tab.state)) {
        discardInput(tab);
        tab.localEcho?.reset();
        watchSendQueue(tab, socket);
        return false;
      }
      clearTimeout(tab.inputTimer);
      tab.inputTimer = null;
      const staged = tab.stagedInput;
      if (!staged) return true;
      if (staged.deadline <= performance.now()) return pauseInput(tab);
      tab.stagedInput = null;
      return send(tab, socket, { type: "input", data: staged.data }, staged.deadline);
    }
    function queueInput(tab, socket, data) {
      if (tab.socket !== socket || socket.readyState !== WebSocket.OPEN || suspended || !authorized || runtimeBlocked() || !live(tab.state)) return;
      let encoded;
      try { encoded = P.encodeClient({ type: "input", data }); } catch {
        connectionText(tab, "Input is too large to send. Paste a smaller amount.", "warning");
        return;
      }
      if (!reconcileSendQueue(tab, socket)) return;
      let combined = data;
      if (tab.stagedInput) {
        try {
          combined = tab.stagedInput.data + data;
          encoded = P.encodeClient({ type: "input", data: combined });
        } catch {
          if (!flushInput(tab, socket)) return;
          combined = data;
          encoded = P.encodeClient({ type: "input", data });
        }
      }
      const bytes = P.bytes(encoded);
      if (tab.queuedBytes + bytes > P.limits.pendingInputBytes
        || tab.sendQueue.length >= P.limits.pendingInputFrames) { pauseInput(tab); return; }
      tab.stagedInput = { data: combined, bytes, deadline: tab.stagedInput?.deadline ?? performance.now() + 5000 };
      tab.localEcho?.onInput(data);
      // Leading-edge batching, not debounce: continuous typing never renews
      // either the 16-ms flush or the original five-second send deadline.
      if (tab.inputTimer === null) tab.inputTimer = setTimeout(() => {
        if (tab.socket !== socket) return;
        void flushInput(tab, socket);
      }, 16);
      watchSendQueue(tab, socket);
    }

    function render(tab, socket, data, next, bytes, historyGap) {
      const renderEpoch = tab.renderEpoch;
      const signal = tab.renderAbort.signal;
      // Serialize invocation as well as callbacks. A gap notice must follow
      // older writes, and later bytes must follow that notice's cursor advance.
      tab.writes = tab.writes.then(() => new Promise((resolve) => {
        if (signal.aborted || tab.disposed || renderEpoch !== tab.renderEpoch) { resolve(); return; }
        const finish = () => { signal.removeEventListener("abort", finish); resolve(); };
        // xterm disposal need not call pending callbacks. Resolve the owned
        // wait on epoch retirement so queued output can be released promptly.
        signal.addEventListener("abort", finish, { once: true });
        try {
          if (historyGap) tab.historyGap.hidden = false;
          const echoBefore = historyGap ? null : tab.localEcho?.beforeServerWrite();
          tab.presentation.terminal.write(data, () => {
            try {
              if (!signal.aborted && !tab.disposed && renderEpoch === tab.renderEpoch) {
                if (historyGap) tab.localEcho?.reset();
                else tab.localEcho?.afterServerWrite(echoBefore);
                tab.rendered = next;
                tab.pendingFrames -= 1;
                tab.pendingBytes -= bytes;
                if (!tab.socket && tab.pendingFrames === 0) tab.root.dataset.terminalSettled = "true";
                if (tab.socket === socket) send(tab, socket, { type: "ack", offset: next.toString() });
              }
            } finally { finish(); }
          });
        } catch {
          tab.renderFailed = true;
          detach(tab, "Output could not be rendered. Choose Replay recent output to recover.", false, "danger");
          tab.renderAbort.abort();
          updateControls();
          finish();
        }
      }));
    }

    function websocketUrl(tab) {
      const url = new URL(document.body.dataset.terminalWebsocketOrigin || location.origin.replace(/^http/, "ws"));
      if (!["ws:", "wss:"].includes(url.protocol) || url.hostname !== location.hostname
        || url.username || url.password || url.search || url.hash || !["", "/"].includes(url.pathname)) throw new Error("Invalid endpoint");
      url.pathname = `/api/v1/organizations/${org}/environments/${environment}/terminal`;
      url.searchParams.set("session_id", tab.id);
      url.searchParams.set("account_id", account);
      url.searchParams.set("output_offset", tab.rendered.toString());
      return url;
    }
    async function connect(tab) {
      if (tab.renderFailed) return;
      if (!runtimeReady()) { detach(tab, readinessMessage(), true, readinessTone()); return; }
      detach(tab, "Connecting…", true, "warning");
      tab.wanted = true;
      const attempt = tab.attempt;
      const identityEpoch = epoch;
      // Old write callbacks still advance this retained presentation. Complete
      // them before choosing the reconnect cursor; never ACK them on a new WS.
      let timer;
      const drained = await Promise.race([tab.writes.then(() => true), new Promise((resolve) => { timer = setTimeout(() => resolve(false), 5000); })]);
      clearTimeout(timer);
      if (tab.disposed || tab.renderFailed || suspended || document.hidden || !authorized || !runtimeReady() || epoch !== identityEpoch || attempt !== tab.attempt) return;
      if (!drained) { detach(tab, "Output is still rendering. Replay output before reconnecting.", false, "danger"); return; }
      tab.received = tab.rendered;
      let socket;
      try { socket = new WebSocket(websocketUrl(tab), [P.protocol]); } catch {
        detach(tab, "The terminal connection is unavailable.", false, "danger"); return;
      }
      tab.socket = socket;
      let finalStatus = false;
      let finalText;
      let finalTone;
      tab.root.dataset.terminalSettled = "false";
      socket.addEventListener("open", () => {
        if (tab.socket !== socket || suspended || !authorized) { socket.close(); return; }
        if (socket.protocol !== P.protocol) { detach(tab, "The terminal protocol is unavailable.", false, "danger"); return; }
        // An attached terminal needs no control: closing the tab detaches it.
        tab.toggle.hidden = true;
        connectionText(tab, live(tab.state) ? "Connected" : stateLabel(tab.state), stateTone(tab.state));
        // A server that accepts and then closes must not reset the backoff.
        tab.stableTimer = setTimeout(() => {
          tab.stableTimer = null;
          if (tab.socket === socket) tab.failures = 0;
        }, stableMs);
        updateControls();
        tab.presentation.fitAndResize();
        startLatency(tab, socket);
      });
      socket.addEventListener("message", (event) => {
        if (tab.socket !== socket || !authorized || suspended) return;
        try {
          const frame = P.decodeServer(event.data);
          if (frame.type === "pong") {
            if (tab.pendingPing && frame.id === tab.pendingPing.id) {
              tab.latencyMs = Math.max(0, performance.now() - tab.pendingPing.sentAt);
              tab.pendingPing = null;
              tab.localEcho?.onLatencySample(tab.latencyMs);
              syncLatency();
            }
            return;
          }
          if (finalStatus) throw new Error("Output after final terminal state");
          if (frame.type === "status") {
            finalStatus = !["starting", "running", "stopping"].includes(frame.state);
            tab.state = frame.state;
            if (!live(tab.state)) { discardInput(tab); watchSendQueue(tab, socket); }
            // A live session on an open socket reads Connected, as on open.
            const text = live(frame.state) ? "Connected" : stateLabel(frame.state, frame.exitCode);
            if (finalStatus) {
              stopLatency(tab);
              finalText = text;
              finalTone = stateTone(frame.state);
              finalAfterRender(tab, text, finalTone);
            } else connectionText(tab, text, stateTone(frame.state));
            updateControls();
            return;
          }
          let data;
          let bytes;
          let next;
          if (frame.type === "historyGap") {
            if (frame.requestedOffset !== tab.received || tab.pendingFrames >= P.limits.unacknowledgedOutputFrames) throw new Error("Invalid output gap");
            data = "\x18\x1b[0m\r\n[Older terminal output is unavailable. Showing recent history.]\r\n";
            bytes = 0;
            next = frame.retainedStartOffset;
          } else {
            if (frame.offset !== tab.received || tab.pendingFrames >= P.limits.unacknowledgedOutputFrames
              || tab.pendingBytes + frame.data.length > P.limits.unacknowledgedOutputBytes) throw new Error("Invalid output window");
            data = frame.data;
            bytes = frame.data.length;
            next = frame.nextOffset;
          }
          tab.received = next;
          tab.pendingFrames += 1;
          tab.pendingBytes += bytes;
          render(tab, socket, data, next, bytes, frame.type === "historyGap");
        } catch { detach(tab, "Connection closed because terminal output could not be verified.", false, "danger"); }
      });
      socket.addEventListener("error", () => {
        if (tab.socket === socket) lose(tab, "Connection closed.");
      });
      socket.addEventListener("close", (event) => {
        if (tab.socket !== socket) return;
        if (finalStatus && event.code === 1000) {
          detach(tab, "Rendering terminal output…", false, "warning");
          finalAfterRender(tab, finalText, finalTone);
        } else if (finalStatus) {
          detach(tab, "Connection closed before terminal output could be confirmed.", false, "danger");
        } else if (event.code === 1008 && event.reason === "access revoked") {
          // Reconnecting can't succeed; stop every tab and move to sign-in.
          revokeAccess();
        } else if (event.code === 1008 && event.reason === "organization is being deleted") {
          // The deletion ended the stream (#3586): as a refusal no retry can
          // change, every open terminal says so and stops.
          organizationDeleted();
          announce(organizationDeleting);
        } else if (event.code === 1008 && event.reason === "membership ended") endAll(membershipEnded);
        else lose(tab, "Disconnected.");
      });
    }
    // Every third automatic attempt re-reads the inventory for this tab only,
    // so a vanished session stops retrying without detaching healthy siblings.
    // Account and authorization changes still use the full refresh.
    async function revalidate(tab) {
      const current = epoch;
      const attempt = tab.attempt;
      const stale = () => current !== epoch || attempt !== tab.attempt || suspended || document.hidden
        || foregroundCheck || !automatic(tab) || !!tab.socket;
      let data;
      try { data = await request("list"); } catch (error) {
        if (stale()) return;
        // Identity doubts pause every transport and hide output.
        if (error.authorization) doubtAccount();
        else if (error.deleting) { organizationDeleted(); announce(organizationDeleting); }
        else scheduleReconnect(tab);
        return;
      }
      if (stale()) return;
      if (data.accountId !== account) { doubtAccount(); return; }
      const session = data.sessions.find((item) => item.sessionId === tab.id);
      if (!session) {
        tab.available = false;
        inventory = inventory.filter((item) => item.sessionId !== tab.id);
        detach(tab, "This terminal is no longer available.", false, "danger");
        announce("A saved terminal is no longer available. Choose an existing terminal or start a new one.");
        showInventory();
        return;
      }
      tab.state = session.state;
      void connect(tab);
    }
    function presentation(tab) {
      tab.localEcho?.dispose();
      tab.localEcho = null;
      tab.root.replaceChildren();
      tab.presentation = globalThis.CodewireTerminalPresentation.open(tab.root, styleNonce, {
        onResize: ({ cols, rows }) => {
          tab.localEcho?.onResize();
          if (tab.socket && live(tab.state)) send(tab, tab.socket, { type: "resize", columns: cols, rows });
        },
        copyButton: tab.copy, copyStatus: tab.copyStatus,
      });
      tab.localEcho = globalThis.CodewireTerminalLocalEcho?.attach(tab.presentation.terminal, tab.root) ?? null;
      tab.input = tab.presentation.terminal.onData((data) => {
        if (tab.socket && live(tab.state)) queueInput(tab, tab.socket, data);
      });
      tab.presentation.terminal.options.disableStdin = true;
    }
    function dispose(tab) {
      if (tab.kind === "terminal") {
        if (renameTarget?.tab === tab) invalidateRename();
        detach(tab);
        tab.disposed = true;
        tab.renderEpoch += 1;
        tab.renderAbort.abort();
        tab.localEcho?.dispose();
        tab.localEcho = null;
        tab.input.dispose();
        tab.presentation.dispose();
        tab.panel.remove();
        tab.item.remove();
        tab.status.remove();
        tab.actions.remove();
      } else if (tab.kind === "desktop") {
        tab.item.remove();
        if (desktopPanel) desktopPanel.hidden = true;
      } else {
        tab.eventSource?.close();
        tab.eventSource = null;
        if (tab.renderRaf) cancelAnimationFrame(tab.renderRaf);
        tab.abort?.abort();
        tab.panel?.remove();
        tab.item.remove();
      }
      tabs.delete(tab.id);
    }
    function clearPresentations() {
      invalidateRename();
      for (const tab of [...tabs.values()]) dispose(tab);
      active = null;
      initialAgentsHydrated = false;
      desktopDismissed = false;
      autoHomeTabId = null;
      dismissedAgentIds.clear();
      dialog.close();
      desktopCloseDialog?.close();
      closeTarget = null;
      closeReturn = null;
      desktopCloseReturn = null;
    }
    function closeSimpleTab(tab, focusNext = true) {
      if (tab.kind === "agent" && tab.agentSession?.sessionId) {
        dismissedAgentIds.add(tab.agentSession.sessionId);
      }
      if (tab.id === autoHomeTabId) autoHomeTabId = null;
      const ids = [...tabs.keys()];
      const index = ids.indexOf(tab.id);
      dispose(tab);
      const nextId = tabs.has(active) ? active : (ids[index + 1] ?? ids[index - 1] ?? tabs.keys().next().value);
      choose(nextId, focusNext);
      refreshHomes();
      updateControls();
    }
    function agentSessionLabel(session, fallbackIndex = null) {
      const cleaned = String(session?.name || "").replace(/\s+/g, " ").trim().slice(0, 40);
      if (cleaned) return cleaned;
      if (fallbackIndex !== null) return `Agent ${fallbackIndex}`;
      let liveIndex = 0;
      for (const item of agentInventory) {
        if (!live(item.state)) continue;
        liveIndex += 1;
        if (item.sessionId === session?.sessionId) return `Agent ${liveIndex}`;
      }
      return "Agent";
    }
    function refreshHomes() {
      const desktopOpen = tabs.has("desktop");
      const desktopRunningNow = desktopLive(desktopState);
      const detachedTerminals = inventory.filter((session) => live(session.state) && !tabs.has(session.sessionId));
      const openAgentSessionIds = new Set([...tabs.values()].map((t) => t.agentSession?.sessionId).filter(Boolean));
      const detachedAgents = agentChatEnabled
        ? agentInventory.filter((session) => live(session.state) && !openAgentSessionIds.has(session.sessionId))
        : [];
      for (const tab of tabs.values()) {
        if (tab.kind !== "home") continue;
        const badge = tab.panel.querySelector("[data-home-desktop-state]");
        if (badge) {
          if (desktopOpen) { badge.textContent = "Open"; badge.hidden = false; }
          else if (desktopRunningNow) { badge.textContent = "Running"; badge.hidden = false; }
          else { badge.textContent = ""; badge.hidden = true; }
        }
        const section = tab.panel.querySelector("[data-home-reattach]");
        const list = tab.panel.querySelector("[data-home-reattach-list]");
        if (!section || !list) continue;
        list.replaceChildren();
        for (const session of detachedAgents) {
          const li = document.createElement("li");
          li.className = "cw-tab-home-reattach-row";
          const meta = document.createElement("span");
          meta.className = "cw-tab-home-reattach-meta";
          const name = document.createElement("span");
          name.textContent = agentSessionLabel(session);
          const sub = document.createElement("span");
          sub.className = "cw-tab-home-reattach-sub";
          sub.textContent = session.state;
          meta.append(spriteIcon(iconsBase, "icon-chat"), name, sub);
          const btn = document.createElement("button");
          btn.className = "cw-button cw-button--outline cw-button--small";
          btn.type = "button";
          btn.textContent = "Reattach";
          btn.addEventListener("click", () => openAgentFrom(tab.id, session));
          li.append(meta, btn);
          list.append(li);
        }
        for (const session of detachedTerminals) {
          const li = document.createElement("li");
          li.className = "cw-tab-home-reattach-row";
          const meta = document.createElement("span");
          meta.className = "cw-tab-home-reattach-meta";
          const name = document.createElement("span");
          name.textContent = `Terminal ${session.sessionId.slice(-8)}`;
          const sub = document.createElement("span");
          sub.className = "cw-tab-home-reattach-sub";
          sub.textContent = session.state;
          meta.append(spriteIcon(iconsBase, "icon-prompt"), name, sub);
          const btn = document.createElement("button");
          btn.className = "cw-button cw-button--outline cw-button--small";
          btn.type = "button";
          btn.textContent = "Reattach";
          btn.addEventListener("click", () => {
            if (!authorized || pending || suspended || !runtimeReady()) return;
            const termTab = add(session, tab.id);
            choose(termTab.id, true);
            void connect(termTab);
            showInventory();
          });
          li.append(meta, btn);
          list.append(li);
        }
        if (desktopRunningNow && !desktopOpen) {
          const li = document.createElement("li");
          li.className = "cw-tab-home-reattach-row";
          const meta = document.createElement("span");
          meta.className = "cw-tab-home-reattach-meta";
          const name = document.createElement("span");
          name.textContent = "Desktop";
          const sub = document.createElement("span");
          sub.className = "cw-tab-home-reattach-sub";
          sub.textContent = "running";
          meta.append(spriteIcon(iconsBase, "icon-monitor"), name, sub);
          const btn = document.createElement("button");
          btn.className = "cw-button cw-button--outline cw-button--small";
          btn.type = "button";
          btn.textContent = "Reattach";
          btn.addEventListener("click", () => openDesktopFrom(tab.id));
          li.append(meta, btn);
          list.append(li);
        }
        section.hidden = list.childElementCount === 0;
      }
    }
    function insertTabItem(item, replaceId) {
      const existingTab = replaceId ? tabs.get(replaceId) : null;
      if (existingTab?.item?.parentNode === tabList) {
        tabList.insertBefore(item, existingTab.item);
        dispose(existingTab);
      } else {
        tabList.append(item);
      }
    }
    function addHomeTab(focus = false) {
      if (!homeTemplate || tabs.size >= maxTabs) return null;
      autoOpen = "off";
      failure = null;
      tabSeq += 1;
      const id = `home-${tabSeq}`;
      const parts = homeTemplate.content.cloneNode(true);
      const item = parts.querySelector("[data-home-tab-item]");
      const button = parts.querySelector("[data-home-tab]");
      const panel = parts.querySelector("[data-home-tab-panel]");
      const remove = item.querySelector("[data-home-remove-tab]");
      button.id = `sandbox-tab-home-${tabSeq}`;
      panel.id = `sandbox-panel-home-${tabSeq}`;
      button.setAttribute("aria-controls", panel.id);
      panel.setAttribute("aria-labelledby", button.id);
      tabList.append(item);
      panels.append(panel);
      const tab = { id, kind: "home", label: "New tab", item, button, panel, remove };
      tabs.set(id, tab);
      button.addEventListener("click", () => choose(id));
      remove.addEventListener("click", () => closeSimpleTab(tab, true));
      const agentBtn = panel.querySelector('[data-home-open="agent"]');
      if (agentBtn) {
        if (!agentChatEnabled) agentBtn.hidden = true;
        else agentBtn.addEventListener("click", () => openAgentFrom(id));
      }
      panel.querySelector('[data-home-open="terminal"]')?.addEventListener("click", () => { void mutate("launch", undefined, false, id); });
      panel.querySelector('[data-home-open="desktop"]')?.addEventListener("click", () => openDesktopFrom(id));
      showSessions(true);
      choose(id, focus);
      refreshHomes();
      return tab;
    }
    function openDesktopFrom(replaceHomeId, { select = true, focus = true } = {}) {
      if (!desktopTemplate || !desktopPanel) return;
      if (select) desktopDismissed = false;
      if (replaceHomeId && replaceHomeId === autoHomeTabId) autoHomeTabId = null;
      if (tabs.has("desktop")) {
        const home = replaceHomeId ? tabs.get(replaceHomeId) : null;
        if (home?.kind === "home") dispose(home);
        if (select) choose("desktop", focus);
        refreshHomes();
        return;
      }
      if (!replaceHomeId && tabs.size >= maxTabs) return;
      autoOpen = "off";
      failure = null;
      const parts = desktopTemplate.content.cloneNode(true);
      const item = parts.querySelector("[data-desktop-tab-item]");
      const button = parts.querySelector("[data-desktop-tab]");
      const closeBtn = item.querySelector("[data-desktop-close-tab]");
      button.id = "sandbox-tab-desktop";
      button.setAttribute("aria-controls", desktopPanel.id || "desktop-tab-panel");
      desktopPanel.setAttribute("aria-labelledby", button.id);
      insertTabItem(item, replaceHomeId);
      const tab = { id: "desktop", kind: "desktop", label: "Desktop", item, button, close: closeBtn };
      tabs.set("desktop", tab);
      button.addEventListener("click", () => choose("desktop"));
      closeBtn.addEventListener("click", () => {
        if (desktopLive(desktopState) && desktopCloseDialog) {
          desktopCloseReturn = desktopCloseReturn ?? closeBtn;
          desktopCloseDialog.showModal();
          desktopCloseDialog.querySelector("[data-desktop-cancel-close]")?.focus();
        } else {
          desktopDismissed = true;
          closeSimpleTab(tab, true);
        }
      });
      if (select) {
        showSessions(true);
        choose("desktop", focus);
      } else {
        updateControls();
      }
      refreshHomes();
    }
    function hydrateLiveDesktop() {
      if (!authorized || suspended || !desktopTemplate || !desktopPanel || desktopDismissed) return false;
      if (!desktopLive(desktopState) || tabs.has("desktop")) return false;
      const replaceHome = autoHomeTabId && tabs.size === 1 && tabs.has(autoHomeTabId) ? autoHomeTabId : null;
      if (!replaceHome && tabs.size >= maxTabs) return false;
      openDesktopFrom(replaceHome, { select: Boolean(replaceHome), focus: false });
      return true;
    }
    async function fetchAgentInventory({ retryTransient = false } = {}) {
      if (!agentChatEnabled || !slug || !environment) return;
      const current = epoch;
      agentRequestController?.abort();
      const controller = new AbortController();
      agentRequestController = controller;
      const retryDelays = retryTransient ? [0, 1000, 3000] : [0];
      try {
        for (let attempt = 0; attempt < retryDelays.length; attempt += 1) {
          const delay = retryDelays[attempt];
          if (delay > 0) {
            const waited = await new Promise((resolve) => {
              if (controller.signal.aborted) { resolve(false); return; }
              const onAbort = () => { clearTimeout(waitTimer); resolve(false); };
              const waitTimer = setTimeout(() => {
                controller.signal.removeEventListener("abort", onAbort);
                resolve(true);
              }, delay);
              controller.signal.addEventListener("abort", onAbort, { once: true });
            });
            if (!waited || current !== epoch || suspended || !runtimeReady()) return;
          }
          const attemptController = new AbortController();
          const onParentAbort = () => attemptController.abort();
          controller.signal.addEventListener("abort", onParentAbort, { once: true });
          const timeout = setTimeout(() => attemptController.abort(), 15000);
          let response = null;
          let networkFailed = false;
          try {
            response = await fetch(`/${encodeURIComponent(slug)}/${encodeURIComponent(environment)}/_fragments/agents`, {
              credentials: "same-origin",
              cache: "no-store",
              headers: { Accept: "application/json" },
              signal: attemptController.signal,
            });
          } catch {
            networkFailed = !controller.signal.aborted;
          } finally {
            clearTimeout(timeout);
            controller.signal.removeEventListener("abort", onParentAbort);
          }
          if (controller.signal.aborted || current !== epoch || suspended) return;
          if (!response) {
            if (networkFailed && attempt + 1 < retryDelays.length) continue;
            return;
          }
          if (response.status === 401 || response.status === 403) {
            account = null;
            agentInventory = [];
            agentInventoryLoaded = false;
            agentSupportById = new Map();
            refreshHomes();
            return;
          }
          if (!response.ok) {
            const transient = response.status >= 500 || response.status === 429;
            if (transient && attempt + 1 < retryDelays.length) continue;
            return;
          }
          const data = await response.json();
          if (controller.signal.aborted || current !== epoch || suspended) return;
          if (typeof data?.accountId === "string" && data.accountId) {
            let previous;
            try { previous = sessionStorage.getItem(`${storagePrefix}account`); } catch { /* Optional storage. */ }
            if ((account && account !== data.accountId) || (previous && previous !== data.accountId)) {
              clearReferences();
              clearPresentations();
            }
            account = data.accountId;
          }
          if (Array.isArray(data?.supportedAgents)) {
            const nextSupport = new Map();
            for (const item of data.supportedAgents) {
              if (typeof item?.agent === "string" && item.agent) {
                nextSupport.set(item.agent, {
                  steer: Boolean(item.steer),
                  interrupt: Boolean(item.interrupt),
                  attachments: item.attachments === true,
                });
              }
            }
            agentSupportById = nextSupport;
            for (const tab of tabs.values()) {
              if (tab.kind === "agent") tab.onInventoryRefreshed?.();
            }
          }
          if (Array.isArray(data?.sessions)) {
            agentInventory = data.sessions;
            agentInventoryLoaded = true;
            refreshHomes();
            applyPendingOpen();
          }
          return;
        }
      } catch { /* Agents inventory is optional when older backends run. */ }
      finally {
        if (agentRequestController === controller) agentRequestController = null;
      }
    }
    function openAgentFrom(replaceHomeId, existingSession = null, { select = true, focus = true, fallbackIndex = null } = {}) {
      if (!agentChatEnabled || !agentTemplate) return null;
      if (existingSession?.sessionId) {
        dismissedAgentIds.delete(existingSession.sessionId);
        for (const existingTab of tabs.values()) {
          if (existingTab.kind === "agent" && existingTab.agentSession?.sessionId === existingSession.sessionId) {
            const home = replaceHomeId ? tabs.get(replaceHomeId) : null;
            if (home?.kind === "home") {
              if (home.id === autoHomeTabId) autoHomeTabId = null;
              dispose(home);
            }
            if (select) {
              showSessions(true);
              choose(existingTab.id, focus);
              if (focus) existingTab.panel?.querySelector("[data-agent-input]")?.focus();
            }
            refreshHomes();
            return existingTab;
          }
        }
      }
      if (!replaceHomeId && tabs.size >= maxTabs) return null;
      if (replaceHomeId && replaceHomeId === autoHomeTabId) autoHomeTabId = null;
      autoOpen = "off";
      failure = null;
      tabSeq += 1;
      const id = `agent-${tabSeq}`;
      const parts = agentTemplate.content.cloneNode(true);
      const item = parts.querySelector("[data-agent-tab-item]");
      const button = parts.querySelector("[data-agent-tab]");
      const panel = parts.querySelector("[data-agent-tab-panel]");
      const remove = item.querySelector("[data-agent-remove-tab]");
      const initialLabel = existingSession ? agentSessionLabel(existingSession, fallbackIndex) : "New agent";
      const tabLabelEl = item.querySelector("[data-agent-tab-label]");
      if (tabLabelEl) tabLabelEl.textContent = initialLabel;
      remove.setAttribute("aria-label", `Close ${initialLabel}`);
      button.id = `sandbox-tab-agent-${tabSeq}`;
      panel.id = `sandbox-panel-agent-${tabSeq}`;
      button.setAttribute("aria-controls", panel.id);
      panel.setAttribute("aria-labelledby", button.id);
      insertTabItem(item, replaceHomeId);
      panels.append(panel);
      const abort = new AbortController();
      const tab = {
        id, kind: "agent", label: initialLabel,
        item, button, panel, remove, abort,
        agentSession: null, eventSource: null, busy: false, renderRaf: 0,
      };
      tabs.set(id, tab);
      button.addEventListener("click", () => choose(id));
      remove.addEventListener("click", () => closeSimpleTab(tab, true));
      wireAgentComposer(tab, existingSession);
      if (select) {
        showSessions(true);
        choose(id, focus);
        if (focus) panel.querySelector("[data-agent-input]")?.focus();
      } else {
        panel.hidden = true;
      }
      refreshHomes();
      return tab;
    }
    function hydrateLiveAgents({ initial = false } = {}) {
      if (!agentChatEnabled || !agentTemplate) return 0;
      const openAgentIds = new Set(
        [...tabs.values()].map((t) => t.agentSession?.sessionId).filter(Boolean),
      );
      let added = 0;
      let liveIndex = 0;
      for (const session of agentInventory) {
        if (!live(session.state)) continue;
        liveIndex += 1;
        if (openAgentIds.has(session.sessionId) || dismissedAgentIds.has(session.sessionId)) continue;
        const replaceHome = autoHomeTabId && tabs.size === 1 && tabs.has(autoHomeTabId) ? autoHomeTabId : null;
        if (!replaceHome && tabs.size >= maxTabs) break;
        const tab = openAgentFrom(replaceHome, session, {
          select: false,
          focus: false,
          fallbackIndex: liveIndex,
        });
        if (tab) {
          openAgentIds.add(session.sessionId);
          added += 1;
        }
      }
      if (initial) initialAgentsHydrated = true;
      return added;
    }
    function wireAgentComposer(tab, existingSession = null) {
      const { panel, item, abort } = tab;
      const signal = abort.signal;
      const thread = panel.querySelector("[data-agent-thread]");
      const threadInner = panel.querySelector("[data-agent-thread-inner]");
      const form = panel.querySelector("[data-agent-composer]");
      const input = panel.querySelector("[data-agent-input]");
      const sendBtn = panel.querySelector("[data-agent-send]");
      const stopBtn = panel.querySelector("[data-agent-stop]");
      const note = panel.querySelector("[data-agent-note]");
      const trigger = panel.querySelector("[data-agent-menu-trigger]");
      const triggerIcon = panel.querySelector("[data-agent-trigger-icon]");
      const triggerModel = panel.querySelector("[data-agent-trigger-model]");
      const triggerEffort = panel.querySelector("[data-agent-trigger-effort]");
      const tabIcon = item.querySelector("[data-agent-tab-icon]");
      const tabLabelEl = item.querySelector("[data-agent-tab-label]");
      const attachBtn = panel.querySelector("[data-agent-attach]");
      const fileInput = panel.querySelector("[data-agent-file-input]");
      const attachmentsList = panel.querySelector("[data-agent-attachments]");
      const menuRoot = panel.querySelector("[data-agent-menu-root]");
      const l1 = panel.querySelector("[data-agent-menu-l1]");
      const l1Model = panel.querySelector("[data-agent-l1-model]");
      const l1Effort = panel.querySelector("[data-agent-l1-effort]");
      const l2 = panel.querySelector("[data-agent-menu-l2]");
      const anchor = panel.querySelector("[data-agent-popover-anchor]");
      const basePrefix = `/${encodeURIComponent(slug || "")}/${encodeURIComponent(environment || "")}`;
      const MAX_ATTACHMENTS = 4;
      const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
      const ALLOWED_IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
      let selectedAgentId = agentCatalog[0].id;
      let selectedModelId = agentCatalog[0].models[0].id;
      let selectedEffort = agentEfforts[0];
      let menuOpen = false;
      let activeL1 = null;
      let hoveredAgentId = null;
      let searchQuery = "";
      let activeTurn = null;
      let submitting = false;
      let stopping = false;
      let stickToBottom = true;
      let lastScrollTop = 0;
      let queuedItems = [];
      let pendingAttachments = [];
      let dragDepth = 0;
      let historyHasMore = false;
      let historyRemaining = 0;
      let historyOldestId = null;
      let loadingEarlier = false;
      const turnsByMessage = new Map();
      const userBubblesByKey = new Map();

      const queueBox = document.createElement("section");
      queueBox.className = "cw-agent-queue";
      queueBox.setAttribute("aria-label", "Queued follow-up messages");
      queueBox.hidden = true;
      const queueHead = document.createElement("p");
      queueHead.className = "cw-agent-queue-head";
      const queueList = document.createElement("ul");
      queueList.className = "cw-agent-queue-list";
      queueBox.append(queueHead, queueList);
      form?.insertAdjacentElement("beforebegin", queueBox);

      async function cancelQueuedItem(item) {
        queuedItems = queuedItems.filter((entry) => entry.id !== item.id && entry.requestId !== item.requestId);
        renderQueue();
        if (!tab.agentSession) return;
        const accountId = await ensureAgentAccount();
        if (!accountId || tab.disposed) return;
        await fetch(`${basePrefix}/_actions/agents/control`, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            _csrf: csrf || "",
            account_id: accountId,
            request_id: clientUuid(),
            action: "cancel_queued",
            session_id: tab.agentSession.sessionId,
            driver_id: tab.agentSession.driverId,
            launch_generation: tab.agentSession.launchGeneration,
            text: item.id || item.requestId,
          }),
        }).catch(() => {});
      }

      function renderQueue() {
        queueList.replaceChildren();
        if (!queuedItems.length) {
          queueBox.hidden = true;
          return;
        }
        queueHead.textContent = `Queued · ${queuedItems.length}`;
        for (const entry of queuedItems) {
          const li = document.createElement("li");
          li.className = "cw-agent-queue-item";
          li.dataset.queueId = entry.id || entry.requestId;
          const textSpan = document.createElement("span");
          textSpan.className = "cw-agent-queue-text";
          textSpan.textContent = entry.text;
          const cancelBtn = document.createElement("button");
          cancelBtn.type = "button";
          cancelBtn.className = "cw-agent-queue-cancel";
          cancelBtn.setAttribute("aria-label", `Cancel queued message: ${entry.text.slice(0, 40)}`);
          cancelBtn.title = "Cancel queued message";
          cancelBtn.append(spriteIcon(iconsBase, "icon-close"));
          cancelBtn.addEventListener("click", () => { void cancelQueuedItem(entry); });
          li.append(textSpan, cancelBtn);
          queueList.append(li);
        }
        queueBox.hidden = false;
      }

      // History pagination bar at the top of the thread ("Load earlier messages").
      const loadEarlierBar = document.createElement("div");
      loadEarlierBar.className = "cw-agent-load-earlier";
      loadEarlierBar.hidden = true;
      const loadEarlierBtn = document.createElement("button");
      loadEarlierBtn.type = "button";
      loadEarlierBtn.className = "cw-button cw-button--outline cw-button--small";
      loadEarlierBtn.dataset.agentLoadEarlier = "true";
      loadEarlierBtn.textContent = "Load earlier messages";
      const loadEarlierErr = document.createElement("p");
      loadEarlierErr.className = "cw-agent-load-earlier-error";
      loadEarlierErr.setAttribute("role", "alert");
      loadEarlierErr.hidden = true;
      loadEarlierBar.append(loadEarlierBtn, loadEarlierErr);
      threadInner?.prepend(loadEarlierBar);

      // Context usage meter + Compact action underneath the composer.
      const contextWrap = document.createElement("div");
      contextWrap.className = "cw-agent-context";
      contextWrap.dataset.agentContext = "true";
      contextWrap.hidden = true;
      const contextMeter = document.createElement("span");
      contextMeter.className = "cw-agent-context-meter";
      contextMeter.dataset.agentContextMeter = "true";
      const compactBtn = document.createElement("button");
      compactBtn.type = "button";
      compactBtn.className = "cw-agent-compact";
      compactBtn.dataset.agentCompact = "true";
      compactBtn.textContent = "Compact";
      compactBtn.title = "Compact conversation history to free context window";
      contextWrap.append(contextMeter, compactBtn);
      form?.after(contextWrap);

      function formatTokens(count) {
        if (count >= 1_000_000) return `${(count / 1_000_000).toFixed(count % 1_000_000 === 0 ? 0 : 1)}M`;
        if (count >= 1_000) return `${(count / 1_000).toFixed(count >= 100_000 ? 0 : 1)}k`;
        return String(count);
      }

      function updateContextUsage(used, size) {
        if (typeof used !== "number" || typeof size !== "number" || size <= 0 || used < 0) return;
        const pct = Math.min(100, Math.round((used / size) * 100));
        contextMeter.textContent = `Context ${pct}% · ${formatTokens(used)} / ${formatTokens(size)}`;
        contextWrap.dataset.tone = pct >= 90 ? "danger" : pct >= 75 ? "warning" : "neutral";
        contextWrap.hidden = false;
      }

      function syncLoadEarlier() {
        loadEarlierBar.hidden = !historyHasMore;
        loadEarlierBtn.disabled = loadingEarlier;
        loadEarlierBtn.textContent = loadingEarlier
          ? "Loading earlier messages…"
          : historyRemaining > 0
            ? `Load earlier messages (${historyRemaining} remaining)`
            : "Load earlier messages";
      }

      const currentAgent = () => agentCatalog.find((a) => a.id === selectedAgentId) || agentCatalog[0];
      const currentModel = () => currentAgent().models.find((m) => m.id === selectedModelId) || currentAgent().models[0];
      const prefersReducedMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

      function setTabTitle(text) {
        const cleaned = String(text || "").replace(/\s+/g, " ").trim().slice(0, 40);
        if (!cleaned) return;
        tab.label = cleaned;
        if (tabLabelEl) tabLabelEl.textContent = cleaned;
        tab.remove?.setAttribute("aria-label", `Close ${cleaned}`);
      }

      function restoreTabTitle(text) {
        tab.label = text;
        if (tabLabelEl) tabLabelEl.textContent = text;
        tab.remove?.setAttribute("aria-label", `Close ${text}`);
      }

      function resizeComposer() {
        input.style.height = "auto";
        input.style.height = `${Math.min(input.scrollHeight, 176)}px`;
      }

      function resetComposerHeight() {
        input.style.height = "";
      }

      function clearNote() {
        if (!note) return;
        note.hidden = true;
        delete note.dataset.tone;
        delete note.dataset.hasAction;
        note.replaceChildren();
        note.setAttribute("role", "status");
      }

      function showNote(text, tone = "danger", options = null) {
        if (!note) return;
        note.replaceChildren();
        delete note.dataset.hasAction;
        if (options?.action === "restart-upgrade") {
          note.dataset.hasAction = "true";
          const textEl = document.createElement("span");
          textEl.className = "cw-agent-note-text";
          textEl.textContent = text;
          const restartBtn = document.createElement("button");
          restartBtn.type = "button";
          restartBtn.className = "cw-button cw-button--outline cw-button--small";
          restartBtn.dataset.agentRestartUpgrade = "";
          restartBtn.textContent = "Restart to upgrade";
          restartBtn.addEventListener("click", async () => {
            if (restartBtn.getAttribute("aria-disabled") === "true") return;
            // Keep keyboard focus on the button while the request runs (#4533, #7066).
            restartBtn.setAttribute("aria-disabled", "true");
            restartBtn.setAttribute("aria-busy", "true");
            restartBtn.textContent = "Restarting…";
            const onResult = (ok, errorMessage) => {
              if (tab.disposed || !restartBtn.isConnected) return;
              if (ok) {
                textEl.textContent = "Restarting Sandbox to upgrade runtime. Your /workspace files are kept.";
              } else {
                restartBtn.setAttribute("aria-disabled", "false");
                restartBtn.removeAttribute("aria-busy");
                restartBtn.textContent = "Restart to upgrade";
                textEl.textContent = errorMessage || "Could not restart this Sandbox right now. Try again.";
              }
            };
            const restartEvent = new CustomEvent("codewire:sandbox-restart", {
              cancelable: true,
              detail: {
                environmentId: environment,
                csrf: csrf || "",
                source: "agent-upgrade",
                onResult,
              },
            });
            document.dispatchEvent(restartEvent);
            if (restartEvent.defaultPrevented) return;
            try {
              const body = new URLSearchParams({
                _csrf: csrf || "",
                environment_id: environment || "",
                return_to: "detail",
              });
              const response = await fetch(`/${encodeURIComponent(slug || "")}/_actions/sandboxes/restart`, {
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
                onResult(false, typeof payload?.message === "string" ? payload.message : "");
                return;
              }
              onResult(true, "");
            } catch {
              onResult(false, "Could not restart this Sandbox right now. Try again.");
            }
          });
          note.append(textEl, restartBtn);
        } else {
          note.textContent = text;
        }
        if (tone === "danger") {
          note.dataset.tone = "danger";
          note.setAttribute("role", "alert");
        } else {
          delete note.dataset.tone;
          note.setAttribute("role", "status");
        }
        note.hidden = false;
      }

      tab.onInventoryRefreshed = () => {
        if (!note || note.hidden || note.dataset.hasAction !== "true") return;
        const targetAgent = activeAttachmentAgent();
        if (agentSupportsAttachments(targetAgent.id)) {
          clearNote();
          return;
        }
        const restartBtn = note.querySelector("[data-agent-restart-upgrade]");
        if (restartBtn?.getAttribute("aria-busy") === "true") {
          showAttachmentsUnsupportedNote(targetAgent);
        }
      };

      // Track user scroll intent directly so large streaming chunks never drop
      // auto-follow and manual upward scrolls are never yanked back down.
      panel?.addEventListener("scroll", () => {
        const currentTop = panel.scrollTop;
        const distance = panel.scrollHeight - currentTop - panel.clientHeight;
        if (currentTop < lastScrollTop - 2 && distance > 40) {
          stickToBottom = false;
        } else if (distance <= 40) {
          stickToBottom = true;
        }
        lastScrollTop = currentTop;
      }, { passive: true, signal });

      function scrollToBottom(smooth = false) {
        if (!panel || !thread || thread.hidden) return;
        if (smooth && !prefersReducedMotion() && typeof panel.scrollTo === "function") {
          panel.scrollTo({ top: panel.scrollHeight, behavior: "smooth" });
        } else {
          panel.scrollTop = panel.scrollHeight;
        }
        lastScrollTop = panel.scrollTop;
      }

      function scrollThreadIfNearBottom() {
        if (!thread || thread.hidden || !stickToBottom) return;
        scrollToBottom(false);
      }

      function attachmentPreviewUrl(attachment) {
        if (!attachment) return "";
        if (typeof attachment.previewUrl === "string" && attachment.previewUrl) return attachment.previewUrl;
        if (typeof attachment.serverPreviewUrl === "string" && attachment.serverPreviewUrl) return attachment.serverPreviewUrl;
        const rawPath = String(attachment.path || "");
        const filename = rawPath.split("/").pop() || "";
        if (!/^[0-9a-f-]{36}\.(png|jpg|webp|gif)$/.test(filename)) return "";
        return `${basePrefix}/_fragments/agents/attachments/${encodeURIComponent(filename)}`;
      }

      function renderAttachments() {
        if (!attachmentsList) return;
        attachmentsList.replaceChildren();
        if (!pendingAttachments.length) {
          attachmentsList.hidden = true;
          if (attachBtn) attachBtn.disabled = false;
          return;
        }
        for (const item of pendingAttachments) {
          const li = document.createElement("li");
          li.className = "cw-agent-attachment";
          li.dataset.attachmentId = item.id;
          if (item.uploading) li.dataset.uploading = "true";
          const img = document.createElement("img");
          img.className = "cw-agent-attachment-thumb";
          img.src = item.previewUrl || item.serverPreviewUrl || "";
          img.alt = item.name || "Attached image";
          const removeBtn = document.createElement("button");
          removeBtn.type = "button";
          removeBtn.className = "cw-agent-attachment-remove";
          removeBtn.setAttribute("aria-label", `Remove ${item.name || "image"}`);
          removeBtn.title = `Remove ${item.name || "image"}`;
          removeBtn.append(spriteIcon(iconsBase, "icon-close"));
          removeBtn.addEventListener("click", () => {
            pendingAttachments = pendingAttachments.filter((entry) => entry.id !== item.id);
            renderAttachments();
            syncBusyControls();
          });
          li.append(img, removeBtn);
          attachmentsList.append(li);
        }
        attachmentsList.hidden = false;
        if (attachBtn) attachBtn.disabled = pendingAttachments.length >= MAX_ATTACHMENTS;
      }

      function readFileAsDataUrl(file) {
        return new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result || ""));
          reader.onerror = () => reject(new Error("read-failed"));
          reader.readAsDataURL(file);
        });
      }

      function activeAttachmentAgent() {
        if (tab.agentSession?.agentId) {
          return {
            id: tab.agentSession.agentId,
            name: tab.agentSession.agentName || currentAgent().name,
          };
        }
        const selected = currentAgent();
        return { id: selected.id, name: selected.name };
      }

      function agentSupportsAttachments(agentId) {
        const support = agentSupportById.get(agentId);
        if (support) return support.attachments === true;
        if (
          agentSupportById.size > 0 &&
          Array.from(agentSupportById.values()).every((entry) => entry.attachments === false)
        ) {
          return false;
        }
        return true;
      }

      function agentNeedsWorkspaceImageUpgrade(agentId) {
        const support = agentSupportById.get(agentId);
        if (!support || support.attachments === true) return false;
        return Array.from(agentSupportById.values()).some((entry) => entry.attachments === true);
      }

      function runtimeUpgradeMessage() {
        return "This Sandbox is running an older runtime and doesn’t support all features yet.";
      }

      function attachmentsUnsupportedNote(agent) {
        if (agentNeedsWorkspaceImageUpgrade(agent.id)) {
          return {
            text: `${agent.name} in this Sandbox’s workspace image doesn’t support image uploads yet. Switch agents or recreate this Sandbox to attach images with ${agent.name}.`,
            options: null,
          };
        }
        return {
          text: runtimeUpgradeMessage(),
          options: { action: "restart-upgrade" },
        };
      }

      function showAttachmentsUnsupportedNote(agent) {
        const { text, options } = attachmentsUnsupportedNote(agent);
        showNote(text, "danger", options);
      }

      async function stageAttachmentFile(file) {
        if (agentChatEnabled && !agentInventoryLoaded && runtimeReady()) {
          await fetchAgentInventory();
          if (tab.disposed) return;
        }
        const targetAgent = activeAttachmentAgent();
        if (!agentSupportsAttachments(targetAgent.id)) {
          showAttachmentsUnsupportedNote(targetAgent);
          return;
        }
        const type = String(file?.type || "").toLowerCase();
        if (!ALLOWED_IMAGE_TYPES.has(type)) {
          showNote("Only PNG, JPEG, WebP, and GIF images are supported.", "danger");
          return;
        }
        if (file.size <= 0) {
          showNote("That image file is empty.", "danger");
          return;
        }
        if (file.size > MAX_ATTACHMENT_BYTES) {
          showNote("Images must be 5 MB or smaller.", "danger");
          return;
        }
        if (pendingAttachments.length >= MAX_ATTACHMENTS) {
          showNote(`You can attach up to ${MAX_ATTACHMENTS} images per message.`, "danger");
          return;
        }
        clearNote();
        let dataUrl;
        try {
          dataUrl = await readFileAsDataUrl(file);
        } catch {
          showNote("Could not read that image file. Try again.", "danger");
          return;
        }
        const comma = dataUrl.indexOf(",");
        if (comma < 0 || !dataUrl.startsWith("data:")) {
          showNote("Could not read that image file. Try again.", "danger");
          return;
        }
        const base64Data = dataUrl.slice(comma + 1);
        const entry = {
          id: clientUuid(),
          name: file.name || "image.png",
          mediaType: type,
          previewUrl: dataUrl,
          serverPreviewUrl: "",
          path: "",
          uploading: true,
        };
        pendingAttachments = [...pendingAttachments, entry];
        renderAttachments();
        syncBusyControls();

        try {
          const accountId = await ensureAgentAccount();
          if (tab.disposed || !pendingAttachments.some((item) => item.id === entry.id)) return;
          if (!accountId) {
            pendingAttachments = pendingAttachments.filter((item) => item.id !== entry.id);
            renderAttachments();
            showNote("Session identity is still loading. Refresh the page and try again.", "danger");
            return;
          }
          const postAgent = activeAttachmentAgent();
          if (!agentSupportsAttachments(postAgent.id)) {
            pendingAttachments = pendingAttachments.filter((item) => item.id !== entry.id);
            renderAttachments();
            showAttachmentsUnsupportedNote(postAgent);
            return;
          }
          const response = await fetch(`${basePrefix}/_actions/agents/attachments`, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify({
              _csrf: csrf || "",
              account_id: accountId,
              name: entry.name,
              data: base64Data,
            }),
          });
          if (tab.disposed || !pendingAttachments.some((item) => item.id === entry.id)) return;
          const payload = await response.json().catch(() => ({}));
          if (!response.ok || !payload?.path || !payload?.mediaType) {
            pendingAttachments = pendingAttachments.filter((item) => item.id !== entry.id);
            renderAttachments();
            const reason = payload?.error || payload?.reason;
            if (reason === "agent-attachments-unsupported") {
              showAttachmentsUnsupportedNote(activeAttachmentAgent());
              return;
            }
            const errorText = reason === "unsupported-image-type"
              ? "Only PNG, JPEG, WebP, and GIF images are supported."
              : reason === "attachment-too-large"
                ? "Images must be 5 MB or smaller."
                : reason === "agent-chat-disabled"
                  ? "Agent chat is not enabled for this organization."
                  : "Could not upload that image right now. Try again.";
            showNote(errorText, "danger");
            return;
          }
          pendingAttachments = pendingAttachments.map((item) =>
            item.id === entry.id
              ? {
                  ...item,
                  path: payload.path,
                  mediaType: payload.mediaType,
                  name: payload.name || item.name,
                  serverPreviewUrl: payload.previewUrl || "",
                  uploading: false,
                }
              : item,
          );
          renderAttachments();
        } catch {
          if (!tab.disposed) {
            pendingAttachments = pendingAttachments.filter((item) => item.id !== entry.id);
            renderAttachments();
            showNote("Could not upload that image right now. Try again.", "danger");
          }
        } finally {
          syncBusyControls();
        }
      }

      function addAttachmentFiles(fileList) {
        const files = Array.from(fileList || []).filter(Boolean);
        if (!files.length) return;
        for (const file of files) {
          if (pendingAttachments.length >= MAX_ATTACHMENTS) {
            showNote(`You can attach up to ${MAX_ATTACHMENTS} images per message.`, "danger");
            break;
          }
          void stageAttachmentFile(file);
        }
      }

      function canSubmit() {
        const hasText = input.value.trim().length > 0;
        const hasUploading = pendingAttachments.some((item) => item.uploading);
        const hasReadyAttachments = pendingAttachments.some((item) => !item.uploading && item.path);
        if ((!hasText && !hasReadyAttachments) || hasUploading || submitting) return false;
        if (tab.busy && !tab.agentSession?.steer && !tab.agentSession?.queueFollowUps) return false;
        return true;
      }

      function syncBusyControls() {
        if (stopBtn) {
          stopBtn.hidden = !tab.busy || !tab.agentSession;
          stopBtn.setAttribute("aria-disabled", String(stopping));
        }
        compactBtn.disabled = tab.busy || submitting || !tab.agentSession;
        sendBtn.disabled = !canSubmit();
      }

      function publishSidebarSessionState(state, activity) {
        if (!tab.agentSession?.sessionId || !environment) return;
        const detail = {
          environmentId: environment,
          sessionId: tab.agentSession.sessionId,
          kind: "agent",
          app: tab.agentSession.agentId || "agy",
          title: tab.label || tab.agentSession.agentName || "Agent",
          state,
          driverId: tab.agentSession.driverId,
          launchGeneration: tab.agentSession.launchGeneration,
        };
        if (typeof activity === "string") detail.activity = activity;
        document.dispatchEvent(new CustomEvent("codewire:workspace:session-state", { detail }));
      }

      function lockSessionContext() {
        if (trigger) trigger.disabled = true;
        closeMenu(false);
      }

      function unlockSessionContext() {
        if (trigger) trigger.disabled = false;
      }

      function activateThreadView() {
        panel.dataset.agentActive = "true";
        if (thread) thread.hidden = false;
      }

      function appendUserMessage(text, opts = {}) {
        const { key = null, pending = false, smooth = false, attachments = [], container = threadInner, scroll = true } = opts;
        activateThreadView();
        const validAttachments = Array.isArray(attachments)
          ? attachments.filter((item) => attachmentPreviewUrl(item))
          : [];
        let bubble;
        if (validAttachments.length > 0) {
          bubble = document.createElement("div");
          bubble.className = "cw-agent-turn-user";
          const gallery = document.createElement("div");
          gallery.className = "cw-agent-turn-user-images";
          for (const item of validAttachments) {
            const img = document.createElement("img");
            img.className = "cw-agent-turn-user-image";
            img.src = attachmentPreviewUrl(item);
            img.alt = item.name || "Attached image";
            gallery.append(img);
          }
          bubble.append(gallery);
          if (text) {
            const p = document.createElement("p");
            p.className = "cw-agent-turn-user-text";
            p.textContent = text;
            bubble.append(p);
          }
        } else {
          bubble = document.createElement("p");
          bubble.className = "cw-agent-turn-user";
          bubble.textContent = text;
        }
        if (pending) bubble.dataset.pending = "true";
        container?.append(bubble);
        const entry = { el: bubble, text, attachments: validAttachments, pending, actionsEl: null };
        if (key) userBubblesByKey.set(String(key), entry);
        if (scroll) {
          stickToBottom = true;
          scrollToBottom(smooth);
        }
        return entry;
      }

      function confirmUserBubble(entry, serverKey) {
        if (!entry) return;
        entry.pending = false;
        delete entry.el.dataset.pending;
        delete entry.el.dataset.state;
        entry.actionsEl?.remove();
        entry.actionsEl = null;
        if (serverKey) userBubblesByKey.set(String(serverKey), entry);
      }

      function rekeyTurn(turn, newId) {
        if (!turn || !newId) return;
        const id = String(newId);
        if (turn.messageId !== id) {
          turn.messageId = id;
          turn.wrap.dataset.agentTurn = id;
        }
        turnsByMessage.set(id, turn);
      }

      function createAssistantTurn(messageId, agentName, opts = {}) {
        const { optimistic = false, label = "Thinking…", container = threadInner, makeActive = true } = opts;
        activateThreadView();
        const wrap = document.createElement("article");
        wrap.className = "cw-agent-turn-assistant";
        wrap.dataset.agentTurn = messageId;
        const activity = document.createElement("details");
        activity.className = "cw-agent-activity";
        activity.open = true;
        activity.dataset.busy = "true";
        const summary = document.createElement("summary");
        summary.className = "cw-agent-activity-summary";
        const dot = document.createElement("span");
        dot.className = "cw-agent-activity-dot";
        dot.setAttribute("aria-hidden", "true");
        const summaryText = document.createElement("span");
        summaryText.textContent = label;
        summary.append(dot, summaryText);
        const stepsList = document.createElement("ul");
        stepsList.className = "cw-agent-activity-steps";
        activity.append(summary, stepsList);
        const prose = document.createElement("div");
        prose.className = "cw-agent-prose";
        const truncatedNote = document.createElement("p");
        truncatedNote.className = "cw-agent-truncated-note";
        truncatedNote.setAttribute("role", "note");
        truncatedNote.dataset.agentTruncated = "true";
        truncatedNote.textContent = "Response truncated at the 1 MiB storage limit.";
        truncatedNote.hidden = true;
        const metaRow = document.createElement("div");
        metaRow.className = "cw-agent-turn-meta-row";
        metaRow.hidden = true;
        const meta = document.createElement("p");
        meta.className = "cw-agent-turn-meta";
        const actions = document.createElement("div");
        actions.className = "cw-agent-turn-actions";
        metaRow.append(meta, actions);
        wrap.append(activity, prose, truncatedNote, metaRow);
        container?.append(wrap);
        const turn = {
          messageId,
          agentName,
          startedAt: Date.now(),
          text: "",
          renderedText: "",
          steps: new Map(),
          wrap,
          activity,
          summaryText,
          stepsList,
          prose,
          truncatedNote,
          metaRow,
          meta,
          actions,
          settled: false,
          optimistic,
          confirmed: !optimistic,
        };
        turnsByMessage.set(messageId, turn);
        if (makeActive) {
          activeTurn = turn;
          scrollThreadIfNearBottom();
        }
        return turn;
      }

      function scheduleProseRender(turn) {
        if (!turn || turn.renderedText === turn.text) return;
        if (tab.renderRaf) return;
        tab.renderRaf = requestAnimationFrame(() => {
          tab.renderRaf = 0;
          if (turn && turn.renderedText !== turn.text) {
            renderMarkdown(turn.prose, turn.text);
            turn.renderedText = turn.text;
            scrollThreadIfNearBottom();
          }
        });
      }

      function upsertToolStep(turn, id, label, state) {
        const key = String(id || label || turn.steps.size);
        let entry = turn.steps.get(key);
        if (!entry) {
          const li = document.createElement("li");
          li.className = "cw-agent-activity-step";
          const labelSpan = document.createElement("span");
          li.append(labelSpan);
          turn.stepsList.append(li);
          entry = { li, labelSpan, label: label || "Tool step", state: "running" };
          turn.steps.set(key, entry);
        }
        if (label) {
          entry.label = label;
          entry.labelSpan.textContent = label;
        }
        if (state) {
          entry.state = state;
          entry.li.dataset.state = state;
        }
        if (!turn.settled) {
          turn.summaryText.textContent = state === "running"
            ? `${entry.label}…`
            : `Working · ${turn.steps.size} ${turn.steps.size === 1 ? "step" : "steps"}`;
        }
        scrollThreadIfNearBottom();
      }

      async function continueDurableRun(sourceTurn) {
        if (!tab.agentSession || tab.busy || submitting) return;
        const accountId = await ensureAgentAccount();
        if (!accountId || tab.disposed) return;
        clearNote();
        sourceTurn.actions.querySelector("[data-agent-continue]")?.remove();
        const requestId = clientUuid();
        tab.busy = true;
        const resumedTurn = createAssistantTurn(requestId, tab.agentSession.agentName, {
          optimistic: true,
          label: "Resuming…",
        });
        syncBusyControls();
        publishSidebarSessionState("working", "Resuming…");
        try {
          const response = await fetch(`${basePrefix}/_actions/agents/control`, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify({
              _csrf: csrf || "",
              account_id: accountId,
              request_id: requestId,
              action: "continue",
              session_id: tab.agentSession.sessionId,
              driver_id: tab.agentSession.driverId,
              launch_generation: tab.agentSession.launchGeneration,
              text: "",
            }),
          });
          if (tab.disposed) return;
          const payload = await response.json().catch(() => ({}));
          if (!response.ok || payload.phase === "rejected") {
            settleTurn(resumedTurn, "failed", "Could not resume that run right now.");
            return;
          }
          const serverMsgId = payload.messageId || requestId;
          rekeyTurn(resumedTurn, serverMsgId);
          resumedTurn.optimistic = false;
          resumedTurn.confirmed = true;
        } catch {
          if (!tab.disposed) settleTurn(resumedTurn, "failed", "Could not reach the Sandbox agent endpoint.");
        }
      }

      async function forkDurableTurn(sourceTurn, forkBtn) {
        if (!tab.agentSession || tabs.size >= maxTabs) return;
        const accountId = await ensureAgentAccount();
        if (!accountId || tab.disposed) return;
        forkBtn.setAttribute("aria-disabled", "true");
        try {
          const response = await fetch(`${basePrefix}/_actions/agents/control`, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify({
              _csrf: csrf || "",
              account_id: accountId,
              request_id: clientUuid(),
              action: "fork",
              session_id: tab.agentSession.sessionId,
              driver_id: tab.agentSession.driverId,
              launch_generation: tab.agentSession.launchGeneration,
              text: sourceTurn.messageId,
            }),
          });
          if (tab.disposed) return;
          const payload = await response.json().catch(() => ({}));
          if (!response.ok || !payload.sessionId || payload.sessionId === tab.agentSession.sessionId) {
            showNote("Could not fork that conversation right now.", "danger");
            return;
          }
          openAgentFrom(null, {
            sessionId: payload.sessionId,
            driverId: payload.driverId || payload.sessionId.replace(/^session-/, ""),
            launchGeneration: payload.launchGeneration || 1,
            name: payload.name || `${tab.agentSession.agentName} (fork)`,
            workingDir: tab.agentSession.workingDir,
          });
        } catch {
          if (!tab.disposed) showNote("Could not reach the Sandbox agent endpoint.", "danger");
        } finally {
          forkBtn.setAttribute("aria-disabled", "false");
        }
      }

      function settleTurn(turn, state, errorText, opts = {}) {
        const { truncated = false, scroll = true } = opts;
        if (!turn || turn.settled) return;
        turn.settled = true;
        if (tab.renderRaf) {
          cancelAnimationFrame(tab.renderRaf);
          tab.renderRaf = 0;
        }
        renderMarkdown(turn.prose, turn.text);
        turn.renderedText = turn.text;
        if (turn.truncatedNote) {
          turn.truncatedNote.hidden = !truncated;
        }
        const elapsedSec = Math.max(0.1, (Date.now() - turn.startedAt) / 1000).toFixed(1);
        const stepCount = turn.steps.size;
        turn.activity.dataset.busy = "false";
        if (stepCount === 0 && !turn.text) {
          turn.activity.hidden = true;
        } else {
          turn.activity.open = false;
          turn.summaryText.textContent = stepCount > 0
            ? `Worked for ${elapsedSec}s · ${stepCount} ${stepCount === 1 ? "step" : "steps"}`
            : `Worked for ${elapsedSec}s`;
        }
        turn.actions.replaceChildren();
        if (state === "error" || state === "failed") {
          turn.meta.dataset.tone = "danger";
          turn.meta.textContent = errorText || "The turn failed.";
        } else if (state === "interrupted") {
          turn.meta.dataset.tone = "neutral";
          turn.meta.textContent = `${turn.agentName} · Interrupted after ${elapsedSec}s`;
        } else {
          turn.meta.dataset.tone = "neutral";
          turn.meta.textContent = `${turn.agentName} · ${elapsedSec}s`;
        }
        if (tab.agentSession?.durable) {
          if (state === "interrupted" || state === "failed" || state === "error") {
            const contBtn = document.createElement("button");
            contBtn.type = "button";
            contBtn.className = "cw-button cw-button--outline cw-button--small";
            contBtn.dataset.agentContinue = "true";
            contBtn.textContent = "Continue";
            contBtn.addEventListener("click", () => { void continueDurableRun(turn); });
            turn.actions.append(contBtn);
          }
          const forkBtn = document.createElement("button");
          forkBtn.type = "button";
          forkBtn.className = "cw-link-button";
          forkBtn.dataset.agentFork = "true";
          forkBtn.textContent = "Fork";
          forkBtn.addEventListener("click", () => { void forkDurableTurn(turn, forkBtn); });
          turn.actions.append(forkBtn);
        }
        turn.metaRow.hidden = false;
        if (activeTurn === turn) activeTurn = null;
        if (scroll) {
          tab.busy = false;
          syncBusyControls();
          publishSidebarSessionState(state === "error" || state === "failed" ? "error" : "idle", "");
          scrollThreadIfNearBottom();
        }
      }

      const TERMINAL_AGENT_STATES = new Set(["completed", "error", "failed", "interrupted", "unknown"]);
      const IN_FLIGHT_AGENT_STATES = new Set(["requested", "pipe_written", "accepted", "running", "paused"]);
      const NON_CONVERSATIONAL_AGENT_ACTIONS = new Set(["interrupt", "cancel_queued", "fork"]);

      function unwrapAgentMessage(entry) {
        if (!entry || typeof entry !== "object") return null;
        if (entry.record && typeof entry.record === "object") return entry.record;
        return entry;
      }

      function threadMessagesFromPayload(data) {
        if (Array.isArray(data?.messages) && data.messages.length > 0) {
          return data.messages.map(unwrapAgentMessage).filter(Boolean);
        }
        if (Array.isArray(data?.current?.messages) && data.current.messages.length > 0) {
          return data.current.messages.map(unwrapAgentMessage).filter(Boolean);
        }
        return [];
      }

      async function fetchAgentThread(opts = {}) {
        if (!tab.agentSession || tab.disposed) return null;
        try {
          const query = new URLSearchParams({
            driver_id: tab.agentSession.driverId,
            launch_generation: String(tab.agentSession.launchGeneration),
          });
          if (opts.before) query.set("before", String(opts.before));
          if (opts.limit) query.set("limit", String(opts.limit));
          const res = await fetch(
            `${basePrefix}/_fragments/agents/${encodeURIComponent(tab.agentSession.sessionId)}?${query}`,
            { credentials: "same-origin", headers: { Accept: "application/json" } },
          );
          if (!res.ok || tab.disposed) return null;
          return await res.json();
        } catch {
          return null;
        }
      }

      function applyUsageRecord(usage) {
        if (!usage || typeof usage !== "object") return;
        const used = typeof usage.used === "number"
          ? usage.used
          : typeof usage.totalTokens === "number"
            ? usage.totalTokens
            : typeof usage.inputTokens === "number"
              ? usage.inputTokens + (typeof usage.outputTokens === "number" ? usage.outputTokens : 0)
              : null;
        const size = typeof usage.size === "number"
          ? usage.size
          : typeof usage.contextWindow === "number"
            ? usage.contextWindow
            : null;
        if (used !== null && size !== null && size > 0) {
          updateContextUsage(used, size);
        }
      }

      function renderHistoryMessages(messages, opts = {}) {
        const { container = threadInner, prepend = false } = opts;
        const frag = prepend ? document.createDocumentFragment() : null;
        const target = frag || container;
        let restoredWorking = false;
        for (const rawMsg of messages || []) {
          const msg = unwrapAgentMessage(rawMsg);
          if (!msg) continue;
          if (msg.id && turnsByMessage.has(msg.id)) continue;
          const msgAction = typeof msg.action === "string" ? msg.action : "";
          if (NON_CONVERSATIONAL_AGENT_ACTIONS.has(msgAction)) continue;
          const msgAttachments = Array.isArray(msg.attachments) ? msg.attachments : [];
          if (msgAction !== "continue" && (msg.text || msgAttachments.length > 0)) {
            appendUserMessage(msg.text || "", {
              key: msg.id || null,
              attachments: msgAttachments,
              container: target,
              scroll: !prepend,
            });
          }
          const truncated = Boolean(msg.result_truncated || msg.resultTruncated);
          if (msgAction === "steer") {
            if (msg.result || msg.error) {
              const turn = createAssistantTurn(msg.id || clientUuid(), tab.agentSession.agentName, {
                container: target,
                makeActive: !prepend,
              });
              turn.text = msg.result || "";
              settleTurn(turn, msg.state || "completed", msg.error, {
                truncated,
                scroll: !prepend,
              });
            }
            if (!prepend && msg.usage) applyUsageRecord(msg.usage);
            continue;
          }
          const terminal = TERMINAL_AGENT_STATES.has(msg.state);
          if (msg.result || msg.error || terminal) {
            const turn = createAssistantTurn(msg.id || clientUuid(), tab.agentSession.agentName, {
              container: target,
              makeActive: !prepend,
            });
            turn.text = msg.result || "";
            settleTurn(turn, msg.state || "completed", msg.error, {
              truncated,
              scroll: !prepend,
            });
          } else if (!prepend && IN_FLIGHT_AGENT_STATES.has(msg.state)) {
            tab.busy = true;
            restoredWorking = true;
            createAssistantTurn(msg.id || clientUuid(), tab.agentSession.agentName);
            syncBusyControls();
          }
          if (!prepend && msg.usage) applyUsageRecord(msg.usage);
        }
        if (frag && threadInner) {
          const anchorNode = loadEarlierBar.nextSibling;
          threadInner.insertBefore(frag, anchorNode);
        }
        return { restoredWorking };
      }

      async function loadEarlierMessages() {
        if (loadingEarlier || !historyHasMore || !historyOldestId || tab.disposed) return;
        loadingEarlier = true;
        loadEarlierErr.hidden = true;
        syncLoadEarlier();
        try {
          const data = await fetchAgentThread({ before: historyOldestId });
          if (tab.disposed) return;
          if (!data || !Array.isArray(data.messages)) {
            loadEarlierErr.textContent = "Could not load earlier messages. Try again.";
            loadEarlierErr.hidden = false;
            return;
          }
          const pageMessages = threadMessagesFromPayload(data);
          const prevHeight = panel ? panel.scrollHeight : 0;
          const prevTop = panel ? panel.scrollTop : 0;
          renderHistoryMessages(pageMessages, { prepend: true });
          historyHasMore = Boolean(data.hasMore ?? data.has_more);
          historyRemaining = Number(data.remainingCount ?? data.remaining_count ?? 0);
          historyOldestId = data.oldestMessageId || data.oldest_message_id || pageMessages[0]?.id || historyOldestId;
          if (panel) {
            panel.scrollTop = prevTop + (panel.scrollHeight - prevHeight);
            lastScrollTop = panel.scrollTop;
          }
        } finally {
          loadingEarlier = false;
          syncLoadEarlier();
        }
      }

      loadEarlierBtn.addEventListener("click", () => { void loadEarlierMessages(); }, { signal });
      compactBtn.addEventListener("click", () => {
        if (tab.busy || submitting || !tab.agentSession) return;
        input.value = "/compact";
        syncBusyControls();
        form?.requestSubmit();
      }, { signal });

      async function hydrateAndSettleTurn(turn, msgId, fallbackState, fallbackError, forceHydrate) {
        if (!turn || turn.settled) return;
        if (!forceHydrate && turn.text) {
          settleTurn(turn, fallbackState, fallbackError);
          return;
        }
        if (turn.hydrating) return;
        turn.hydrating = true;
        try {
          const data = await fetchAgentThread();
          if (tab.disposed || turn.settled) return;
          const messages = threadMessagesFromPayload(data);
          const match = messages.find((m) => m && m.id === msgId) || messages[messages.length - 1];
          if (match) {
            if (match.result && !turn.text) turn.text = match.result;
            if (match.usage) applyUsageRecord(match.usage);
            settleTurn(
              turn,
              TERMINAL_AGENT_STATES.has(match.state) ? match.state : fallbackState,
              match.error || fallbackError,
              { truncated: Boolean(match.result_truncated || match.resultTruncated) },
            );
            return;
          }
          settleTurn(turn, fallbackState, fallbackError);
        } finally {
          turn.hydrating = false;
        }
      }

      async function reconcileActiveTurn() {
        const turn = activeTurn;
        if (!turn || turn.settled || turn.reconciling || !tab.agentSession || tab.disposed) return;
        turn.reconciling = true;
        try {
          const data = await fetchAgentThread();
          if (tab.disposed || turn.settled) return;
          const messages = threadMessagesFromPayload(data);
          const match = messages.find((m) => m && m.id === turn.messageId);
          if (match && (TERMINAL_AGENT_STATES.has(match.state) || match.result || match.error)) {
            if (match.result && !turn.text) turn.text = match.result;
            if (match.usage) applyUsageRecord(match.usage);
            settleTurn(turn, match.state || "completed", match.error, {
              truncated: Boolean(match.result_truncated || match.resultTruncated),
            });
          }
        } finally {
          turn.reconciling = false;
        }
      }

      function attachAgentStream(sessionId) {
        if (tab.eventSource) {
          tab.eventSource.close();
          tab.eventSource = null;
        }
        const url = `${basePrefix}/_events/agents/${encodeURIComponent(sessionId)}`;
        const source = new EventSource(url, { withCredentials: true });
        tab.eventSource = source;
        const isSettledMessage = (msgId) => {
          if (!msgId) return false;
          return Boolean(turnsByMessage.get(String(msgId))?.settled);
        };
        const resolveTurn = (msgId) => {
          const id = msgId ? String(msgId) : "";
          if (id && turnsByMessage.has(id)) return turnsByMessage.get(id);
          if (activeTurn && !activeTurn.settled) {
            if (id && activeTurn.optimistic) {
              rekeyTurn(activeTurn, id);
              activeTurn.optimistic = false;
              activeTurn.confirmed = true;
            }
            return activeTurn;
          }
          return createAssistantTurn(id || "turn", tab.agentSession?.agentName || currentAgent().name);
        };
        const parseData = (event) => {
          try { return JSON.parse(event.data || "{}"); } catch { return null; }
        };
        source.addEventListener("inbox", (event) => {
          const data = parseData(event);
          if (!data || !Array.isArray(data.items)) return;
          const serverItems = data.items
            .filter((item) => item && typeof item.text === "string")
            .map((item) => ({
              id: String(item.id || item.requestId || ""),
              requestId: String(item.requestId || item.id || ""),
              text: item.text,
              pending: false,
            }));
          // Preserve any still-in-flight optimistic queued items until their POST commits.
          const pendingLocal = queuedItems.filter(
            (local) => local.pending && !serverItems.some(
              (s) => s.id === local.id || s.requestId === local.requestId || s.text === local.text,
            ),
          );
          queuedItems = [...serverItems, ...pendingLocal];
          renderQueue();
        });
        source.addEventListener("user_message", (event) => {
          const data = parseData(event);
          if (!data || typeof data.text !== "string") return;
          const id = data.msg ? String(data.msg) : "";
          const reqId = data.requestId ? String(data.requestId) : "";
          const existing = (id && userBubblesByKey.get(id)) || (reqId && userBubblesByKey.get(reqId));
          if (existing) {
            confirmUserBubble(existing, id || reqId);
            return;
          }
          for (const entry of userBubblesByKey.values()) {
            if (entry.pending && entry.text === data.text) {
              confirmUserBubble(entry, id || reqId);
              return;
            }
          }
          appendUserMessage(data.text, { key: id || reqId || null });
        });
        source.addEventListener("turn_start", (event) => {
          const data = parseData(event);
          if (!data || isSettledMessage(data.msg)) return;
          tab.busy = true;
          syncBusyControls();
          publishSidebarSessionState("working", "");
          resolveTurn(data.msg);
        });
        source.addEventListener("delta", (event) => {
          const data = parseData(event);
          if (!data || typeof data.text !== "string" || isSettledMessage(data.msg)) return;
          const turn = resolveTurn(data.msg);
          if (turn.settled) return;
          tab.busy = true;
          syncBusyControls();
          publishSidebarSessionState("working");
          if (turn.steps.size === 0) turn.summaryText.textContent = "Responding…";
          turn.text += data.text;
          scheduleProseRender(turn);
        });
        source.addEventListener("tool_start", (event) => {
          const data = parseData(event);
          if (!data || isSettledMessage(data.msg)) return;
          const turn = resolveTurn(data.msg);
          if (turn.settled) return;
          const label = data.label || data.kind || "Tool";
          upsertToolStep(turn, data.id, label, "running");
          publishSidebarSessionState("working", label);
        });
        source.addEventListener("tool_end", (event) => {
          const data = parseData(event);
          if (!data || isSettledMessage(data.msg)) return;
          const turn = resolveTurn(data.msg);
          if (turn.settled) return;
          upsertToolStep(turn, data.id, data.summary || "", data.ok === false ? "failed" : "done");
          publishSidebarSessionState("working", "");
        });
        source.addEventListener("usage", (event) => {
          const data = parseData(event);
          if (data) applyUsageRecord(data);
        });
        source.addEventListener("turn_end", (event) => {
          const data = parseData(event);
          if (!data || isSettledMessage(data.msg)) return;
          if (data.usage) applyUsageRecord(data.usage);
          const turn = resolveTurn(data.msg);
          void hydrateAndSettleTurn(
            turn,
            data.msg,
            data.state || "completed",
            data.error,
            Boolean(data.legacy),
          );
        });
        source.addEventListener("resync", () => {
          if (tab.busy && activeTurn && !activeTurn.settled) {
            void reconcileActiveTurn();
          }
        });
        source.addEventListener("error", () => {
          if (tab.busy && activeTurn && !activeTurn.settled) {
            void reconcileActiveTurn();
          }
        });
        source.addEventListener("status", (event) => {
          const data = parseData(event);
          if (data?.state && ended(data.state) && activeTurn) {
            settleTurn(activeTurn, data.state, "Agent session ended.");
          }
        });
      }

      async function restoreExistingSession(session) {
        const lowerName = String(session.name || "").toLowerCase();
        const inferredAgentId = lowerName.includes("codex")
          ? "codex"
          : lowerName.includes("pi")
            ? "pi"
            : lowerName.includes("antigravity") || lowerName === "agy"
              ? "agy"
              : lowerName.includes("claude")
                ? "claude"
                : selectedAgentId;
        tab.agentSession = {
          sessionId: session.sessionId,
          driverId: session.driverId,
          launchGeneration: session.launchGeneration || 1,
          agentId: inferredAgentId,
          agentName: session.name || "Agent",
          workingDir: session.workingDir || "",
          steer: inferredAgentId === "codex",
          interrupt: true,
          durable: inferredAgentId === "pi",
          queueFollowUps: inferredAgentId === "pi",
        };
        selectedAgentId = inferredAgentId;
        syncTrigger();
        lockSessionContext();
        activateThreadView();
        const data = await fetchAgentThread();
        if (data && !tab.disposed) {
          const configAgentId = typeof data?.current?.config?.agent === "string"
            ? data.current.config.agent
            : "";
          const configAgent = agentCatalog.find((a) => a.id === configAgentId);
          if (configAgent) {
            selectedAgentId = configAgent.id;
            const configModel = typeof data?.current?.config?.model === "string"
              ? data.current.config.model
              : "";
            if (configModel && configAgent.models.some((m) => m.id === configModel)) {
              selectedModelId = configModel;
            } else {
              selectedModelId = configAgent.models[0].id;
            }
            const support = agentSupportById.get(configAgent.id);
            tab.agentSession.agentId = configAgent.id;
            if (!session.name) tab.agentSession.agentName = configAgent.name;
            tab.agentSession.steer = support ? Boolean(support.steer) : configAgent.id === "codex";
            tab.agentSession.interrupt = support ? Boolean(support.interrupt) : true;
            tab.agentSession.durable = configAgent.id === "pi";
            tab.agentSession.queueFollowUps = configAgent.id === "pi";
            syncTrigger();
          }
          const pageMessages = threadMessagesFromPayload(data);
          historyHasMore = Boolean(data.hasMore ?? data.has_more);
          historyRemaining = Number(data.remainingCount ?? data.remaining_count ?? 0);
          historyOldestId = data.oldestMessageId || data.oldest_message_id || pageMessages[0]?.id || null;
          syncLoadEarlier();
          const { restoredWorking } = renderHistoryMessages(pageMessages);
          if (data.current?.usage) applyUsageRecord(data.current.usage);
          const driverPhase = data.current?.driver?.phase;
          const hasActiveDriver = Boolean(data.current?.driver?.active_message_id);
          if (restoredWorking || driverPhase === "busy" || driverPhase === "starting" || hasActiveDriver) {
            tab.busy = true;
            syncBusyControls();
            publishSidebarSessionState("working", "");
          } else {
            syncBusyControls();
            publishSidebarSessionState(driverPhase === "failed" ? "error" : "idle", "");
          }
        }
        if (!tab.disposed) attachAgentStream(session.sessionId);
      }

      function syncTrigger() {
        const agent = currentAgent();
        const model = currentModel();
        const agentIcon = agent.icon;
        const modelLabel = model?.label || agent.name;
        const showAgentPrefix = agent.id === "pi" || (model?.icon && model.icon !== agent.icon);
        const displayLabel = showAgentPrefix ? `${agent.name} · ${modelLabel}` : modelLabel;
        triggerIcon?.setAttribute("href", `${iconsBase}#${agentIcon}`);
        tabIcon?.setAttribute("href", `${iconsBase}#${agentIcon}`);
        if (triggerModel) triggerModel.textContent = displayLabel;
        if (triggerEffort) triggerEffort.textContent = selectedEffort;
        if (l1Model) l1Model.textContent = displayLabel;
        if (l1Effort) l1Effort.textContent = selectedEffort;
      }
      function fitSubmenu(el) {
        if (!el || el.hidden) return;
        el.classList.remove("cw-agent-menu-sub--left");
        if (el.getBoundingClientRect().right > window.innerWidth - 12) {
          el.classList.add("cw-agent-menu-sub--left");
        }
      }
      function closeMenu(returnFocus = false) {
        menuOpen = false;
        activeL1 = null;
        hoveredAgentId = null;
        searchQuery = "";
        menuRoot.hidden = true;
        l2.hidden = true;
        l2.replaceChildren();
        trigger.setAttribute("aria-expanded", "false");
        for (const row of l1.querySelectorAll("[data-agent-menu-cat]")) row.removeAttribute("data-focused");
        if (returnFocus) trigger.focus();
      }
      function renderL3(l3) {
        l3.replaceChildren();
        const agent = agentCatalog.find((a) => a.id === hoveredAgentId && a.ready);
        if (!agent) { l3.hidden = true; return; }
        const pane = document.createElement("div");
        pane.className = "cw-agent-menu-pane cw-agent-menu-models";
        pane.setAttribute("role", "menu");
        pane.setAttribute("aria-label", `${agent.name} models`);
        for (const model of agent.models) {
          const isSelected = selectedAgentId === agent.id && selectedModelId === model.id;
          const row = document.createElement("button");
          row.className = "cw-agent-menu-row";
          row.type = "button";
          row.setAttribute("role", "menuitemradio");
          row.setAttribute("aria-checked", String(isSelected));
          const left = document.createElement("span");
          left.className = "cw-agent-menu-row-left";
          const labelSpan = document.createElement("span");
          labelSpan.textContent = model.label;
          left.append(spriteIcon(iconsBase, model.icon), labelSpan);
          row.append(left);
          if (isSelected) {
            const check = document.createElement("span");
            check.className = "cw-agent-menu-check";
            check.append(spriteIcon(iconsBase, "icon-check"));
            row.append(check);
          }
          row.addEventListener("click", () => {
            selectedAgentId = agent.id;
            selectedModelId = model.id;
            syncTrigger();
            closeMenu(true);
          });
          pane.append(row);
        }
        l3.append(pane);
        l3.hidden = false;
        fitSubmenu(l3);
      }
      function renderL2() {
        for (const row of l1.querySelectorAll("[data-agent-menu-cat]")) {
          if (row.dataset.agentMenuCat === activeL1) row.setAttribute("data-focused", "true");
          else row.removeAttribute("data-focused");
        }
        l2.replaceChildren();
        if (!activeL1) { l2.hidden = true; return; }
        const pane = document.createElement("div");
        pane.className = "cw-agent-menu-pane";
        pane.setAttribute("role", "menu");
        if (activeL1 === "agent") {
          pane.setAttribute("aria-label", "Agents");
          const search = document.createElement("input");
          search.className = "cw-agent-menu-search";
          search.type = "search";
          search.placeholder = "Search agents…";
          search.setAttribute("aria-label", "Search agents");
          search.value = searchQuery;
          const listWrap = document.createElement("div");
          const l3 = document.createElement("div");
          l3.className = "cw-agent-menu-sub";
          l3.hidden = true;
          function renderAgents() {
            listWrap.replaceChildren();
            const q = searchQuery.trim().toLowerCase();
            for (const agent of agentCatalog) {
              if (q && !agent.name.toLowerCase().includes(q) && !agent.id.includes(q)) continue;
              const isSelected = selectedAgentId === agent.id;
              const row = document.createElement("button");
              row.className = "cw-agent-menu-row";
              row.type = "button";
              row.setAttribute("role", "menuitem");
              row.disabled = !agent.ready;
              if (isSelected) row.setAttribute("aria-checked", "true");
              if (hoveredAgentId === agent.id) row.setAttribute("data-focused", "true");
              const left = document.createElement("span");
              left.className = "cw-agent-menu-row-left";
              const nameSpan = document.createElement("span");
              nameSpan.textContent = agent.name;
              left.append(spriteIcon(iconsBase, agent.icon), nameSpan);
              row.append(left);
              if (agent.ready) {
                const right = document.createElement("span");
                right.className = "cw-agent-menu-row-right";
                right.append(spriteIcon(iconsBase, "icon-chevron-right"));
                row.append(right);
                const openModels = () => {
                  if (hoveredAgentId === agent.id) return;
                  hoveredAgentId = agent.id;
                  for (const sibling of listWrap.querySelectorAll(".cw-agent-menu-row")) {
                    sibling.removeAttribute("data-focused");
                  }
                  row.setAttribute("data-focused", "true");
                  renderL3(l3);
                };
                row.addEventListener("mouseenter", openModels);
                row.addEventListener("focus", openModels);
                row.addEventListener("click", openModels);
              }
              listWrap.append(row);
            }
          }
          search.addEventListener("input", () => {
            searchQuery = search.value;
            hoveredAgentId = null;
            renderAgents();
            renderL3(l3);
          });
          pane.append(search, listWrap, l3);
          renderAgents();
          l2.append(pane);
          l2.hidden = false;
          fitSubmenu(l2);
        } else if (activeL1 === "effort") {
          pane.setAttribute("aria-label", "Effort");
          for (const effort of agentEfforts) {
            const isSelected = selectedEffort === effort;
            const row = document.createElement("button");
            row.className = "cw-agent-menu-row";
            row.type = "button";
            row.setAttribute("role", "menuitemradio");
            row.setAttribute("aria-checked", String(isSelected));
            const left = document.createElement("span");
            left.className = "cw-agent-menu-row-left";
            const labelSpan = document.createElement("span");
            labelSpan.textContent = effort;
            left.append(labelSpan);
            row.append(left);
            if (isSelected) {
              const check = document.createElement("span");
              check.className = "cw-agent-menu-check";
              check.append(spriteIcon(iconsBase, "icon-check"));
              row.append(check);
            }
            row.addEventListener("click", () => {
              selectedEffort = effort;
              syncTrigger();
              closeMenu(true);
            });
            pane.append(row);
          }
          l2.append(pane);
          l2.hidden = false;
          fitSubmenu(l2);
        }
      }
      trigger.addEventListener("click", () => {
        if (menuOpen) { closeMenu(false); return; }
        menuOpen = true;
        activeL1 = null;
        hoveredAgentId = null;
        searchQuery = "";
        menuRoot.hidden = false;
        l2.hidden = true;
        l2.replaceChildren();
        trigger.setAttribute("aria-expanded", "true");
      });
      for (const row of l1.querySelectorAll("[data-agent-menu-cat]")) {
        const openCat = () => {
          const cat = row.dataset.agentMenuCat;
          if (activeL1 === cat) return;
          activeL1 = cat;
          hoveredAgentId = null;
          renderL2();
        };
        row.addEventListener("mouseenter", openCat);
        row.addEventListener("focus", openCat);
        row.addEventListener("click", openCat);
      }
      document.addEventListener("click", (event) => {
        if (menuOpen && !anchor.contains(event.target)) closeMenu(false);
      }, { signal });
      document.addEventListener("keydown", (event) => {
        if (menuOpen && event.key === "Escape") { event.preventDefault(); closeMenu(true); }
      }, { signal });
      input.addEventListener("input", () => {
        resizeComposer();
        syncBusyControls();
        clearNote();
      });
      attachBtn?.addEventListener("click", () => {
        if (!fileInput || attachBtn.disabled) return;
        fileInput.value = "";
        fileInput.click();
      });
      fileInput?.addEventListener("change", () => {
        if (fileInput.files?.length) addAttachmentFiles(fileInput.files);
        fileInput.value = "";
      });
      input.addEventListener("paste", (event) => {
        const dt = event.clipboardData;
        if (!dt) return;
        const images = [];
        for (const item of Array.from(dt.items || [])) {
          if (item.kind === "file" && item.type.startsWith("image/")) {
            const file = item.getAsFile();
            if (file) images.push(file);
          }
        }
        if (!images.length) return;
        const plainText = dt.getData("text/plain");
        if (!plainText) event.preventDefault();
        addAttachmentFiles(images);
      });
      form.addEventListener("dragenter", (event) => {
        if (!Array.from(event.dataTransfer?.types || []).includes("Files")) return;
        event.preventDefault();
        dragDepth += 1;
        form.dataset.dragOver = "true";
      });
      form.addEventListener("dragover", (event) => {
        if (!Array.from(event.dataTransfer?.types || []).includes("Files")) return;
        event.preventDefault();
        if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
        form.dataset.dragOver = "true";
      });
      form.addEventListener("dragleave", () => {
        if (dragDepth > 0) dragDepth -= 1;
        if (dragDepth === 0) delete form.dataset.dragOver;
      });
      form.addEventListener("drop", (event) => {
        const files = event.dataTransfer?.files;
        dragDepth = 0;
        delete form.dataset.dragOver;
        if (!files?.length) return;
        event.preventDefault();
        addAttachmentFiles(files);
      });
      input.addEventListener("keydown", (event) => {
        if (event.key === "Enter" && !event.shiftKey && !event.altKey && !event.isComposing && event.keyCode !== 229) {
          event.preventDefault();
          if (pendingAttachments.some((item) => item.uploading)) {
            showNote("Finishing image upload…", "status");
            return;
          }
          if (canSubmit()) form.requestSubmit();
        }
      });
      async function ensureAgentAccount() {
        if (account) return account;
        await fetchAgentInventory();
        return account;
      }
      stopBtn?.addEventListener("click", async () => {
        if (!tab.agentSession || !tab.busy || stopping) return;
        const accountId = await ensureAgentAccount();
        if (tab.disposed) return;
        if (!accountId) {
          showNote("Session identity is still loading. Refresh the page and try again.", "danger");
          syncBusyControls();
          return;
        }
        stopping = true;
        syncBusyControls();
        try {
          await fetch(`${basePrefix}/_actions/agents/control`, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify({
              _csrf: csrf || "",
              account_id: accountId,
              request_id: clientUuid(),
              action: tab.agentSession.interrupt ? "interrupt" : "stop",
              session_id: tab.agentSession.sessionId,
              driver_id: tab.agentSession.driverId,
              launch_generation: tab.agentSession.launchGeneration,
              text: "",
            }),
          });
        } finally {
          stopping = false;
          syncBusyControls();
        }
      });
      function markUserBubbleFailed(userEntry, failedText, failedAttachments = []) {
        userEntry.pending = false;
        delete userEntry.el.dataset.pending;
        userEntry.el.dataset.state = "failed";
        const actions = document.createElement("div");
        actions.className = "cw-agent-turn-failed-actions";
        const statusLabel = document.createElement("span");
        statusLabel.textContent = "Not sent";
        const retryBtn = document.createElement("button");
        retryBtn.type = "button";
        retryBtn.className = "cw-link-button";
        retryBtn.textContent = "Retry";
        retryBtn.addEventListener("click", () => {
          userEntry.el.remove();
          actions.remove();
          void submitPrompt(failedText, failedAttachments);
        });
        actions.append(statusLabel, retryBtn);
        userEntry.el.insertAdjacentElement("afterend", actions);
        userEntry.actionsEl = actions;
        scrollThreadIfNearBottom();
      }
      async function submitPrompt(rawPrompt, explicitAttachments = null) {
        const promptText = String(rawPrompt || "").trim();
        const readyAttachments = Array.isArray(explicitAttachments)
          ? explicitAttachments.slice()
          : pendingAttachments.filter((item) => !item.uploading && item.path);
        const hasUploading = !Array.isArray(explicitAttachments) && pendingAttachments.some((item) => item.uploading);
        if (hasUploading) {
          showNote("Finishing image upload…", "status");
          return;
        }
        if ((!promptText && readyAttachments.length === 0) || submitting) return;
        if (tab.busy && !tab.agentSession?.steer && !tab.agentSession?.queueFollowUps) return;
        const wireAttachments = readyAttachments.map((item) => ({
          path: item.path,
          media_type: item.mediaType || item.media_type,
          name: item.name || "",
        }));
        const agent = currentAgent();
        const model = currentModel();
        const isLaunch = !tab.agentSession;
        const isQueueFollowUp = !isLaunch && tab.busy && Boolean(tab.agentSession?.queueFollowUps);
        const action = isLaunch
          ? "launch"
          : isQueueFollowUp
            ? "message"
            : (tab.busy && tab.agentSession.steer ? "steer" : "message");
        const prevTabLabel = tab.label;
        const prevActive = panel.dataset.agentActive;
        const prevThreadHidden = thread ? thread.hidden : true;
        const prevBusy = tab.busy;
        const requestId = clientUuid();

        // Optimistically update UI synchronously before awaiting any network I/O.
        clearNote();
        if (input.value.trim() === promptText) {
          input.value = "";
          resetComposerHeight();
        }
        if (!Array.isArray(explicitAttachments) && readyAttachments.length > 0) {
          const usedIds = new Set(readyAttachments.map((item) => item.id));
          pendingAttachments = pendingAttachments.filter((item) => !usedIds.has(item.id));
          renderAttachments();
        }
        input.focus({ preventScroll: true });
        if (isQueueFollowUp) {
          const queueLabel = promptText || `${readyAttachments.length} ${readyAttachments.length === 1 ? "image" : "images"}`;
          queuedItems = [...queuedItems, { id: requestId, requestId, text: queueLabel, pending: true }];
          renderQueue();
          syncBusyControls();
          const restoreQueuedComposer = () => {
            if (input.value.trim().length === 0 && promptText) {
              input.value = promptText;
              resizeComposer();
            }
            if (readyAttachments.length > 0 && pendingAttachments.length + readyAttachments.length <= MAX_ATTACHMENTS) {
              pendingAttachments = [...readyAttachments, ...pendingAttachments];
              renderAttachments();
            }
          };
          try {
            const accountId = await ensureAgentAccount();
            if (tab.disposed) return;
            if (!accountId) {
              queuedItems = queuedItems.filter((item) => item.requestId !== requestId);
              renderQueue();
              restoreQueuedComposer();
              showNote("Session identity is still loading. Refresh the page and try again.", "danger");
              return;
            }
            const controlBody = {
              _csrf: csrf || "",
              account_id: accountId,
              request_id: requestId,
              action: "message",
              session_id: tab.agentSession.sessionId,
              driver_id: tab.agentSession.driverId,
              launch_generation: tab.agentSession.launchGeneration,
              text: promptText,
            };
            if (wireAttachments.length > 0) controlBody.attachments = wireAttachments;
            const response = await fetch(`${basePrefix}/_actions/agents/control`, {
              method: "POST",
              credentials: "same-origin",
              headers: { "Content-Type": "application/json", Accept: "application/json" },
              body: JSON.stringify(controlBody),
            });
            if (tab.disposed) return;
            const payload = await response.json().catch(() => ({}));
            if (!response.ok || payload.phase === "rejected") {
              queuedItems = queuedItems.filter((item) => item.requestId !== requestId);
              renderQueue();
              restoreQueuedComposer();
              const reason = payload?.error || payload?.reason;
              if (reason === "agent-attachments-unsupported") {
                showAttachmentsUnsupportedNote(activeAttachmentAgent());
              } else {
                showNote("Could not queue that follow-up message. Try again.", "danger");
              }
              return;
            }
            queuedItems = queuedItems.map((item) =>
              item.requestId === requestId
                ? { ...item, id: payload.messageId || item.id, pending: false }
                : item,
            );
            renderQueue();
          } catch {
            if (!tab.disposed) {
              queuedItems = queuedItems.filter((item) => item.requestId !== requestId);
              renderQueue();
              restoreQueuedComposer();
              showNote("Could not reach the Sandbox agent endpoint. Try again.", "danger");
            }
          } finally {
            syncBusyControls();
          }
          return;
        }
        submitting = true;
        if (isLaunch) {
          setTabTitle(promptText || readyAttachments[0]?.name || "Image prompt");
          lockSessionContext();
        }
        const userEntry = appendUserMessage(promptText, {
          key: requestId,
          pending: true,
          smooth: true,
          attachments: readyAttachments,
        });
        let optimisticTurn = null;
        if (action !== "steer") {
          tab.busy = true;
          optimisticTurn = createAssistantTurn(
            requestId,
            isLaunch ? agent.name : tab.agentSession.agentName,
            { optimistic: true, label: "Thinking…" },
          );
          scrollToBottom(true);
          if (!isLaunch) publishSidebarSessionState("working", "");
        }
        syncBusyControls();

        function rollbackOptimistic(errorMessage, noteOptions = null) {
          if (optimisticTurn && !optimisticTurn.confirmed && !optimisticTurn.text && optimisticTurn.steps.size === 0) {
            if (tab.renderRaf) {
              cancelAnimationFrame(tab.renderRaf);
              tab.renderRaf = 0;
            }
            optimisticTurn.wrap.remove();
            for (const [k, v] of turnsByMessage.entries()) {
              if (v === optimisticTurn) turnsByMessage.delete(k);
            }
            if (activeTurn === optimisticTurn) activeTurn = null;
          }
          if (action !== "steer") {
            tab.busy = prevBusy;
            if (!isLaunch) publishSidebarSessionState(prevBusy ? "working" : "idle", "");
          }
          if (isLaunch) {
            unlockSessionContext();
            restoreTabTitle(prevTabLabel);
          }
          if (input.value.trim().length === 0 && pendingAttachments.length === 0) {
            userEntry.el.remove();
            userBubblesByKey.delete(requestId);
            if (isLaunch && (!threadInner || !threadInner.querySelector(".cw-agent-turn-user, .cw-agent-turn-assistant"))) {
              if (prevActive) panel.dataset.agentActive = prevActive;
              else delete panel.dataset.agentActive;
              if (thread) thread.hidden = prevThreadHidden;
            }
            if (promptText) {
              input.value = promptText;
              resizeComposer();
            }
            if (readyAttachments.length > 0) {
              pendingAttachments = readyAttachments.slice();
              renderAttachments();
            }
            input.focus({ preventScroll: true });
          } else {
            markUserBubbleFailed(userEntry, promptText, readyAttachments);
          }
          showNote(errorMessage, "danger", noteOptions);
        }

        try {
          const accountId = await ensureAgentAccount();
          if (tab.disposed) return;
          if (!accountId) {
            rollbackOptimistic("Session identity is still loading. Refresh the page and try again.");
            return;
          }
          if (isLaunch) {
            const launchBody = {
              _csrf: csrf || "",
              account_id: accountId,
              request_id: requestId,
              agent: agent.id,
              model: model?.id || agent.id,
              effort: selectedEffort === "Default" ? null : selectedEffort.toLowerCase(),
              working_dir: "",
              prompt: promptText,
            };
            if (wireAttachments.length > 0) launchBody.attachments = wireAttachments;
            const response = await fetch(`${basePrefix}/_actions/agents/launch`, {
              method: "POST",
              credentials: "same-origin",
              headers: { "Content-Type": "application/json", Accept: "application/json" },
              body: JSON.stringify(launchBody),
            });
            if (tab.disposed) return;
            const payload = await response.json().catch(() => ({}));
            if (!response.ok || !payload.sessionId || payload.phase === "rejected") {
              const reason = payload?.error || payload?.reason;
              if (reason === "agent-attachments-unsupported") {
                const { text, options } = attachmentsUnsupportedNote(agent);
                rollbackOptimistic(text, options);
                return;
              }
              const errorText = reason === "unsupported-agent" || reason === "agent-not-configured"
                ? `${agent.name} is not enabled in this Sandbox yet. Check that its credential is attached, switch to another agent, or open a Terminal tab.`
                : reason === "agent-chat-disabled"
                  ? "Agent chat is not enabled for this organization."
                  : "Could not start the agent session right now. Check Sandbox readiness and try again.";
              rollbackOptimistic(errorText, null);
              return;
            }
            tab.agentSession = {
              sessionId: payload.sessionId,
              driverId: payload.driverId || payload.sessionId.replace(/^session-/, ""),
              launchGeneration: payload.launchGeneration || 1,
              agentId: agent.id,
              agentName: agent.name,
              workingDir: payload.workingDir || "",
              steer: agent.id === "codex",
              interrupt: true,
              durable: agent.id === "pi",
              queueFollowUps: agent.id === "pi",
            };
            publishSidebarSessionState("working", "");
            if (active === tab.id && isWorkspaceActive()) {
              document.dispatchEvent(new CustomEvent("codewire:workspace:active-session", {
                detail: { environmentId: environment, kind: "agent", sessionId: payload.sessionId },
              }));
            }
            const serverMsgId = payload.messageId || requestId;
            confirmUserBubble(userEntry, serverMsgId);
            if (optimisticTurn) {
              rekeyTurn(optimisticTurn, serverMsgId);
              optimisticTurn.optimistic = false;
              optimisticTurn.confirmed = true;
            }
            attachAgentStream(payload.sessionId);
            void fetchAgentInventory();
          } else {
            const controlBody = {
              _csrf: csrf || "",
              account_id: accountId,
              request_id: requestId,
              action,
              session_id: tab.agentSession.sessionId,
              driver_id: tab.agentSession.driverId,
              launch_generation: tab.agentSession.launchGeneration,
              text: promptText,
            };
            if (wireAttachments.length > 0) controlBody.attachments = wireAttachments;
            const response = await fetch(`${basePrefix}/_actions/agents/control`, {
              method: "POST",
              credentials: "same-origin",
              headers: { "Content-Type": "application/json", Accept: "application/json" },
              body: JSON.stringify(controlBody),
            });
            if (tab.disposed) return;
            const payload = await response.json().catch(() => ({}));
            if (!response.ok || payload.phase === "rejected") {
              const reason = payload?.error || payload?.reason;
              if (reason === "agent-attachments-unsupported") {
                const { text, options } = attachmentsUnsupportedNote(activeAttachmentAgent());
                rollbackOptimistic(text, options);
                return;
              }
              const errorText = reason === "session-limit"
                ? "This Sandbox has reached its session limit. Close a session and try again."
                : reason === "agent-unavailable"
                  ? "The agent driver in this Sandbox is unavailable. Check Sandbox status and try again."
                  : reason === "not-authorized" || reason === "sign-in-required"
                    ? "Your session is not authorized for this Sandbox. Refresh the page and sign in again."
                    : "Could not send that message right now. Your prompt was kept — press Enter to retry.";
              rollbackOptimistic(errorText, null);
              return;
            }
            const serverMsgId = payload.messageId || requestId;
            confirmUserBubble(userEntry, serverMsgId);
            if (optimisticTurn) {
              rekeyTurn(optimisticTurn, serverMsgId);
              optimisticTurn.optimistic = false;
              optimisticTurn.confirmed = true;
            }
          }
        } catch {
          if (tab.disposed) return;
          rollbackOptimistic("Could not reach the Sandbox agent endpoint. Try again.");
        } finally {
          submitting = false;
          syncBusyControls();
        }
      }
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        void submitPrompt(input.value);
      });
      syncTrigger();
      if (existingSession) void restoreExistingSession(existingSession);
    }
    function add(session, replaceHomeId) {
      if (tabs.has(session.sessionId)) return tabs.get(session.sessionId);
      if (!replaceHomeId && tabs.size >= maxTabs) return null;
      // This page has shown a terminal: it never opens one by itself again.
      autoOpen = "off";
      failure = null;
      number += 1;
      // The template holds one tab's four parts: its tab, its output panel,
      // its status-bar group and its terminal-menu actions.
      const parts = template.content.cloneNode(true);
      const part = (name) => parts.querySelector(`[${name}]`);
      const item = part("data-terminal-tab-item");
      const button = part("data-terminal-tab");
      const panel = part("data-terminal-tab-panel");
      const status = part("data-terminal-session-status");
      const actions = part("data-terminal-tab-action-group");
      panel.id = `terminal-panel-${number}`;
      panel.dataset.terminalSessionId = session.sessionId;
      status.dataset.terminalSessionId = session.sessionId;
      let displayNumber = number;
      while (terminalTabs().some((tab) => tab.label === `Terminal ${displayNumber}`)) displayNumber += 1;
      const defaultLabel = `Terminal ${displayNumber}`;
      button.id = `terminal-tab-${number}`;
      button.setAttribute("aria-controls", panel.id);
      panel.setAttribute("aria-labelledby", button.id);
      insertTabItem(item, replaceHomeId);
      panels.append(panel);
      statuses.append(status);
      tabActions.append(actions);
      const tab = { id: session.sessionId, kind: "terminal", state: session.state, item, button, panel, status, actions,
        label: defaultLabel, labelNode: button.querySelector("[data-terminal-tab-label]"),
        root: panel.querySelector("[data-terminal-root]"), connection: status.querySelector("[data-terminal-connection]"),
        connectionLabel: status.querySelector("[data-terminal-connection-label]"),
        historyGap: panel.querySelector("[data-terminal-history-gap]"),
        toggle: status.querySelector("[data-terminal-toggle]"), reset: actions.querySelector("[data-terminal-replay]"),
        copy: actions.querySelector("[data-terminal-copy]"), copyStatus: status.querySelector("[data-terminal-copy-status]"),
        close: item.querySelector("[data-terminal-close-session]"), remove: item.querySelector("[data-terminal-remove-tab]"),
        socket: null, attempt: 0, renderEpoch: 0, renderAbort: new AbortController(), renderFailed: false,
        rendered: 0n, received: 0n, pendingBytes: 0, pendingFrames: 0, writes: Promise.resolve(),
        sendQueue: [], queuedBytes: 0, sendTimer: null, stagedInput: null, inputTimer: null,
        retryTimer: null, stableTimer: null, failures: 0,
        wanted: true, available: true, disposed: false };
      label(tab, defaultLabel);
      status.hidden = true;
      actions.hidden = true;
      presentation(tab);
      tabs.set(tab.id, tab);
      button.addEventListener("click", () => choose(tab.id));
      button.addEventListener("dblclick", () => { if (tab.id === active) startRename(button); });
      tab.toggle.addEventListener("click", () => {
        // Reconnect shows only while detached and acts immediately, including
        // while an automatic attempt is waiting or connecting.
        tab.failures = 0;
        void refresh(tab.id);
      });
      tab.reset.addEventListener("click", async () => {
        detach(tab);
        tab.renderEpoch += 1;
        tab.renderAbort.abort();
        tab.renderAbort = new AbortController();
        tab.renderFailed = false;
        tab.historyGap.hidden = true;
        tab.input.dispose();
        tab.presentation.dispose();
        tab.rendered = 0n;
        tab.received = 0n;
        tab.pendingBytes = 0;
        tab.pendingFrames = 0;
        tab.writes = Promise.resolve();
        presentation(tab);
        await refresh(tab.id);
      });
      tab.close.addEventListener("click", () => {
        closeTarget = tab.id;
        closeReturn = closeReturn ?? tab.close;
        dialog.showModal();
        dialog.querySelector("[data-terminal-cancel-close]").focus();
      });
      tab.remove.addEventListener("click", () => {
        if (!authorized || pending || suspended || (tab.available && !ended(tab.state))) return;
        dispose(tab);
        if (!tabs.size) active = null;
        choose(tabs.keys().next().value, true);
        store();
        showInventory();
        announce("Tab removed from this browser. No terminal stop was requested.");
      });
      return tab;
    }
    function showInventory() {
      const placeholder = new Option("Choose an existing terminal", "");
      existing.replaceChildren(placeholder);
      for (const session of inventory) {
        if (!tabs.has(session.sessionId)) existing.add(new Option(`${session.sessionId.slice(-8)} · ${session.state}`, session.sessionId));
      }
      refreshHomes();
      updateControls();
    }
    async function request(action, sessionId) {
      const controller = new AbortController();
      requestController = controller;
      const timeout = setTimeout(() => controller.abort(), action === "list" ? 15000 : 90000);
      const base = `/${encodeURIComponent(slug)}/${environment}/`;
      const url = action === "list" ? `${base}_fragments/terminal-sessions` : `${base}_actions/terminal-sessions/${action}`;
      const options = { credentials: "same-origin", cache: "no-store", redirect: "error", signal: controller.signal };
      if (action !== "list") {
        options.method = "POST";
        options.body = new URLSearchParams({ _csrf: csrf, account_id: account });
        if (sessionId) options.body.set("session_id", sessionId);
      }
      try {
        const response = await fetch(url, options);
        const reader = response.body?.getReader();
        if (!reader) throw new Error("No session response");
        let text = "";
        let size = 0;
        const decoder = new TextDecoder("utf-8", { fatal: true });
        for (;;) {
          const part = await reader.read();
          if (part.done) break;
          size += part.value.length;
          if (size > 65536) { await reader.cancel(); throw new Error("Oversize session response"); }
          text += decoder.decode(part.value, { stream: true });
        }
        text += decoder.decode();
        const value = JSON.parse(text);
        if (!response.ok) {
          const error = new Error("Session request failed");
          error.reload = value?.error === "request-rejected";
          error.limit = value?.error === "session-limit";
          error.refused = value?.error === "sessions-refused";
          error.deleting = value?.error === "organization-deleting";
          error.authorization = response.status === 401 || (response.status === 403 && !error.reload) || value?.error === "account-changed";
          throw error;
        }
        return action === "list" ? P.inventory(value) : P.session(value);
      } finally { clearTimeout(timeout); if (requestController === controller) requestController = null; }
    }
    async function refresh(reconnectId) {
      if (pending || suspended || document.hidden) return;
      foregroundCheck = false;
      const current = ++epoch;
      pending = true;
      authorized = false;
      failure = null;
      let launch = false;
      invalidateRename();
      showSessions(false);
      for (const tab of terminalTabs()) pauseForIdentity(tab);
      updateControls();
      announce(tabs.size > 0 ? "Refreshing terminal sessions…" : "");
      try {
        const data = await request("list");
        if (current !== epoch || suspended || document.hidden || foregroundCheck) return;
        let previous;
        try { previous = sessionStorage.getItem(`${storagePrefix}account`); } catch { /* Optional storage. */ }
        if ((account && account !== data.accountId) || (previous && previous !== data.accountId)) {
          clearReferences();
          clearPresentations();
          reconnectId = null;
        }
        account = data.accountId;
        inventory = data.sessions;
        authorized = true;
        if (runtimeControlReady()) initialStatusReceived = true;
        uncertain = false;
        if (agentChatEnabled) {
          await fetchAgentInventory();
          if (current !== epoch || suspended || document.hidden || foregroundCheck) return;
        }
        const agentSessionIds = new Set(agentInventory.map((session) => session.sessionId));
        const available = new Map(inventory.map((session) => [session.sessionId, session]));
        let missing = false;
        let savedSessions = false;
        if (!terminalTabs().length) {
          const saved = references();
          savedSessions = !!saved?.sessions.length;
          const liveTerminalIds = inventory
            .filter((session) => live(session.state) && !agentSessionIds.has(session.sessionId))
            .map((session) => session.sessionId);
          const selected = saved?.sessions.length
            ? [...saved.sessions, ...liveTerminalIds.filter((id) => !saved.sessions.includes(id))].slice(0, maxTabs)
            : liveTerminalIds.slice(0, maxTabs);
          missing = selected.some((id) => !available.has(id));
          for (const id of selected) if (available.has(id)) {
            const tab = add(available.get(id));
            const savedLabel = saved?.labels.find((item) => item.sessionId === id);
            if (tab && savedLabel) label(tab, savedLabel.label);
          }
          if (!active) active = saved?.activeSessionId ?? null;
        }
        for (const tab of terminalTabs()) {
          const session = available.get(tab.id);
          tab.available = !!session;
          if (session) tab.state = session.state;
          else { missing = true; detach(tab, "This terminal is no longer available.", false, "danger"); }
          if (tab.id === reconnectId && tab.available) tab.wanted = true;
        }
        if (!initialAgentsHydrated) hydrateLiveAgents({ initial: true });
        hydrateLiveDesktop();
        showSessions(true);
        if (tabs.size) choose(tabs.has(active) ? active : tabs.keys().next().value);
        store();
        announce(missing ? "A saved terminal is no longer available. Choose an existing terminal or start a new one." : "");
        relist = false;
        for (const tab of terminalTabs()) if (tab.available && tab.wanted) void connect(tab);
        // On a ready Sandbox with nothing restored or live, open the Tab Home
        // Page instead of auto-launching an unused shell.
        if (autoOpen === "armed" && runtimeReady()) {
          const hasLiveAgent = agentChatEnabled && agentInventory.some((session) => live(session.state));
          const hasLiveDesktop = !desktopDismissed && desktopLive(desktopState);
          const emptyArrival = !tabs.size && !savedSessions
            && !inventory.some((session) => live(session.state))
            && !hasLiveAgent && !hasLiveDesktop;
          if (emptyArrival && homeTemplate) {
            autoOpen = "off";
            const homeTab = addHomeTab(false);
            if (homeTab) autoHomeTabId = homeTab.id;
          } else {
            launch = emptyArrival;
            if (!launch) autoOpen = "off";
          }
        }
      } catch (error) {
        if (current !== epoch || suspended) return;
        if (error.authorization) {
          clearReferences();
          clearPresentations();
          account = null;
          document.dispatchEvent(new CustomEvent("codewire:workspace:evict", {
            detail: { environmentId: environment, reason: "auth" },
          }));
        }
        else if (error.deleting) organizationDeleted();
        else for (const tab of terminalTabs()) if (automatic(tab)) lose(tab, "Terminal sessions are unavailable.");
        if (tabs.size) {
          announce(error.authorization ? "Sign in with access to this Sandbox, then refresh sessions."
            : error.deleting ? organizationDeleting
            : error.refused ? "This Sandbox can't list its terminals right now. Refresh sessions to try again, or restart the Sandbox."
              : "Terminal sessions are unavailable. Refresh sessions to try again.");
        } else {
          // With no tab open the empty state says why, once, beside Retry.
          announce("");
          failure = { retry: !error.deleting, rearm: false,
            text: error.authorization ? "Sign in with access to this Sandbox, then retry."
              : error.deleting ? organizationDeleting
              : error.refused ? "This Sandbox can't list its terminals right now. Retry, or restart the Sandbox."
                : "Terminal sessions are unavailable right now." };
        }
      } finally {
        if (current === epoch) {
          pending = false;
          const again = foregroundCheck && !document.hidden;
          const restore = !again && initialOwed && !initialStatusReceived && runtimeReady() && !suspended && !document.hidden;
          initialOwed = false;
          // Launch before rendering, so the empty state goes straight from
          // the list to "Opening a terminal…" with its controls held.
          if (launch && !again) void mutate("launch", undefined, true);
          showInventory();
          applyPendingOpen();
          if (restore) initialStatusReceived = true;
          if (again || restore) void refresh();
        }
      }
    }
    let pendingOpenSpec = (() => {
      try {
        const raw = new URLSearchParams(window.location.search).get("open");
        if (!raw) return null;
        const url = new URL(window.location.href);
        url.searchParams.delete("open");
        window.history.replaceState(window.history.state, "", url.pathname + url.search + url.hash);
        return raw;
      } catch {
        return null;
      }
    })();
    function focusOrOpenSession({ kind, sessionId, newKind }) {
      const replaceHomeId = autoHomeTabId && tabs.size === 1 && tabs.has(autoHomeTabId) ? autoHomeTabId : null;
      if (newKind === "agent") {
        if (agentChatEnabled) openAgentFrom(replaceHomeId);
        return;
      }
      if (newKind === "terminal") {
        void mutate("launch", undefined, false, replaceHomeId);
        return;
      }
      if (newKind === "desktop" || kind === "desktop") {
        openDesktopFrom(replaceHomeId);
        return;
      }
      if (kind === "terminal" && sessionId) {
        if (tabs.has(sessionId)) {
          choose(sessionId, true);
          return;
        }
        const match = inventory.find((s) => s.sessionId === sessionId);
        if (match) {
          const tab = add(match, replaceHomeId);
          if (tab) {
            if (replaceHomeId && replaceHomeId === autoHomeTabId) autoHomeTabId = null;
            choose(tab.id, true);
            void connect(tab);
          }
        }
        return;
      }
      if (kind === "agent" && sessionId) {
        for (const tab of tabs.values()) {
          if (tab.kind === "agent" && tab.agentSession?.sessionId === sessionId) {
            choose(tab.id, true);
            return;
          }
        }
        const match = agentInventory.find((s) => s.sessionId === sessionId);
        if (match) {
          openAgentFrom(replaceHomeId, match);
          return;
        }
        if (agentChatEnabled) {
          void fetchAgentInventory().then(() => {
            const loaded = agentInventory.find((s) => s.sessionId === sessionId);
            if (!loaded) return;
            const homeId = autoHomeTabId && tabs.size === 1 && tabs.has(autoHomeTabId) ? autoHomeTabId : null;
            openAgentFrom(homeId, loaded);
          });
        }
      }
    }
    function applyPendingOpen() {
      if (!pendingOpenSpec || !authorized) return;
      const spec = pendingOpenSpec;
      if (spec.startsWith("agent:")) {
        const targetId = spec.slice(6);
        const alreadyOpen = [...tabs.values()].some(
          (tab) => tab.kind === "agent" && tab.agentSession?.sessionId === targetId,
        );
        if (!alreadyOpen && !agentInventory.some((s) => s.sessionId === targetId) && !agentInventoryLoaded) {
          return;
        }
      }
      pendingOpenSpec = null;
      if (spec === "desktop") focusOrOpenSession({ kind: "desktop" });
      else if (spec === "new-agent") focusOrOpenSession({ newKind: "agent" });
      else if (spec === "new-terminal") focusOrOpenSession({ newKind: "terminal" });
      else if (spec === "new-desktop") focusOrOpenSession({ newKind: "desktop" });
      else if (spec.startsWith("terminal:")) focusOrOpenSession({ kind: "terminal", sessionId: spec.slice(9) });
      else if (spec.startsWith("agent:")) focusOrOpenSession({ kind: "agent", sessionId: spec.slice(6) });
    }
    // An automatic launch is the page's one terminal opened on arrival; it
    // takes the same path and checks as New terminal.
    async function mutate(action, id, automatic = false, replaceHomeId = null) {
      if (!authorized || pending || uncertain || needsReload || suspended
        || !(action === "stop" ? runtimeControlReady() : runtimeReady())) return;
      const current = epoch;
      pending = true;
      failure = null;
      if (automatic) autoOpen = "opening";
      updateControls();
      announce(action === "launch" ? "Starting a terminal…" : "Closing terminal…");
      try {
        const session = await request(action, id);
        if (current !== epoch || suspended || document.hidden || foregroundCheck) return;
        if (action === "launch") {
          if (tabs.has(session.sessionId)) throw new Error("Unexpected session identity");
          inventory.push(session);
          const tab = add(session, replaceHomeId);
          showSessions(true);
          choose(tab.id);
          void connect(tab);
        } else {
          if (session.sessionId !== id || !["stopped", "exited"].includes(session.state)) throw new Error("Uncertain stop");
          const tab = tabs.get(id);
          const focused = !!tab?.item.contains(document.activeElement);
          if (tab) dispose(tab);
          inventory = inventory.filter((item) => item.sessionId !== id);
          choose(tabs.keys().next().value, focused);
          if (!tabs.size) active = null;
        }
        announce("");
        store();
      } catch (error) {
        if (current !== epoch || suspended) return;
        // Each failure has its status-line text and, for a launch with no
        // tab open, the empty state's text beside Retry. Retry re-lists
        // first, so a terminal that did start is re-attached, not doubled.
        let text;
        let opening;
        if (error.authorization) {
          authorized = false;
          clearReferences();
          clearPresentations();
          account = null;
          text = "Your account or access changed. Refresh sessions before continuing.";
          opening = "Your account or access changed. Sign in with access to this Sandbox, then retry.";
        } else if (error.reload) {
          needsReload = true;
          text = "Reload this page before changing terminals. The change was not retried.";
          opening = "The terminal was not started. Reload this page to open one.";
        } else if (error.limit) {
          text = "This Sandbox has reached its terminal session limit. Close a terminal you no longer need, then try again.";
          opening = "This Sandbox has reached its session limit. Stop a session you no longer need, then retry.";
        } else {
          uncertain = true;
          text = "The terminal change could not be confirmed. Refresh sessions to inspect the result before another change.";
          opening = "The terminal could not be confirmed as started. Retry looks for it before starting another.";
        }
        if (action === "launch" && !tabs.size) {
          announce("");
          failure = { text: opening, retry: !error.reload, rearm: true };
        } else announce(text);
      } finally {
        // An automatic launch ends here, whatever happened to it.
        if (autoOpen === "opening") autoOpen = "off";
        if (current === epoch) {
          pending = false;
          showInventory();
          if (foregroundCheck && !document.hidden) void refresh();
          else if (relist && runtimeReady() && !document.hidden) void refresh();
        }
      }
    }
    newButton.addEventListener("click", () => {
      autoHomeTabId = null;
      if (homeTemplate) addHomeTab(true);
      else void mutate("launch");
    });
    // Rename starts from the terminal menu, F2 or a double-click on the
    // selected tab; focus returns to whichever started it.
    function startRename(returnTo) {
      const tab = tabs.get(active);
      if (renameButton.disabled || !authorized || pending || uncertain || needsReload || suspended || tab?.kind !== "terminal") return;
      renameTarget = { tab, account, epoch };
      renameOpener = tab;
      renameReturn = returnTo;
      renameInput.value = tab.label;
      renameInput.setCustomValidity("");
      renameDialog.showModal();
      renameInput.focus();
      renameInput.select();
    }
    renameButton.addEventListener("click", () => startRename(renameButton));
    refreshButton.addEventListener("click", () => { void refresh(); });
    // Retry re-lists. After a failed launch it also lets the page open its
    // terminal again: one launch per click, and only if none is live by then.
    retryButton?.addEventListener("click", () => {
      if (pending || suspended || !failure) return;
      if (failure.rearm && !tabs.size) autoOpen = "armed";
      retryFocus = true;
      void refresh();
      if (retryButton.hidden && !emptyState.hidden) {
        empty.tabIndex = -1;
        empty.focus({ preventScroll: true });
      }
    });
    existing.addEventListener("change", updateControls);
    existingForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!authorized || pending || uncertain || needsReload || !runtimeReady() || tabs.size >= maxTabs) return;
      const session = inventory.find((item) => item.sessionId === existing.value);
      if (!session) return;
      const tab = add(session);
      choose(tab.id);
      void connect(tab);
      showInventory();
    });
    dialog.querySelector("[data-terminal-cancel-close]").addEventListener("click", () => dialog.close());
    confirm.addEventListener("click", () => {
      const id = closeTarget;
      dialog.close();
      const tab = tabs.get(id);
      if (!tab) return;
      if (!tab.available || ended(tab.state)) {
        announce("This terminal is no longer live. Remove its tab to clear it from this browser.");
        return;
      }
      void mutate("stop", id);
    });
    dialog.addEventListener("close", () => {
      const tab = tabs.get(closeTarget);
      const target = closeReturn;
      closeTarget = null;
      closeReturn = null;
      if (tab && target?.isConnected) target.focus();
    });
    if (desktopCloseDialog) {
      desktopCloseDialog.querySelector("[data-desktop-cancel-close]")?.addEventListener("click", () => desktopCloseDialog.close());
      desktopCloseDialog.querySelector("[data-desktop-detach-close]")?.addEventListener("click", () => {
        desktopCloseDialog.close();
        desktopDismissed = true;
        const tab = tabs.get("desktop");
        if (tab) closeSimpleTab(tab, true);
      });
      desktopCloseDialog.querySelector("[data-desktop-stop-close]")?.addEventListener("click", () => {
        desktopCloseDialog.close();
        desktopDismissed = true;
        document.dispatchEvent(new CustomEvent("codewire:desktop-stop", { detail: { environmentId: environment } }));
        const tab = tabs.get("desktop");
        if (tab) closeSimpleTab(tab, true);
      });
      desktopCloseDialog.addEventListener("close", () => {
        const target = desktopCloseReturn;
        desktopCloseReturn = null;
        if (tabs.has("desktop") && target?.isConnected) target.focus();
      });
    }
    document.addEventListener("codewire:desktop-state", (event) => {
      if (event.detail?.environmentId !== environment || typeof event.detail?.state !== "string") return;
      desktopState = event.detail.state;
      hydrateLiveDesktop();
      refreshHomes();
    }, { signal: mountSignal });
    document.dispatchEvent(new CustomEvent("codewire:desktop-state-request", { detail: { environmentId: environment } }));
    renameInput.addEventListener("input", () => renameInput.setCustomValidity(""));
    renameForm.addEventListener("submit", (event) => {
      event.preventDefault();
      // A press while a session request runs waits; the editor and its name stay.
      if (pending) return;
      const target = renameTarget;
      if (!renameDialog.open || !target || !authorized || pending || uncertain || needsReload || suspended
        || target.account !== account || target.epoch !== epoch || tabs.get(target.tab.id) !== target.tab) {
        invalidateRename();
        return;
      }
      const name = renameInput.value.trim();
      if (!validLabel(name)) {
        renameInput.setCustomValidity("Enter a terminal name of 1–64 characters without control characters.");
        renameInput.reportValidity();
        return;
      }
      label(target.tab, name);
      store();
      clearRename();
      renameDialog.close();
      announce("Terminal renamed in this browser tab.");
    });
    renameDialog.addEventListener("close", () => {
      if (renameDialog.open) return; // A queued older close must not clear a new editor.
      const opener = renameOpener;
      const target = renameReturn;
      clearRename();
      renameOpener = null;
      renameReturn = null;
      if (!renameButton.disabled && opener && tabs.get(opener.id) === opener && target?.isConnected) target.focus();
    });
    tabList.addEventListener("keydown", (event) => {
      const tab = tabs.get(active);
      const focused = event.target instanceof Element && event.target.closest("[role='tab']") === tab?.button;
      if (event.key === "F2" && focused && !event.altKey && !event.ctrlKey && !event.metaKey) {
        if (tab?.kind === "terminal") {
          event.preventDefault();
          startRename(tab.button);
        }
        return;
      }
      // Delete closes the focused tab the way its close button does: a live
      // terminal or running desktop asks first; others close immediately.
      if (event.key === "Delete" && focused && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
        event.preventDefault();
        if (tab.kind === "terminal") {
          if (!tab.close.hidden && !tab.close.disabled) {
            closeReturn = tab.button;
            tab.close.click();
          } else if (!tab.remove.hidden && !tab.remove.disabled) tab.remove.click();
        } else if (tab.kind === "desktop") {
          desktopCloseReturn = tab.button;
          tab.close.click();
        } else if (tab.remove) {
          tab.remove.click();
        }
        return;
      }
      if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
      const ids = [...tabs.keys()];
      if (!ids.length) return;
      event.preventDefault();
      const index = ids.indexOf(active);
      const next = event.key === "Home" ? 0 : event.key === "End" ? ids.length - 1 : (index + (event.key === "ArrowRight" ? 1 : -1) + ids.length) % ids.length;
      choose(ids[next], true);
    });
    // A narrower window or a rotated phone keeps the selected tab in view.
    const strip = tabList.closest("nav");
    if (strip && typeof ResizeObserver === "function") {
      stripObserver = new ResizeObserver(() => { if (tabs.has(active)) reveal(tabs.get(active)); });
      stripObserver.observe(strip);
    }
    window.addEventListener("pagehide", () => {
      suspended = true;
      epoch += 1;
      clearTimeout(revokedRedirectTimer);
      revokedRedirectTimer = null;
      requestController?.abort();
      agentRequestController?.abort();
      pending = false;
      authorized = false;
      invalidateRename();
      showSessions(false);
      tabList.hidden = true;
      for (const tab of terminalTabs()) detach(tab, "Disconnected", true);
      dialog.close();
      desktopCloseDialog?.close();
    }, { signal: mountSignal });
    window.addEventListener("pageshow", (event) => {
      if (!event.persisted) return;
      suspended = false;
      accessRevokedState = false;
      void refresh();
    }, { signal: mountSignal });
    // An identity doubt pauses every terminal and hides output until a full
    // refresh re-reads the account, clearing this page's terminals if it
    // changed or access ended.
    function doubtAccount() {
      if (suspended) return;
      authorized = false;
      invalidateRename();
      showSessions(false);
      foregroundCheck = true;
      for (const tab of terminalTabs()) pauseForIdentity(tab);
      updateControls();
      if (!document.hidden && !pending) void refresh();
    }
    // Returning to the page re-reads the account in the background, as a
    // desktop terminal keeps its windows: the terminals stay connected and on
    // screen, and only a changed account or ended access tears them down.
    async function checkAccount() {
      const current = epoch;
      let data;
      try { data = await request("list"); } catch (error) {
        if (current !== epoch || suspended) return;
        if (error.authorization) doubtAccount();
        else if (error.deleting) { organizationDeleted(); announce(organizationDeleting); }
        return;
      }
      if (current !== epoch || suspended || pending || document.hidden) return;
      let previous;
      try { previous = sessionStorage.getItem(`${storagePrefix}account`); } catch { /* Optional storage. */ }
      if ((account && account !== data.accountId) || (previous && previous !== data.accountId)) {
        doubtAccount();
        return;
      }
      inventory = data.sessions;
      const available = new Map(inventory.map((session) => [session.sessionId, session]));
      for (const tab of terminalTabs()) {
        const session = available.get(tab.id);
        if (!session) {
          if (tab.available) {
            detach(tab, "This terminal is no longer available.", false, "danger");
            announce("A saved terminal is no longer available. Choose an existing terminal or start a new one.");
          }
          tab.available = false;
          continue;
        }
        tab.state = session.state;
        // A reconnect paused while the page was hidden resumes now.
        if (automatic(tab) && !tab.socket && !tab.retryTimer) void connect(tab);
      }
      showInventory();
    }
    function syncVisibilityLatency() {
      if (document.hidden) {
        for (const tab of tabs.values()) {
          clearTimeout(tab.pingTimer);
          tab.pingTimer = null;
          tab.pendingPing = null;
        }
        syncLatency();
        return;
      }
      if (!suspended && authorized) {
        for (const tab of tabs.values()) {
          if (tab.socket && tab.socket.readyState === WebSocket.OPEN && !tab.pingTimer) {
            startLatency(tab, tab.socket);
          }
        }
      }
      syncLatency();
    }
    function foreground() {
      if (disposed || !isWorkspaceActive() || suspended || runtimeSuspended || accessRevokedState || document.hidden) return;
      if (pending) { foregroundCheck = true; return; }
      void checkAccount();
    }
    document.addEventListener("visibilitychange", () => {
      syncVisibilityLatency();
      foreground();
    }, { signal: mountSignal });
    window.addEventListener("focus", foreground, { signal: mountSignal });
    document.addEventListener("codewire:sandbox-resumed", (event) => {
      if (event.detail?.environmentId !== environment || runtimeSuspended) return;
      const tab = tabs.get(active);
      if (tab?.kind === "terminal") tab.presentation?.terminal?.focus();
      else if (tab?.kind === "agent") tab.panel?.querySelector("[data-agent-input]")?.focus();
    }, { signal: mountSignal });
    document.addEventListener("codewire:workspace:focus-session", (event) => {
      if (event.detail?.environmentId !== environment) return;
      focusOrOpenSession(event.detail);
    }, { signal: mountSignal });
    document.addEventListener("codewire:workspace:focus-sandbox", (event) => {
      if (event.detail?.environmentId !== environment) return;
      if (!authorized || pending || suspended || !runtimeReady()) return;
      if (agentChatEnabled) {
        void fetchAgentInventory().then(() => {
          if (!authorized || suspended) return;
          const added = hydrateLiveAgents();
          const desktopAdded = hydrateLiveDesktop();
          if ((added > 0 || desktopAdded) && tabs.size) {
            showSessions(true);
            choose(tabs.has(active) ? active : tabs.keys().next().value);
          }
        });
      } else if (hydrateLiveDesktop() && tabs.size) {
        showSessions(true);
        choose(tabs.has(active) ? active : tabs.keys().next().value);
      }
    }, { signal: mountSignal });
    document.addEventListener("codewire:sandbox-status", (event) => {
      const status = event.detail;
      if (!status || status.environmentId !== environment || typeof status.running !== "boolean"
        || typeof status.available !== "boolean" || typeof status.setupComplete !== "boolean") return;
      const wasReady = runtimeReady();
      runtimeAvailable = status.available;
      runtimeChecking = !status.available && status.checking === true;
      runtimeRunning = status.running;
      runtimeSuspended = status.suspended === true;
      runtimeHibernating = status.hibernating === true;
      runtimeHibernated = status.hibernated === true;
      runtimeStopping = status.stopping === true;
      runtimeStarting = status.starting === true;
      setupSettled = status.setupComplete || status.setupFailed === true;
      const ready = runtimeReady();
      root.dataset.terminalAvailable = String(runtimeAvailable);
      root.dataset.terminalRunning = String(runtimeRunning);
      root.dataset.terminalSuspended = String(runtimeSuspended);
      for (const tab of terminalTabs()) {
        if (tab.revoked || tab.ended) continue;
        // Readiness loss pauses the transport without withdrawing intent. An
        // unknown status leaves an open terminal attached; a tab without a
        // socket says why it waits.
        if (!ready) {
          if (runtimeBlocked() || !tab.socket) detach(tab, readinessMessage(), true, readinessTone());
        } else if (!wasReady && !tab.socket) {
          if (automatic(tab)) connectionText(tab, "Reconnecting…", "warning");
          else connectionText(tab, "Disconnected. Reconnect to resume this terminal.");
        }
      }
      updateControls();
      if (!ready && wasReady) {
        // Drop cached agent capabilities when the Sandbox stops or restarts so
        // pre-restart `attachments: false` never survives across an upgrade.
        agentRequestController?.abort();
        agentInventoryLoaded = false;
        agentSupportById = new Map();
      }
      if (ready && !initialStatusReceived && pending) initialOwed = true;
      if (ready && !initialStatusReceived && !pending && !suspended && !document.hidden) {
        initialStatusReceived = true;
        // Initial restoration must wait until setup stops owning workspace
        // replacement. Explicit Refresh/Stop remain available during setup.
        void refresh();
      } else if (ready && !wasReady && initialStatusReceived) {
        if (agentChatEnabled) void fetchAgentInventory({ retryTransient: true });
        // The Sandbox may have restarted: re-list before re-attaching so ended
        // sessions become unavailable. Readiness itself never launches a
        // shell; a page still waiting to open its first tab re-lists,
        // and that list decides.
        const waiting = terminalTabs().filter((tab) => automatic(tab) && !tab.socket);
        if (!waiting.length && !(autoOpen === "armed" && !tabs.size)) return;
        if (!pending) void refresh();
        else {
          relist = true;
          for (const tab of waiting) scheduleReconnect(tab);
        }
      }
    }, { signal: mountSignal });
    document.addEventListener("submit", (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement) || form.method.toLowerCase() !== "post") return;
      const action = new URL(event.submitter?.getAttribute("formaction") || form.action, location.href);
      if (action?.origin === location.origin && action.pathname === "/settings/_actions/sign-out") {
        epoch += 1;
        authorized = false;
        requestController?.abort();
        agentRequestController?.abort();
        clearReferences();
        clearPresentations();
      }
    }, { capture: true, signal: mountSignal });
    function getActiveSession() {
      const activeTab = tabs.get(active);
      if (!activeTab) return null;
      const sessionId = activeTab.kind === "agent"
        ? activeTab.agentSession?.sessionId || null
        : activeTab.kind === "desktop"
          ? "desktop"
          : activeTab.kind === "terminal"
            ? activeTab.id
            : null;
      return { environmentId: environment, kind: activeTab.kind, sessionId };
    }
    function activateWorkspace(openSpec = null) {
      if (disposed) return;
      if (openSpec) {
        pendingOpenSpec = openSpec;
        if (authorized) applyPendingOpen();
      }
      const activeTab = tabs.get(active);
      if (activeTab) {
        if (activeTab.kind === "terminal") {
          activeTab.presentation?.fitAndResize();
          requestAnimationFrame(() => {
            if (!disposed && !activeTab.disposed && active === activeTab.id && isWorkspaceActive()) {
              activeTab.presentation?.fitAndResize();
            }
          });
        }
        reveal(activeTab);
        const session = getActiveSession();
        if (session) {
          document.dispatchEvent(new CustomEvent("codewire:workspace:active-session", {
            detail: session,
          }));
        }
      }
    }
    function disposeWorkspace(reason = "lru") {
      if (disposed) return;
      disposed = true;
      suspended = true;
      authorized = false;
      epoch += 1;
      disposeController.abort();
      stripObserver?.disconnect();
      stripObserver = null;
      clearTimeout(revokedRedirectTimer);
      revokedRedirectTimer = null;
      requestController?.abort();
      agentRequestController?.abort();
      if (reason === "sign-out" || reason === "auth") clearReferences();
      clearPresentations();
      mountedControllers.delete(root);
    }
    const handle = {
      activate: activateWorkspace,
      dispose: disposeWorkspace,
      getActiveSession,
    };
    mountedControllers.set(root, handle);
    if (!P.organizationId(org) || !P.uuid.test(environment || "") || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug || "") || !csrf) {
      announce("Terminal settings are unavailable. Reload this page.");
      return handle;
    }
    // Until a Sandbox status arrives, the empty state explains the wait.
    announce("");
    updateControls();
    return handle;
  }

  globalThis.CodewireDurableTerminal = { mount };

  if (P && globalThis.CodewireTerminalPresentation) {
    for (const root of document.querySelectorAll("[data-durable-terminal]")) mount(root);
  }
})();
