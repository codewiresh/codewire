(() => {
  "use strict";

  const OSC52_MAX_BYTES = 100 * 1024;
  const OSC52_MAX_BASE64_LENGTH = Math.ceil(OSC52_MAX_BYTES / 3) * 4;
  const OSC52_TARGET_RE = /^[cpsq0-7]{0,8}$/;
  const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
  const MENU_VIEWPORT_MARGIN = 8;

  // A caller may place the copy button and its announcement outside the
  // output's section, as the workspace's terminal menu and status bar do.
  function open(root, styleNonce, { onResize, copyButton: copyControl, copyStatus } = {}) {
    if (onResize !== undefined && typeof onResize !== "function") {
      throw new TypeError("Terminal onResize must be a function");
    }
    if (!globalThis.CodewireTerminalRenderer?.open || !globalThis.FitAddon?.FitAddon
      || !globalThis.WebLinksAddon?.WebLinksAddon) {
      throw new Error("Terminal presentation assets are unavailable");
    }

    const document = root.ownerDocument;
    const view = document.defaultView;
    const section = root.closest("[data-terminal-tab-panel]") || root.closest(".cw-sandbox-terminal");
    const copyButton = copyControl ?? section?.querySelector("[data-terminal-copy]");
    const feedback = copyStatus ?? section?.querySelector("[data-terminal-copy-status]");
    const fontFamily = view.getComputedStyle(root).getPropertyValue("--font-mono").trim() || "monospace";
    const readTerminalTheme = () => {
      const styles = view.getComputedStyle(root);
      const token = (name, fallback) => styles.getPropertyValue(name).trim() || fallback;
      // Leave xterm's default ANSI 16 palette intact so terminal colours remain standard.
      return {
        background: token("--terminal-bg", "#141414"),
        foreground: token("--terminal-fg", "#ede8d9"),
        cursor: token("--terminal-cursor", "#dbd1ad"),
        selectionBackground: token("--terminal-selection", "#423e30"),
      };
    };
    const fit = new globalThis.FitAddon.FitAddon();
    const terminal = globalThis.CodewireTerminalRenderer.open(root, {
      cursorBlink: true,
      fontSize: 13,
      fontFamily,
      fontWeight: 400,
      fontWeightBold: 600,
      macOptionClickForcesSelection: true,
      theme: readTerminalTheme(),
    }, styleNonce, (instance) => {
      instance.loadAddon(fit);
      instance.loadAddon(new globalThis.WebLinksAddon.WebLinksAddon());
    });

    // xterm's default shouldForceSelection ignores Shift+drag on macOS. Allow
    // Shift+drag on every platform (plus Option+drag on macOS) so users can
    // select text even while TUI apps enable mouse tracking (?1000h/?1002h/?1006h).
    const selectionService = terminal._core?._selectionService;
    if (typeof selectionService?.shouldForceSelection === "function") {
      const originalShouldForceSelection = selectionService.shouldForceSelection.bind(selectionService);
      selectionService.shouldForceSelection = (event) => Boolean(event?.shiftKey) || originalShouldForceSelection(event);
    }

    let disposed = false;
    let fontReady = false;
    let fitting = false;
    let pendingFit = null;
    let copyRevision = 0;
    let pasteSequence = 0;
    let pendingPasteFallback = null;

    const mac = /Mac|iPhone|iPad/.test(view.navigator.platform);
    const copyFeedback = (message) => {
      if (!disposed && feedback) feedback.textContent = message;
    };
    const copySelection = async () => {
      if (disposed) return;
      const revision = ++copyRevision;
      const selection = terminal.getSelection();
      if (!selection) {
        const hint = terminal.modes.mouseTrackingMode !== "none"
          ? (mac ? "Hold Shift or Option and drag to select text." : "Hold Shift and drag to select text.")
          : "Select terminal output to copy.";
        copyFeedback(hint);
        return;
      }
      try {
        // Copy only follows the user's explicit button/shortcut action. Never
        // persist terminal output in browser storage.
        await view.navigator.clipboard.writeText(selection);
        if (!disposed && revision === copyRevision) copyFeedback("Selection copied.");
      } catch {
        if (!disposed && revision === copyRevision) {
          copyFeedback("Clipboard access was denied. Use your browser’s Copy command on the selection.");
        }
      }
    };
    const pasteFromClipboard = async () => {
      if (disposed || terminal.options.disableStdin) return;
      const revision = ++copyRevision;
      try {
        const text = await view.navigator.clipboard.readText();
        if (disposed || terminal.options.disableStdin) return;
        if (typeof text === "string" && text.length > 0) terminal.paste(text);
      } catch {
        if (!disposed && revision === copyRevision) {
          copyFeedback("Clipboard access was denied. Use your browser’s Paste command.");
        }
      }
    };
    const copyClick = (event) => {
      event.preventDefault();
      void copySelection();
    };
    if (copyButton) {
      copyButton.disabled = !terminal.hasSelection();
      copyButton.title = mac ? "Copy selection (⌘C)" : "Copy selection (Ctrl+Shift+C)";
      copyButton.setAttribute("aria-keyshortcuts", mac ? "Meta+C" : "Control+Shift+C");
      copyButton.addEventListener("click", copyClick);
    }
    copyFeedback("");
    const selectionSubscription = terminal.onSelectionChange(() => {
      if (copyButton) copyButton.disabled = !terminal.hasSelection();
      // A refit redraws or clears the selection; it is not a new user
      // selection. The copy announcement itself can add a mobile toolbar row
      // and trigger that refit, so it must not retract its own message.
      if (fitting) return;
      copyRevision += 1;
      copyFeedback("");
    });

    const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
    const decodeOsc52Write = (data) => {
      if (typeof data !== "string") return null;
      const separator = data.indexOf(";");
      if (separator === -1) return null;
      const target = data.slice(0, separator);
      const payload = data.slice(separator + 1);
      // Refuse OSC 52 "?" clipboard read queries and malformed/oversized writes:
      // a Sandbox must never be able to read the user's host clipboard.
      if (!OSC52_TARGET_RE.test(target) || payload === "?" || payload.length === 0
        || payload.length > OSC52_MAX_BASE64_LENGTH || !STRICT_BASE64_RE.test(payload)) {
        return null;
      }
      try {
        const binary = view.atob(payload);
        if (binary.length === 0 || binary.length > OSC52_MAX_BYTES || view.btoa(binary) !== payload) {
          return null;
        }
        const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
        return utf8Decoder.decode(bytes);
      } catch {
        return null;
      }
    };
    const osc52Subscription = terminal.parser.registerOscHandler(52, (data) => {
      if (disposed || !root.isConnected || root.closest("[hidden]") || document.visibilityState !== "visible") {
        return true;
      }
      const text = decodeOsc52Write(data);
      if (text === null || !view.navigator?.clipboard?.writeText) return true;
      const revision = ++copyRevision;
      void view.navigator.clipboard.writeText(text).then(() => {
        if (!disposed && revision === copyRevision) copyFeedback("Copied to clipboard.");
      }, () => {
        // Async OSC 52 clipboard writes can be denied without a user gesture; fail quietly.
      });
      return true;
    });

    const onPasteCapture = (event) => {
      if (disposed) return;
      pasteSequence += 1;
      if (pendingPasteFallback !== null) {
        view.clearTimeout(pendingPasteFallback);
        pendingPasteFallback = null;
      }
      const text = event.clipboardData?.getData("text/plain");
      if (typeof text !== "string") return;
      event.preventDefault();
      event.stopImmediatePropagation();
      if (!terminal.options.disableStdin && text.length > 0) {
        terminal.paste(text);
      }
    };
    root.addEventListener("paste", onPasteCapture, true);

    const isCopyShortcut = (event) => event.key.toLowerCase() === "c" && !event.altKey
      && ((event.metaKey && !event.ctrlKey && !event.shiftKey)
        || (event.ctrlKey && event.shiftKey && !event.metaKey));
    const isPasteShortcut = (event) => event.key.toLowerCase() === "v" && !event.altKey
      && ((event.metaKey && !event.ctrlKey && !event.shiftKey)
        || (event.ctrlKey && event.shiftKey && !event.metaKey));

    terminal.attachCustomKeyEventHandler((event) => {
      if (disposed) return true;
      if (isCopyShortcut(event)) {
        if (event.type === "keyup") return true;
        if (event.type === "keydown") void copySelection();
        event.preventDefault();
        return false;
      }
      if (isPasteShortcut(event)) {
        if (event.type === "keyup") return true;
        if (event.type === "keydown" && !terminal.options.disableStdin) {
          // Allow the browser's native paste event (no clipboard-read prompt,
          // handled once in onPasteCapture). If the browser does not emit a
          // native paste event for this shortcut, fall back to clipboard.readText().
          const sequence = pasteSequence;
          if (pendingPasteFallback !== null) view.clearTimeout(pendingPasteFallback);
          pendingPasteFallback = view.setTimeout(() => {
            pendingPasteFallback = null;
            if (!disposed && pasteSequence === sequence) {
              void pasteFromClipboard();
            }
          }, 0);
        }
        return false;
      }
      return true;
    });

    const supportsPopover = () => typeof view.HTMLElement?.prototype?.showPopover === "function";
    let contextMenu = null;
    let contextCopyItem = null;
    let contextPasteItem = null;
    const isContextMenuOpen = () => Boolean(contextMenu
      && (supportsPopover() ? contextMenu.matches(":popover-open") : contextMenu.dataset.popoverOpen === "true"));
    const closeContextMenu = ({ restoreFocus = false } = {}) => {
      if (!contextMenu) return;
      if (isContextMenuOpen()) {
        if (supportsPopover()) contextMenu.hidePopover();
        else delete contextMenu.dataset.popoverOpen;
      }
      if (restoreFocus && !disposed) terminal.focus();
    };
    const ensureContextMenu = () => {
      if (contextMenu && contextMenu.isConnected) return contextMenu;
      const menu = document.createElement("div");
      menu.className = "cw-menu-panel cw-menu-panel--popover";
      menu.setAttribute("role", "menu");
      menu.setAttribute("aria-label", "Terminal clipboard actions");
      menu.setAttribute("tabindex", "-1");
      menu.dataset.terminalContextMenu = "";
      // Use "manual" rather than "auto": on Linux Chromium contextmenu fires on
      // button-2 mousedown, and popover="auto" light-dismisses on the button-2
      // pointerup immediately afterward. Outside pointerdown, Escape, Tab,
      // resize and blur close the menu explicitly below.
      if (supportsPopover()) menu.setAttribute("popover", "manual");

      const createItem = (label, shortcut, action) => {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "cw-menu-item";
        button.setAttribute("role", "menuitem");
        button.dataset.terminalContextAction = action;
        const text = document.createElement("span");
        text.textContent = label;
        const hint = document.createElement("span");
        hint.className = "cw-menu-shortcut";
        hint.setAttribute("aria-hidden", "true");
        hint.textContent = shortcut;
        button.append(text, hint);
        return button;
      };

      contextCopyItem = createItem("Copy", mac ? "⌘C" : "Ctrl+Shift+C", "copy");
      contextPasteItem = createItem("Paste", mac ? "⌘V" : "Ctrl+Shift+V", "paste");
      menu.append(contextCopyItem, contextPasteItem);

      menu.addEventListener("click", (event) => {
        const item = event.target instanceof view.Element
          ? event.target.closest("[data-terminal-context-action]")
          : null;
        if (!(item instanceof view.HTMLButtonElement) || item.disabled) return;
        const action = item.dataset.terminalContextAction;
        closeContextMenu({ restoreFocus: true });
        if (action === "copy") void copySelection();
        else if (action === "paste") void pasteFromClipboard();
      });
      menu.addEventListener("keydown", (event) => {
        if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          closeContextMenu({ restoreFocus: true });
          return;
        }
        if (event.key === "Tab") {
          closeContextMenu();
          return;
        }
        const items = [contextCopyItem, contextPasteItem].filter((item) => item && !item.disabled);
        if (!items.length) return;
        const index = items.indexOf(document.activeElement);
        if (event.key === "ArrowDown") {
          event.preventDefault();
          items[(index + 1 + items.length) % items.length].focus({ preventScroll: true });
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          items[(index - 1 + items.length) % items.length].focus({ preventScroll: true });
        } else if (event.key === "Home") {
          event.preventDefault();
          items[0].focus({ preventScroll: true });
        } else if (event.key === "End") {
          event.preventDefault();
          items[items.length - 1].focus({ preventScroll: true });
        }
      });

      document.body.append(menu);
      contextMenu = menu;
      return menu;
    };
    const openContextMenu = (clientX, clientY) => {
      if (disposed) return;
      const menu = ensureContextMenu();
      contextCopyItem.disabled = !terminal.hasSelection();
      contextPasteItem.disabled = Boolean(terminal.options.disableStdin);
      if (supportsPopover()) {
        if (!menu.matches(":popover-open")) menu.showPopover();
      } else {
        menu.dataset.popoverOpen = "true";
      }
      const rect = menu.getBoundingClientRect();
      const maxLeft = Math.max(MENU_VIEWPORT_MARGIN, view.innerWidth - rect.width - MENU_VIEWPORT_MARGIN);
      const maxTop = Math.max(MENU_VIEWPORT_MARGIN, view.innerHeight - rect.height - MENU_VIEWPORT_MARGIN);
      const left = Math.min(Math.max(clientX, MENU_VIEWPORT_MARGIN), maxLeft);
      const top = Math.min(Math.max(clientY, MENU_VIEWPORT_MARGIN), maxTop);
      menu.style.left = `${Math.round(left)}px`;
      menu.style.top = `${Math.round(top)}px`;
      const firstEnabled = [contextCopyItem, contextPasteItem].find((item) => !item.disabled);
      (firstEnabled ?? menu).focus({ preventScroll: true });
    };
    const onMouseDownCapture = (event) => {
      if (disposed || event.button !== 2) return;
      if (terminal.modes.mouseTrackingMode !== "none") {
        // Keep TUI mouse tracking from consuming right-click or emitting a
        // stray button-2 report before the clipboard menu opens.
        event.stopImmediatePropagation();
      }
    };
    const onContextMenuCapture = (event) => {
      if (disposed) return;
      event.preventDefault();
      event.stopPropagation();
      openContextMenu(event.clientX, event.clientY);
    };
    const onDocumentPointerDown = (event) => {
      if (!isContextMenuOpen() || !contextMenu) return;
      if (event.target instanceof view.Node && contextMenu.contains(event.target)) return;
      closeContextMenu();
    };
    const onDocumentKeyDown = (event) => {
      if (event.key !== "Escape" || !isContextMenuOpen()) return;
      event.preventDefault();
      event.stopPropagation();
      closeContextMenu({ restoreFocus: true });
    };
    const onViewportChange = () => {
      if (isContextMenuOpen()) closeContextMenu();
    };
    root.addEventListener("mousedown", onMouseDownCapture, true);
    root.addEventListener("contextmenu", onContextMenuCapture, true);
    document.addEventListener("pointerdown", onDocumentPointerDown, true);
    document.addEventListener("keydown", onDocumentKeyDown, true);
    view.addEventListener("resize", onViewportChange);
    view.addEventListener("blur", onViewportChange);

    const resizeSubscription = terminal.onResize((size) => {
      if (!disposed && !fitting) onResize?.(size);
    });
    const fitAndResize = () => {
      if (disposed || !fontReady || !root.isConnected) return;
      const bounds = root.getBoundingClientRect();
      if (bounds.width <= 0 || bounds.height <= 0) return;
      fitting = true;
      try {
        fit.fit();
      } finally {
        fitting = false;
      }
      // A caller may need the current size when its transport opens, even when
      // the fit did not change dimensions. Suppress only the duplicate event
      // emitted by xterm during this fit, not subsequent external resizes.
      onResize?.({ cols: terminal.cols, rows: terminal.rows });
    };
    const scheduleFit = () => {
      if (disposed || pendingFit !== null) return;
      pendingFit = view.requestAnimationFrame(() => {
        pendingFit = null;
        fitAndResize();
      });
    };
    const observer = new view.ResizeObserver(scheduleFit);
    observer.observe(root);

    const syncTerminalTheme = () => {
      if (!disposed) terminal.options.theme = readTerminalTheme();
    };
    document.addEventListener("codewire:themechange", syncTerminalTheme);
    const schemeQuery = view.matchMedia?.("(prefers-color-scheme: light)") ?? null;
    schemeQuery?.addEventListener?.("change", syncTerminalTheme);

    // fonts.ready can resolve before xterm first requests its face. Load both
    // shipped weights explicitly, then fit against their settled metrics.
    void Promise.all([
      document.fonts.load(`400 13px ${fontFamily}`),
      document.fonts.load(`600 13px ${fontFamily}`),
    ]).catch(() => {
      if (disposed) return;
      terminal.options.fontFamily = "monospace";
      copyFeedback("The terminal font could not be loaded; using a system monospace font.");
    }).then(() => {
      if (disposed) return;
      fontReady = true;
      scheduleFit();
    });

    const dispose = () => {
      if (disposed) return;
      disposed = true;
      copyRevision += 1;
      if (pendingPasteFallback !== null) {
        view.clearTimeout(pendingPasteFallback);
        pendingPasteFallback = null;
      }
      closeContextMenu();
      contextMenu?.remove();
      contextMenu = null;
      contextCopyItem = null;
      contextPasteItem = null;
      observer.disconnect();
      root.removeEventListener("paste", onPasteCapture, true);
      root.removeEventListener("mousedown", onMouseDownCapture, true);
      root.removeEventListener("contextmenu", onContextMenuCapture, true);
      document.removeEventListener("pointerdown", onDocumentPointerDown, true);
      document.removeEventListener("keydown", onDocumentKeyDown, true);
      view.removeEventListener("resize", onViewportChange);
      view.removeEventListener("blur", onViewportChange);
      document.removeEventListener("codewire:themechange", syncTerminalTheme);
      schemeQuery?.removeEventListener?.("change", syncTerminalTheme);
      if (pendingFit !== null) view.cancelAnimationFrame(pendingFit);
      osc52Subscription.dispose();
      selectionSubscription.dispose();
      resizeSubscription.dispose();
      if (copyButton) {
        copyButton.removeEventListener("click", copyClick);
        copyButton.disabled = true;
      }
      if (feedback) feedback.textContent = "";
      terminal.dispose();
    };

    return { terminal, fit, fitAndResize, dispose, copySelection, pasteFromClipboard };
  }

  globalThis.CodewireTerminalPresentation = Object.freeze({ open });
})();
