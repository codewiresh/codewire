// Keyed in-place DOM morphing for HTMX live fragment refreshes (#7903).
//
// Preserves DOM identity for keyed rows (sandboxes, snapshots, sidebar rail
// items, sessions), keeps open <details> menus and <dialog open> modals from
// snapping shut on background SSE ticks, and never clobbers focused form
// controls. Zero innerHTML/outerHTML/insertAdjacentHTML sinks.
(() => {
  if (typeof window === "undefined" || typeof document === "undefined") return;

  const KEY_ATTRS = [
    "id",
    "data-morph-key",
    "data-environment-id",
    "data-snapshot-id",
    "data-rail-sandbox-id",
    "data-session-id",
  ];

  const MARKER_KEY_ATTRS = [
    "data-rail-new-session",
    "data-rail-more",
    "data-rail-toggle",
    "data-rail-sessions",
    "data-rail-session-count",
    "data-rail-rollup-unread",
  ];

  function nodeKey(node) {
    if (!(node instanceof Element)) return null;
    for (const attr of KEY_ATTRS) {
      const val = node.getAttribute(attr);
      if (val) return `${attr}:${val}`;
    }
    for (const attr of MARKER_KEY_ATTRS) {
      if (node.hasAttribute(attr)) return `marker:${attr}`;
    }
    return null;
  }

  function isFormControl(el) {
    return (
      el instanceof HTMLInputElement ||
      el instanceof HTMLTextAreaElement ||
      el instanceof HTMLSelectElement
    );
  }

  const CLIENT_OWNED_RAIL_ITEM_ATTRS = new Set([
    "data-rail-expanded",
    "data-menu-open",
    "data-attention-hidden",
    "data-rail-status-hidden",
    "data-rail-index",
  ]);

  function isMorphPreserved(el) {
    return (
      el.hasAttribute("data-morph-preserve") ||
      el.hasAttribute("data-rail-sessions") ||
      el.hasAttribute("data-rail-toggle") ||
      el.hasAttribute("data-rail-session-count") ||
      el.hasAttribute("data-rail-rollup-unread")
    );
  }

  function syncAttributes(oldEl, newEl) {
    if (isMorphPreserved(oldEl)) return;
    const isRailItem = oldEl.hasAttribute("data-rail-sandbox-id");
    const isFocusedControl = isFormControl(oldEl) && document.activeElement === oldEl;
    const preserveDetailsOpen =
      oldEl.tagName === "DETAILS" &&
      oldEl.hasAttribute("open") &&
      !newEl.hasAttribute("data-morph-close");
    const preserveDialogOpen = oldEl.tagName === "DIALOG" && oldEl.hasAttribute("open");

    // Remove stale attributes absent on the incoming element.
    for (let i = oldEl.attributes.length - 1; i >= 0; i -= 1) {
      const name = oldEl.attributes[i].name;
      if (newEl.hasAttribute(name)) continue;
      if (isRailItem && CLIENT_OWNED_RAIL_ITEM_ATTRS.has(name)) continue;
      if (name === "open" && (preserveDetailsOpen || preserveDialogOpen)) continue;
      if (isFocusedControl && (name === "value" || name === "checked")) continue;
      oldEl.removeAttribute(name);
    }

    // Add or update attributes whose values changed.
    for (let i = 0; i < newEl.attributes.length; i += 1) {
      const { name, value } = newEl.attributes[i];
      if (isRailItem && CLIENT_OWNED_RAIL_ITEM_ATTRS.has(name)) continue;
      if (isFocusedControl && (name === "value" || name === "checked")) continue;
      if (oldEl.getAttribute(name) !== value) {
        oldEl.setAttribute(name, value);
      }
    }

    // Keep unfocused form control live properties in sync with server state.
    if (isFormControl(oldEl) && !isFocusedControl) {
      if (oldEl instanceof HTMLInputElement && (oldEl.type === "checkbox" || oldEl.type === "radio")) {
        const nextChecked = newEl.hasAttribute("checked");
        if (oldEl.checked !== nextChecked) oldEl.checked = nextChecked;
      } else if ("value" in oldEl && "value" in newEl && oldEl.value !== newEl.value) {
        oldEl.value = newEl.value;
      }
    }
  }

  function morphElement(oldEl, newEl) {
    if (isMorphPreserved(oldEl)) return oldEl;
    if (oldEl.tagName !== newEl.tagName || oldEl.namespaceURI !== newEl.namespaceURI) {
      const imported = document.importNode(newEl, true);
      oldEl.replaceWith(imported);
      return imported;
    }
    syncAttributes(oldEl, newEl);
    morphChildren(oldEl, newEl);
    return oldEl;
  }

  function morphChildren(target, incomingParent) {
    if (target instanceof Element && isMorphPreserved(target)) return;

    // Index existing keyed element children once so moves are O(1).
    const keyedOld = new Map();
    for (let child = target.firstChild; child; child = child.nextSibling) {
      const key = nodeKey(child);
      if (key && !keyedOld.has(key)) keyedOld.set(key, child);
    }

    const incomingNodes = Array.from(incomingParent.childNodes);
    let cursor = target.firstChild;

    for (const inc of incomingNodes) {
      const incKey = nodeKey(inc);
      if (incKey && keyedOld.has(incKey)) {
        const matched = keyedOld.get(incKey);
        keyedOld.delete(incKey);
        if (matched.tagName === inc.tagName && matched.namespaceURI === inc.namespaceURI) {
          if (matched !== cursor) {
            const active = document.activeElement;
            const restoreFocus =
              active instanceof HTMLElement && (active === matched || matched.contains(active));
            const selStart =
              restoreFocus && "selectionStart" in active ? active.selectionStart : null;
            const selEnd =
              restoreFocus && "selectionEnd" in active ? active.selectionEnd : null;
            target.insertBefore(matched, cursor);
            if (restoreFocus && document.activeElement !== active) {
              active.focus({ preventScroll: true });
              if (selStart !== null && selEnd !== null && typeof active.setSelectionRange === "function") {
                try {
                  active.setSelectionRange(selStart, selEnd);
                } catch {
                  // Input types like checkbox/number do not support selection ranges.
                }
              }
            }
          } else {
            cursor = cursor.nextSibling;
          }
          morphElement(matched, inc);
          continue;
        }
      }

      if (cursor && !incKey) {
        if (inc.nodeType === Node.TEXT_NODE || inc.nodeType === Node.COMMENT_NODE) {
          if (!nodeKey(cursor) && cursor.nodeType === inc.nodeType) {
            if (cursor.nodeValue !== inc.nodeValue) cursor.nodeValue = inc.nodeValue;
            cursor = cursor.nextSibling;
            continue;
          }
        } else if (inc.nodeType === Node.ELEMENT_NODE) {
          let scan = cursor;
          let matched = null;
          for (let hops = 0; scan && hops < 4; hops += 1, scan = scan.nextSibling) {
            if (
              !nodeKey(scan) &&
              scan.nodeType === Node.ELEMENT_NODE &&
              scan.tagName === inc.tagName &&
              scan.namespaceURI === inc.namespaceURI &&
              isMorphPreserved(scan) === isMorphPreserved(inc)
            ) {
              matched = scan;
              break;
            }
          }
          if (matched) {
            if (matched === cursor) {
              cursor = cursor.nextSibling;
            } else {
              target.insertBefore(matched, cursor);
            }
            morphElement(matched, inc);
            continue;
          }
        }
      }

      const imported = document.importNode(inc, true);
      target.insertBefore(imported, cursor);
    }

    // Remove leftover unmatched old nodes (never close an open modal <dialog>).
    while (cursor) {
      const next = cursor.nextSibling;
      if (!(cursor instanceof HTMLDialogElement && cursor.open)) {
        cursor.remove();
      }
      cursor = next;
    }
    for (const stale of keyedOld.values()) {
      if (stale.parentNode === target && !(stale instanceof HTMLDialogElement && stale.open)) {
        stale.remove();
      }
    }
  }

  function registerHtmxExtension() {
    if (typeof window.htmx === "undefined" || typeof window.htmx.defineExtension !== "function") {
      return;
    }
    window.htmx.defineExtension("cw-morph", {
      isInlineSwap(swapStyle) {
        return swapStyle === "morph:outerHTML";
      },
      handleSwap(swapStyle, target, fragment) {
        if (swapStyle === "morph:innerHTML") {
          const prevScroll = target instanceof HTMLElement && target.matches("[data-sandbox-rail]") ? target.scrollTop : null;
          morphChildren(target, fragment);
          if (prevScroll !== null) target.scrollTop = prevScroll;
          return [target];
        }
        if (swapStyle === "morph:outerHTML") {
          const incomingEl = fragment.firstElementChild;
          if (!incomingEl) return false;
          const morphed = morphElement(target, incomingEl);
          return [morphed];
        }
        return false;
      },
    });
  }

  window.__codewireMorph = { morphChildren, morphElement };

  if (typeof window.htmx !== "undefined") {
    registerHtmxExtension();
  } else {
    document.addEventListener("DOMContentLoaded", registerHtmxExtension, { once: true });
  }
})();
