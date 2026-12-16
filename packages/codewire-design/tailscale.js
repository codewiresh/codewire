(() => {
  // Click-to-copy buttons with inline copy icon -> check feedback (#5741).
  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-ts-copy]");
    if (!button) return;
    const text = button.dataset.tsCopy || "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      button.dataset.copied = "true";
      const use = button.querySelector("use");
      const originalHref = use?.getAttribute("href") || "";
      if (use && originalHref.includes("#icon-copy")) {
        use.setAttribute("href", originalHref.replace("#icon-copy", "#icon-check"));
      }
      window.setTimeout(() => {
        delete button.dataset.copied;
        if (use && originalHref) use.setAttribute("href", originalHref);
      }, 1500);
    } catch {
      // Clipboard unavailable (non-secure context); leave untouched.
    }
  });

  // Safe-triangle hover intent for the Workspace header Tailscale icon card.
  function pointInTriangle(px, py, ax, ay, bx, by, cx, cy) {
    const v0x = cx - ax;
    const v0y = cy - ay;
    const v1x = bx - ax;
    const v1y = by - ay;
    const v2x = px - ax;
    const v2y = py - ay;
    const dot00 = v0x * v0x + v0y * v0y;
    const dot01 = v0x * v1x + v0y * v1y;
    const dot02 = v0x * v2x + v0y * v2y;
    const dot11 = v1x * v1x + v1y * v1y;
    const dot12 = v1x * v2x + v1y * v2y;
    const denom = dot00 * dot11 - dot01 * dot01;
    if (denom === 0) return false;
    const inv = 1 / denom;
    const u = (dot11 * dot02 - dot01 * dot12) * inv;
    const v = (dot00 * dot12 - dot01 * dot02) * inv;
    return u >= 0 && v >= 0 && u + v <= 1;
  }

  function wireWorkspaceHover(root) {
    if (!root || root.dataset.tsHoverWired === "true") return;
    const trigger = root.querySelector("[data-ts-hover-trigger]");
    const card = root.querySelector("[data-ts-hover-card]");
    if (!trigger || !card) return;
    root.dataset.tsHoverWired = "true";

    let open = false;
    let pinned = false;
    let closeTimer = 0;
    let lastAnchor = null;

    const show = (pin = false) => {
      window.clearTimeout(closeTimer);
      if (pin) pinned = true;
      if (open) return;
      open = true;
      card.hidden = false;
      trigger.setAttribute("aria-expanded", "true");
    };

    const hide = () => {
      window.clearTimeout(closeTimer);
      pinned = false;
      if (!open) return;
      open = false;
      card.hidden = true;
      trigger.setAttribute("aria-expanded", "false");
    };

    const inSafeZone = (x, y) => {
      const tr = trigger.getBoundingClientRect();
      const cr = card.getBoundingClientRect();
      const inTrigger = x >= tr.left - 4 && x <= tr.right + 4 && y >= tr.top - 4 && y <= tr.bottom + 4;
      const inCard = x >= cr.left - 6 && x <= cr.right + 6 && y >= cr.top - 6 && y <= cr.bottom + 6;
      if (inTrigger || inCard) return true;
      if (!lastAnchor) return false;
      // Safe triangle from last pointer position on trigger to card's top-left and top-right corners.
      return pointInTriangle(x, y, lastAnchor.x, lastAnchor.y, cr.left - 12, cr.top - 2, cr.right + 12, cr.top - 2);
    };

    trigger.addEventListener("mouseenter", (event) => {
      lastAnchor = { x: event.clientX, y: event.clientY };
      show(false);
    });
    trigger.addEventListener("mousemove", (event) => {
      lastAnchor = { x: event.clientX, y: event.clientY };
    });
    trigger.addEventListener("click", () => {
      if (open && pinned) hide();
      else show(true);
    });
    trigger.addEventListener("focus", () => show(false));
    card.addEventListener("mouseenter", () => window.clearTimeout(closeTimer));

    document.addEventListener("mousemove", (event) => {
      if (!open || pinned) return;
      if (inSafeZone(event.clientX, event.clientY)) {
        window.clearTimeout(closeTimer);
        return;
      }
      window.clearTimeout(closeTimer);
      closeTimer = window.setTimeout(hide, 140);
    });
    document.addEventListener("keydown", (event) => {
      if (open && event.key === "Escape") {
        hide();
        trigger.focus();
      }
    });
    document.addEventListener("click", (event) => {
      if (open && !root.contains(event.target)) hide();
    });
  }

  // "Manage in Edit Sandbox ->" opens the Edit Sandbox dialog straight to Tailscale.
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-open-edit-tailscale]");
    if (!button) return;
    const dialog = document.getElementById("sandbox-ports");
    const content = document.getElementById("sandbox-settings-content");
    if (content) content.dataset.workspaceInitialDetail = "tailscale";
    const card = button.closest("[data-ts-hover-card]");
    if (card) card.hidden = true;
    const openBtn = document.querySelector('[data-dialog-open="sandbox-ports"]:not([data-open-workspace-detail])');
    if (openBtn) openBtn.click();
    else if (dialog && typeof dialog.showModal === "function") dialog.showModal();
  });

  // Organization -> Tailscale Add connection form interactivity.
  function wireCreateConnectionForm(form) {
    if (!form || form.dataset.tsCreateWired === "true") return;
    form.dataset.tsCreateWired = "true";
    const controlField = form.querySelector("[data-ts-control-url-field]");
    const controlInput = form.querySelector('[name="control_url"]');
    const oidcFields = form.querySelector("[data-ts-oidc-fields]");
    const clientIdInput = form.querySelector('[name="client_id"]');
    const tagInput = form.querySelector('[name="tag"]');
    const audienceInput = form.querySelector('[name="audience"]');

    const sync = () => {
      const provider = form.querySelector('[name="provider"]:checked')?.value || "tailscale";
      const authMode = form.querySelector('[name="auth_mode"]:checked')?.value || "oidc_wif";
      const isHeadscale = provider === "headscale";
      const isOidc = authMode === "oidc_wif";
      if (controlField) controlField.hidden = !isHeadscale;
      if (controlInput) controlInput.required = isHeadscale;
      if (oidcFields) oidcFields.hidden = !isOidc;
      if (clientIdInput) clientIdInput.required = isOidc;
      if (tagInput) tagInput.required = isOidc;
      if (audienceInput) {
        const cid = (clientIdInput?.value || "").trim() || "<client_id>";
        const base = isHeadscale
          ? ((controlInput?.value || "").trim().replace(/\/+$/, "") || "https://headscale.example.com")
          : "https://api.tailscale.com";
        audienceInput.placeholder = `${base}/${cid}`;
      }
    };
    form.addEventListener("change", sync);
    form.addEventListener("input", sync);
    sync();
  }

  // Create Sandbox Tailscale options + locked policy compatibility warning.
  function wireSandboxTailscaleOptions(root) {
    const form = root.closest("form");
    if (!form || root.dataset.tsOptionsWired === "true") return;
    root.dataset.tsOptionsWired = "true";
    const interactiveFields = root.querySelector("[data-ts-interactive-fields]");
    const lockedWarning = root.querySelector("[data-ts-locked-warning]");
    const sync = () => {
      const selection = form.querySelector('[name="tailscale_selection"]:checked')?.value || "";
      const policy = form.querySelector('[name="network_policy"]:checked')?.value || "";
      if (interactiveFields) interactiveFields.hidden = selection !== "interactive";
      if (lockedWarning) lockedWarning.hidden = !(selection !== "" && policy === "locked");
    };
    form.addEventListener("change", sync);
    sync();
  }

  // Live SSE updates (zero polling): refresh Workspace header Tailscale indicator
  // when Postgres notifies environment_changes via /_events/live.
  document.body.addEventListener("codewire:live:sandbox", async (event) => {
    const slot = document.querySelector(".cw-workspace:not([hidden]) [data-workspace-tailscale-slot]")
      || document.querySelector("[data-workspace-tailscale-slot]");
    if (!slot) return;
    const envId = slot.dataset.environmentId;
    const url = slot.dataset.refreshUrl;
    if (!envId || !url) return;
    const changed = event.detail?.environment_id || event.detail?.id;
    if (changed && changed !== envId) return;
    try {
      const res = await fetch(url, { headers: { "HX-Request": "true" } });
      if (!res.ok) return;
      const parsed = new DOMParser().parseFromString(await res.text(), "text/html");
      const next = parsed.querySelector("[data-workspace-tailscale]");
      if (next) {
        slot.replaceChildren(document.importNode(next, true));
        slot.querySelectorAll("[data-workspace-tailscale]").forEach(wireWorkspaceHover);
      } else {
        slot.replaceChildren();
      }
    } catch {
      // Transient SSE refresh failure; next event will refresh.
    }
  });

  const wireAll = () => {
    document.querySelectorAll("[data-workspace-tailscale]").forEach(wireWorkspaceHover);
    document.querySelectorAll("[data-ts-create-form]").forEach(wireCreateConnectionForm);
    document.querySelectorAll("[data-sandbox-tailscale-options]").forEach(wireSandboxTailscaleOptions);
  };
  document.addEventListener("htmx:afterSwap", wireAll);
  document.addEventListener("codewire:drawer-replaced", wireAll);
  document.addEventListener("codewire:sandbox-choices-loaded", wireAll);
  wireAll();
})();
