(() => {
  const syncAdminPermission = (select) => {
    if (!(select instanceof HTMLSelectElement)) return;
    const form = select.closest("form");
    const admin = form?.querySelector("[data-api-key-admin-permission]");
    if (!(admin instanceof HTMLInputElement)) return;
    const option = select.selectedOptions[0];
    const canAdmin = option?.dataset.canAdmin;
    if (canAdmin === "false") {
      admin.checked = false;
      admin.disabled = true;
    } else if (canAdmin === "true") {
      admin.disabled = false;
    } else {
      admin.disabled = admin.hasAttribute("data-originally-disabled");
      if (admin.disabled) admin.checked = false;
    }
  };
  document.querySelectorAll("[data-api-key-org-select]").forEach(syncAdminPermission);
  document.addEventListener("change", (event) => {
    if (event.target instanceof HTMLSelectElement && event.target.matches("[data-api-key-org-select]")) {
      syncAdminPermission(event.target);
    }
  });
  document.addEventListener("codewire:discard-edits", (event) => {
    if (!(event.target instanceof Element)) return;
    event.target.querySelectorAll("[data-api-key-org-select]").forEach(syncAdminPermission);
  });

  // A successfully created personal key is only a one-time response. Clear
  // that exact presentation before a document can be retained by BFCache.
  // Ordinary inventories and public invitation/copy values are unaffected.
  window.addEventListener("pagehide", () => {
    document.querySelectorAll("[data-one-time-api-key]").forEach((value) => {
      value.textContent = "Key hidden. Return to API keys to view its metadata.";
      const copy = value.closest("[data-api-key-reveal]")?.querySelector("[data-copy-api-key]");
      if (copy instanceof HTMLButtonElement) copy.disabled = true;
    });
  });
  document.addEventListener("click", async (event) => {
    if (!(event.target instanceof Element)) return;
    const toggleAll = event.target.closest("[data-api-key-permissions-select-all], [data-api-key-permissions-clear-all]");
    if (toggleAll) {
      const selectAll = toggleAll.hasAttribute("data-api-key-permissions-select-all");
      const group = toggleAll.closest("[data-api-key-permissions]");
      group?.querySelectorAll("[data-api-key-permission]").forEach((input) => {
        if (input instanceof HTMLInputElement && !input.disabled) input.checked = selectAll;
      });
      return;
    }
    const button = event.target.closest("[data-copy-api-key], [data-copy-public-value]");
    if (!button) return;
    const target = button.getAttribute("data-copy-target");
    const value = target
      ? document.getElementById(target)?.textContent?.trim()
      : button
          .closest("[data-api-key-reveal]")
          ?.querySelector('[data-secret-kind="api-key"]')
          ?.textContent?.trim();
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      button.textContent = "Copied";
    } catch {
      button.textContent = button.hasAttribute("data-copy-api-key")
        ? "Select and copy the key"
        : "Select and copy";
    }
  });
})();
