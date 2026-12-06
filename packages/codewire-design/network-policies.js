// Network policies list live updates (#5114, #4762). Subscribes to the shared
// SSE stream for organization network-policy and Sandbox usage changes, then
// re-fetches the list fragment through its own route, which re-authorizes.
(() => {
  const root = () => document.querySelector("[data-network-policies-list]");

  const anyOpen = (region) => {
    if (region.querySelector("details[open], dialog[open]")) return true;
    try {
      return Boolean(region.querySelector("[popover]:popover-open"));
    } catch {
      return false;
    }
  };

  let inFlight = false;
  let owed = false;

  const refresh = async () => {
    const region = root();
    if (!region) return;
    if (anyOpen(region)) {
      owed = true;
      return;
    }
    if (inFlight) {
      owed = true;
      return;
    }
    const rawUrl = region.dataset.refreshUrl;
    if (!rawUrl) return;
    let url;
    try {
      url = new URL(rawUrl, window.location.origin);
    } catch {
      return;
    }
    if (url.origin !== window.location.origin) return;

    inFlight = true;
    owed = false;
    try {
      const response = await fetch(url.toString(), {
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "text/html" },
      });
      if (!response.ok) return;
      const contentType = (response.headers.get("content-type") || "").toLowerCase();
      if (!contentType.includes("text/html")) return;
      const html = await response.text();
      const doc = new DOMParser().parseFromString(html, "text/html");
      const next = doc.querySelector("[data-network-policies-list]");
      const current = root();
      if (!next || !current || next.querySelector("script")) return;
      if (next.dataset.organizationId !== current.dataset.organizationId) return;
      if (anyOpen(current)) {
        owed = true;
        return;
      }
      current.replaceChildren(...next.childNodes);
    } catch {
      // The next live event or resync tries again.
    } finally {
      inFlight = false;
      const current = root();
      if (owed && current && !anyOpen(current)) {
        void refresh();
      }
    }
  };

  const settle = () => {
    const current = root();
    if (owed && current && !anyOpen(current)) {
      void refresh();
    }
  };

  const onOrgEvent = (event) => {
    const current = root();
    if (!current) return;
    const { organization } = event.detail || {};
    if (organization && organization === current.dataset.organizationId) {
      void refresh();
    }
  };

  const start = () => {
    if (!root()) return;
    document.body.addEventListener("codewire:live:network_policy", onOrgEvent);
    document.body.addEventListener("codewire:live:sandbox", onOrgEvent);
    document.body.addEventListener("codewire:live:resync", () => {
      void refresh();
    });
    document.addEventListener("toggle", (event) => {
      const target = event.target;
      if (target instanceof HTMLDetailsElement && !target.open) settle();
      else if (target instanceof Element && target.hasAttribute("popover") && event.newState === "closed") settle();
    }, true);
    document.addEventListener("close", (event) => {
      if (event.target instanceof HTMLDialogElement) settle();
    }, true);
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
