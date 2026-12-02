(() => {
  "use strict";
  const status = document.querySelector("[data-demo-status]");
  const say = (text) => {
    if (!status) return;
    status.textContent = text;
    status.hidden = false;
  };

  const applyState = (id, patch) => {
    for (const item of document.querySelectorAll(`.cw-rail-item[data-rail-sandbox-id="${CSS.escape(id)}"]`)) {
      for (const [key, value] of Object.entries(patch.data)) {
        item.dataset[key] = value;
      }
      const dot = item.querySelector(".cw-rail-dot");
      if (dot) {
        if (patch.tone) dot.dataset.tone = patch.tone;
        else delete dot.dataset.tone;
      }
    }
  };

  const TRANSITIONS = {
    start: {
      message: (name) => `POST /codewire/_actions/sandboxes/start → Started ${name}`,
      tone: "success",
      data: {
        railSandboxState: "running",
        railSandboxStateLabel: "running",
        railSandboxHibernated: "false",
        railSandboxSuspended: "false",
        railSandboxCanStart: "false",
        railSandboxCanStop: "true",
        railSandboxCanSuspend: "true",
        railSandboxCanResume: "false",
        railSandboxCanHibernate: "true",
        railSandboxCanDestroy: "true",
        railSandboxDeleting: "false",
      },
    },
    resume: {
      message: (name) => `POST /codewire/_actions/sandboxes/resume → Resumed ${name}`,
      tone: "success",
      data: {
        railSandboxState: "running",
        railSandboxStateLabel: "running",
        railSandboxHibernated: "false",
        railSandboxSuspended: "false",
        railSandboxCanStart: "false",
        railSandboxCanStop: "true",
        railSandboxCanSuspend: "true",
        railSandboxCanResume: "false",
        railSandboxCanHibernate: "true",
        railSandboxCanDestroy: "true",
        railSandboxDeleting: "false",
      },
    },
    suspend: {
      message: (name) => `POST /codewire/_actions/sandboxes/suspend → Suspended ${name}`,
      tone: "",
      data: {
        railSandboxState: "running",
        railSandboxStateLabel: "suspended",
        railSandboxHibernated: "false",
        railSandboxSuspended: "true",
        railSandboxCanStart: "false",
        railSandboxCanStop: "true",
        railSandboxCanSuspend: "false",
        railSandboxCanResume: "true",
        railSandboxCanHibernate: "true",
        railSandboxCanDestroy: "true",
        railSandboxDeleting: "false",
      },
    },
    hibernate: {
      message: (name) => `POST /codewire/_actions/sandboxes/hibernate → Hibernated ${name}`,
      tone: "",
      data: {
        railSandboxState: "stopped",
        railSandboxStateLabel: "hibernated",
        railSandboxHibernated: "true",
        railSandboxSuspended: "false",
        railSandboxCanStart: "true",
        railSandboxCanStop: "false",
        railSandboxCanSuspend: "false",
        railSandboxCanResume: "false",
        railSandboxCanHibernate: "false",
        railSandboxCanDestroy: "true",
        railSandboxDeleting: "false",
      },
    },
    stop: {
      message: (name) => `POST /codewire/_actions/sandboxes/stop → Stopped ${name}`,
      tone: "",
      data: {
        railSandboxState: "stopped",
        railSandboxStateLabel: "stopped",
        railSandboxHibernated: "false",
        railSandboxSuspended: "false",
        railSandboxCanStart: "true",
        railSandboxCanStop: "false",
        railSandboxCanSuspend: "false",
        railSandboxCanResume: "false",
        railSandboxCanHibernate: "false",
        railSandboxCanDestroy: "true",
        railSandboxDeleting: "false",
      },
    },
    delete: {
      message: (name) => `POST /codewire/_actions/sandboxes/delete → Deleting ${name}…`,
      tone: "warning",
      data: {
        railSandboxState: "destroying",
        railSandboxStateLabel: "deleting…",
        railSandboxHibernated: "false",
        railSandboxSuspended: "false",
        railSandboxCanStart: "false",
        railSandboxCanStop: "false",
        railSandboxCanSuspend: "false",
        railSandboxCanResume: "false",
        railSandboxCanHibernate: "false",
        railSandboxCanDestroy: "false",
        railSandboxDeleting: "true",
      },
    },
  };

  document.addEventListener("codewire:rail-action", (event) => {
    event.preventDefault();
    const { id, name, action } = event.detail || {};
    const transition = TRANSITIONS[action];
    if (!transition || !id) return;
    applyState(id, transition);
    say(transition.message(name));
  });

  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target.closest("[data-demo-theme]") : null;
    if (!(target instanceof HTMLButtonElement)) return;
    const theme = target.dataset.demoTheme;
    if (theme === "dark" || theme === "light") {
      document.documentElement.dataset.theme = theme;
      try { window.localStorage.setItem("codewire.theme.v1", theme); } catch { /* ignore */ }
    }
  });
})();
