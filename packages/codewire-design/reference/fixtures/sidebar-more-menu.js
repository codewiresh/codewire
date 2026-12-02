(() => {
  "use strict";
  const status = document.querySelector("[data-demo-status]");
  const say = (text) => {
    if (!status) return;
    status.textContent = text;
    status.hidden = false;
  };

  const applyState = (id, patch) => {
    for (const item of document.querySelectorAll(`.cw-rail-item[data-sandbox-id="${CSS.escape(id)}"]`)) {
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
        sandboxState: "running",
        sandboxStateLabel: "running",
        sandboxHibernated: "false",
        sandboxSuspended: "false",
        sandboxCanStart: "false",
        sandboxCanStop: "true",
        sandboxCanSuspend: "true",
        sandboxCanResume: "false",
        sandboxCanHibernate: "true",
        sandboxCanDestroy: "true",
        sandboxDeleting: "false",
      },
    },
    resume: {
      message: (name) => `POST /codewire/_actions/sandboxes/resume → Resumed ${name}`,
      tone: "success",
      data: {
        sandboxState: "running",
        sandboxStateLabel: "running",
        sandboxHibernated: "false",
        sandboxSuspended: "false",
        sandboxCanStart: "false",
        sandboxCanStop: "true",
        sandboxCanSuspend: "true",
        sandboxCanResume: "false",
        sandboxCanHibernate: "true",
        sandboxCanDestroy: "true",
        sandboxDeleting: "false",
      },
    },
    suspend: {
      message: (name) => `POST /codewire/_actions/sandboxes/suspend → Suspended ${name}`,
      tone: "",
      data: {
        sandboxState: "running",
        sandboxStateLabel: "suspended",
        sandboxHibernated: "false",
        sandboxSuspended: "true",
        sandboxCanStart: "false",
        sandboxCanStop: "true",
        sandboxCanSuspend: "false",
        sandboxCanResume: "true",
        sandboxCanHibernate: "true",
        sandboxCanDestroy: "true",
        sandboxDeleting: "false",
      },
    },
    hibernate: {
      message: (name) => `POST /codewire/_actions/sandboxes/hibernate → Hibernated ${name}`,
      tone: "",
      data: {
        sandboxState: "stopped",
        sandboxStateLabel: "hibernated",
        sandboxHibernated: "true",
        sandboxSuspended: "false",
        sandboxCanStart: "true",
        sandboxCanStop: "false",
        sandboxCanSuspend: "false",
        sandboxCanResume: "false",
        sandboxCanHibernate: "false",
        sandboxCanDestroy: "true",
        sandboxDeleting: "false",
      },
    },
    stop: {
      message: (name) => `POST /codewire/_actions/sandboxes/stop → Stopped ${name}`,
      tone: "",
      data: {
        sandboxState: "stopped",
        sandboxStateLabel: "stopped",
        sandboxHibernated: "false",
        sandboxSuspended: "false",
        sandboxCanStart: "true",
        sandboxCanStop: "false",
        sandboxCanSuspend: "false",
        sandboxCanResume: "false",
        sandboxCanHibernate: "false",
        sandboxCanDestroy: "true",
        sandboxDeleting: "false",
      },
    },
    delete: {
      message: (name) => `POST /codewire/_actions/sandboxes/delete → Deleting ${name}…`,
      tone: "warning",
      data: {
        sandboxState: "destroying",
        sandboxStateLabel: "deleting…",
        sandboxHibernated: "false",
        sandboxSuspended: "false",
        sandboxCanStart: "false",
        sandboxCanStop: "false",
        sandboxCanSuspend: "false",
        sandboxCanResume: "false",
        sandboxCanHibernate: "false",
        sandboxCanDestroy: "false",
        sandboxDeleting: "true",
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
