let sandboxGithubConnected = new URLSearchParams(location.search).get("github") !== "disconnected";

function repositoryDisplayName(source) {
  return source.replace(/^(?:https?|git|ssh):\/\//, "").replace(/^(?:git@)?github\.com[/:]/, "").replace(/\.git$/, "");
}

function pastedRepository(source) {
  if (/[\\?#\s]/.test(source)) return null;
  if (/^[a-z0-9_.-]+@(?:[a-z0-9.-]+|\[[a-f0-9:]+\]):[a-z0-9_.~/-]+$/i.test(source)) {
    return [source, "", ""];
  }
  const parts = /^(https?|ssh|git):\/\/([^/]+)\/(.+)$/.exec(source);
  if (!parts || parts[2].includes("%") || parts[3].endsWith("/")) return null;
  const url = URL.parse(source);
  if (!url?.hostname || url.password || (url.username && url.protocol !== "ssh:")) return null;
  return [source, "", ""];
}

function mountSandboxRepositories(panel) {
  const githubBrowser = panel.querySelector("[data-github-browser]");
  const handle = `@${githubBrowser.dataset.githubAccount}`;
  const githubRepositories = [...githubBrowser.querySelectorAll("[data-select-github-repository]")].map(
    ({ dataset, disabled }) => ({
      label: dataset.repositoryName,
      values: [dataset.repositoryUrl, dataset.repositoryBranch, ""],
      disabled,
    }),
  );
  const limit = Number(panel.querySelector("[data-repository-rows]").dataset.repositoryLimit);
  const initial = rowFields(panel, "[data-repository-row]").filter(([url]) => !!url);
  const heading = panel.querySelector("h3");
  panel.replaceChildren(document.getElementById("sandbox-repository-picker-template").content.cloneNode(true));
  panel.querySelector(".cw-sandbox-repository-actions").prepend(heading);

  const dialog = () => panel.closest("dialog");
  const add = panel.querySelector("[data-open-repository-picker]");
  const options = panel.querySelector("[data-repository-options]");
  const search = options.querySelector("[data-repository-search]");
  const results = options.querySelector("[data-repository-results]");
  const addUrl = options.querySelector("[data-add-pasted-repository]");
  const feedback = options.querySelector("[data-repository-picker-status]");
  const connect = options.querySelector("[data-connect-sandbox-github]");
  const footer = options.querySelector("[data-sandbox-github-footer]");
  const account = options.querySelector("[data-sandbox-github-account-button]");
  const access = options.querySelector("[data-sandbox-github-access]");
  const refresh = options.querySelector("[data-sandbox-github-refresh]");
  const list = panel.querySelector("[data-selected-repositories]");
  const empty = panel.querySelector("[data-repository-empty]");
  let repositories = initial;
  let awaitingGithubReturn = false;
  let extraOrgLoaded = false;

  function alreadyAdded(source) {
    const normalize = (url) => url.replace(/\/$/, "").replace(/\.git$/, "");
    return repositories.some(([url]) => normalize(url) === normalize(source));
  }

  function renderList() {
    const rows = repositories.map(([source], index) => {
      const row = document.getElementById("sandbox-selected-repository-row").content.firstElementChild.cloneNode(true);
      const name = repositoryDisplayName(source);
      row.querySelector("span").textContent = name;
      const remove = row.querySelector("button");
      remove.setAttribute("aria-label", `Remove ${name}`);
      remove.addEventListener("click", () => {
        resizeSandboxModal(dialog(), () => {
          repositories = repositories.filter((_, position) => position !== index);
          renderList();
          renderOptions();
          add.focus();
        });
      });
      return row;
    });
    list.replaceChildren(...rows);
    list.hidden = !rows.length;
    empty.hidden = !!rows.length;
  }

  function setFeedback(message) {
    feedback.textContent = message;
    feedback.hidden = !message;
  }

  function renderOptions() {
    const query = search.value.trim();
    const isUrl = /^(?:[a-z][a-z0-9+.-]*:|[^/\s]+@[^/\s]+:)/i.test(query);
    const pasted = isUrl && pastedRepository(query);
    const full = repositories.length >= limit;
    addUrl.hidden = !pasted;
    addUrl.disabled = !!pasted && (alreadyAdded(pasted[0]) || full);
    connect.hidden = sandboxGithubConnected || isUrl;
    footer.hidden = !sandboxGithubConnected || isUrl;
    account.textContent = `Connected as ${handle}`;
    const matches = sandboxGithubConnected && !isUrl
      ? githubRepositories.filter(({ label }) => label.toLowerCase().includes(query.toLowerCase()))
      : [];
    const items = matches.map(({ label, values, disabled }) => {
      const row = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "cw-row-button";
      button.textContent = label;
      button.disabled = disabled || alreadyAdded(values[0]) || full;
      button.addEventListener("click", () => addRepository(values));
      row.append(button);
      return row;
    });
    results.replaceChildren(...items);
    results.hidden = !items.length;
    if (full) setFeedback("This Sandbox has reached its repository limit.");
    else if (pasted && addUrl.disabled) setFeedback("This repository is already added.");
    else if (isUrl && !pasted) setFeedback("Enter an HTTP(S), SSH, or git:// repository URL.");
    else if (!isUrl && !sandboxGithubConnected) setFeedback("Connect GitHub to browse repositories, or paste a Git URL.");
    else if (!isUrl && !items.length) setFeedback("No matching GitHub repositories. Missing an organization? Use Configure GitHub access, or paste a Git URL.");
    else if (awaitingGithubReturn) setFeedback("After updating organizations or repositories on GitHub, click Refresh to reload the list.");
    else setFeedback("");
  }

  options.addEventListener("beforetoggle", ({ newState }) => {
    const opening = newState === "open";
    add.setAttribute("aria-expanded", String(opening));
    if (opening) renderOptions();
    else search.value = "";
  });

  function addRepository(values) {
    if (!values || alreadyAdded(values[0]) || repositories.length >= limit) return;
    resizeSandboxModal(dialog(), () => {
      repositories = [...repositories, values];
      renderList();
      options.hidePopover();
      add.focus({ preventScroll: true });
    });
  }

  search.addEventListener("input", renderOptions);
  search.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    const pasted = pastedRepository(search.value.trim());
    if (pasted) addRepository(pasted);
    else results.querySelector("button:not(:disabled)")?.click();
  });
  addUrl.addEventListener("click", () => addRepository(pastedRepository(search.value.trim())));
  connect.addEventListener("click", () => {
    sandboxGithubConnected = true;
    renderOptions();
    search.focus({ preventScroll: true });
  });
  account.addEventListener("click", () => {
    document.getElementById("sandbox-github-account").textContent = handle;
    document.getElementById("sandbox-github-connection").showModal();
  });
  function refreshGithubRepositories() {
    if (!sandboxGithubConnected) return;
    awaitingGithubReturn = false;
    if (!extraOrgLoaded) {
      extraOrgLoaded = true;
      githubRepositories.push(
        { label: "acme-org/platform", values: ["https://github.com/acme-org/platform.git", "main", ""], disabled: false },
        { label: "acme-org/mobile-app", values: ["https://github.com/acme-org/mobile-app.git", "main", ""], disabled: false },
      );
    }
    renderOptions();
    setFeedback("GitHub repositories refreshed (new org acme-org loaded).");
  }
  access.addEventListener("click", (event) => {
    // Preview-only: prevent 404 on the synthetic fixture app slug and demonstrate the return/refresh flow.
    event.preventDefault();
    awaitingGithubReturn = true;
    renderOptions();
  });
  refresh.addEventListener("click", refreshGithubRepositories);
  const connectionDialog = document.getElementById("sandbox-github-connection");
  connectionDialog.querySelector("[data-sandbox-github-dialog-access]")?.addEventListener("click", (event) => {
    event.preventDefault();
    awaitingGithubReturn = true;
  });
  connectionDialog.querySelector("[data-sandbox-github-dialog-refresh]")?.addEventListener("click", () => {
    connectionDialog.close();
    refreshGithubRepositories();
  });
  window.addEventListener("focus", () => {
    if (awaitingGithubReturn && options.matches(":popover-open")) refreshGithubRepositories();
  });
  renderList();

  return {
    initial,
    read: () => repositories,
    load(values) {
      repositories = values;
      options.hidePopover();
      search.value = "";
      renderList();
    },
  };
}
