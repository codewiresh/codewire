(() => {
  const STRINGS = {
    en: {
      showing: (start, end, total) => `Showing ${start}–${end} of ${total}`,
      empty: "0 results",
      page: (page, total) => `Page ${page} of ${total}`,
    },
    ja: {
      showing: (start, end, total) => `${total}件中 ${start}–${end}件を表示`,
      empty: "0件",
      page: (page, total) => `${page} / ${total} ページ`,
    },
    "zh-CN": {
      showing: (start, end, total) => `显示第 ${start}–${end} 项，共 ${total} 项`,
      empty: "0 项结果",
      page: (page, total) => `第 ${page} / ${total} 页`,
    },
  };

  function strings() {
    const lang = (document.documentElement.lang || "en").trim();
    if (STRINGS[lang]) return STRINGS[lang];
    const base = lang.split("-")[0];
    return STRINGS[base] || STRINGS.en;
  }

  function isEditable(el) {
    if (!el) return false;
    const tag = el.tagName;
    return (
      tag === "INPUT" ||
      tag === "TEXTAREA" ||
      tag === "SELECT" ||
      el.isContentEditable
    );
  }

  const serverTimers = new WeakMap();
  const serverLastSubmitted = new WeakMap();

  function serverSearchContext(target) {
    if (!(target instanceof HTMLInputElement)) return null;
    if (!target.matches("[data-admin-search-input]")) return null;
    const root = target.closest('[data-admin-table="server"]');
    if (!root) return null;
    const form = target.closest("[data-admin-search-form]") || root.querySelector("[data-admin-search-form]");
    if (!(form instanceof HTMLFormElement)) return null;
    return { input: target, form };
  }

  document.addEventListener("input", (event) => {
    const ctx = serverSearchContext(event.target);
    if (!ctx) return;
    const { input, form } = ctx;
    const existing = serverTimers.get(input);
    if (existing !== undefined) {
      window.clearTimeout(existing);
      serverTimers.delete(input);
    }
    const last = serverLastSubmitted.has(input) ? serverLastSubmitted.get(input) : input.defaultValue;
    if (input.value === last) return;
    const timer = window.setTimeout(() => {
      serverTimers.delete(input);
      serverLastSubmitted.set(input, input.value);
      form.requestSubmit();
    }, 260);
    serverTimers.set(input, timer);
  });

  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    const ctx = serverSearchContext(event.target);
    if (!ctx) return;
    const { input, form } = ctx;
    if (input.value) {
      event.preventDefault();
      input.value = "";
      serverLastSubmitted.set(input, "");
      form.requestSubmit();
    } else {
      input.blur();
    }
  });

  function initClientTable(root) {
    const tbody = root.querySelector("tbody[data-admin-rows]");
    if (!tbody) return;

    const allRows = Array.from(tbody.querySelectorAll("tr"));
    const searchForm = root.querySelector("[data-admin-search-form]");
    const searchInput = root.querySelector("[data-admin-search-input]");
    const clearSearch = root.querySelector("[data-admin-search-clear]");
    const filterLinks = Array.from(root.querySelectorAll("[data-admin-filter]"));
    const sortHeaders = Array.from(root.querySelectorAll("th[data-sort-col]"));
    const emptyBox = root.querySelector("[data-admin-empty]");
    const clearAll = root.querySelector("[data-admin-clear-all]");
    const tableWrap = root.querySelector("[data-admin-table-wrap]");
    const footer = root.querySelector("[data-admin-footer]");
    const summaryEl = root.querySelector("[data-admin-summary]");
    const pageStatusEl = root.querySelector("[data-admin-page-status]");
    const prevBtn = root.querySelector("[data-admin-prev]");
    const nextBtn = root.querySelector("[data-admin-next]");

    const defaultSort = root.getAttribute("data-default-sort") || "created";
    const defaultDir = root.getAttribute("data-default-dir") || "desc";
    const defaultPerPage = Math.max(
      1,
      Number.parseInt(root.getAttribute("data-per-page") || "5", 10) || 5,
    );

    function readStateFromUrl() {
      const params = new URLSearchParams(window.location.search);
      const q = (params.get("q") || "").trim();
      const filter = (params.get("filter") || "all").trim() || "all";
      const sort = (params.get("sort") || defaultSort).trim() || defaultSort;
      const dir = params.get("dir") === "asc" || params.get("dir") === "desc"
        ? params.get("dir")
        : defaultDir;
      const page = Math.max(1, Number.parseInt(params.get("page") || "1", 10) || 1);
      const perPage = Math.max(
        1,
        Number.parseInt(params.get("per_page") || String(defaultPerPage), 10) || defaultPerPage,
      );
      return { q, filter, sort, dir, page, perPage };
    }

    function buildUrl(state) {
      const params = new URLSearchParams();
      if (state.q) params.set("q", state.q);
      if (state.filter && state.filter !== "all") params.set("filter", state.filter);
      if (state.sort !== defaultSort || state.dir !== defaultDir) {
        params.set("sort", state.sort);
        params.set("dir", state.dir);
      }
      if (state.page > 1) params.set("page", String(state.page));
      if (state.perPage !== defaultPerPage) params.set("per_page", String(state.perPage));
      const qs = params.toString();
      return qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
    }

    function setIcon(th, iconId) {
      const use = th.querySelector(".cw-sort-icon use");
      if (!use) return;
      const href = use.getAttribute("href") || "";
      const base = href.split("#")[0];
      use.setAttribute("href", `${base}#${iconId}`);
    }

    function rowMatchesFilter(row, filter) {
      if (!filter || filter === "all") return true;
      const tokens = (row.getAttribute("data-filters") || "").split(/\s+/).filter(Boolean);
      return tokens.includes(filter);
    }

    function compareRows(a, b, sortCol, dir, sortType) {
      const attr = `data-sort-${sortCol}`;
      const av = a.getAttribute(attr) ?? "";
      const bv = b.getAttribute(attr) ?? "";
      let cmp = 0;
      if (sortType === "number") {
        cmp = (Number(av) || 0) - (Number(bv) || 0);
      } else {
        cmp = av.toLowerCase().localeCompare(bv.toLowerCase());
      }
      return dir === "desc" ? -cmp : cmp;
    }

    function applyState(state, push) {
      const qLower = state.q.toLowerCase();
      const filtered = allRows.filter((row) => {
        if (!rowMatchesFilter(row, state.filter)) return false;
        if (!qLower) return true;
        const hay = (row.getAttribute("data-search") || row.textContent || "").toLowerCase();
        return hay.includes(qLower);
      });

      const activeTh = sortHeaders.find((th) => th.getAttribute("data-sort-col") === state.sort);
      const sortType = activeTh ? activeTh.getAttribute("data-sort-type") || "string" : "string";
      const sorted = filtered.slice().sort((a, b) =>
        compareRows(a, b, state.sort, state.dir, sortType),
      );

      const totalItems = sorted.length;
      const totalPages = Math.max(1, Math.ceil(totalItems / state.perPage));
      const page = Math.min(Math.max(1, state.page), totalPages);
      const nextState = { ...state, page };

      if (push) {
        const nextUrl = buildUrl(nextState);
        if (nextUrl !== `${window.location.pathname}${window.location.search}`) {
          window.history.pushState(nextState, "", nextUrl);
        }
      }

      const startIdx = (page - 1) * state.perPage;
      const endIdx = Math.min(startIdx + state.perPage, totalItems);
      const visible = new Set(sorted.slice(startIdx, endIdx));

      // Reorder DOM nodes to match sorted order, hiding rows outside the current page.
      for (const row of sorted) {
        row.hidden = !visible.has(row);
        tbody.appendChild(row);
      }
      for (const row of allRows) {
        if (!visible.has(row)) {
          row.hidden = true;
        }
      }

      if (searchInput && document.activeElement !== searchInput) {
        searchInput.value = nextState.q;
      }
      if (clearSearch) {
        clearSearch.hidden = !nextState.q;
        clearSearch.setAttribute("href", buildUrl({ ...nextState, q: "", page: 1 }));
      }

      for (const link of filterLinks) {
        const key = link.getAttribute("data-admin-filter") || "all";
        const active = key === nextState.filter;
        if (active) {
          link.setAttribute("aria-current", "page");
        } else {
          link.removeAttribute("aria-current");
        }
        link.setAttribute("href", buildUrl({ ...nextState, filter: key, page: 1 }));
      }

      for (const th of sortHeaders) {
        const col = th.getAttribute("data-sort-col") || "";
        const initialDir = th.getAttribute("data-sort-initial") || "asc";
        const link = th.querySelector(".cw-sort-link");
        const isActive = col === nextState.sort;
        if (isActive) {
          th.setAttribute("aria-sort", nextState.dir === "asc" ? "ascending" : "descending");
          setIcon(th, nextState.dir === "asc" ? "icon-chevron-up" : "icon-chevron-down");
        } else {
          th.setAttribute("aria-sort", "none");
          setIcon(th, "icon-chevrons-up-down");
        }
        if (link) {
          const nextDir = isActive ? (nextState.dir === "asc" ? "desc" : "asc") : initialDir;
          link.setAttribute("href", buildUrl({ ...nextState, sort: col, dir: nextDir, page: 1 }));
        }
      }

      const loc = strings();
      if (tableWrap) tableWrap.hidden = totalItems === 0;
      if (footer) footer.hidden = totalItems === 0;
      if (emptyBox) emptyBox.hidden = totalItems !== 0;

      if (summaryEl) {
        summaryEl.textContent = totalItems === 0
          ? loc.empty
          : loc.showing(startIdx + 1, endIdx, totalItems);
      }
      if (pageStatusEl) {
        pageStatusEl.textContent = loc.page(page, totalPages);
      }
      if (prevBtn) {
        const hasPrev = page > 1;
        prevBtn.setAttribute("aria-disabled", hasPrev ? "false" : "true");
        if (hasPrev) {
          prevBtn.setAttribute("href", buildUrl({ ...nextState, page: page - 1 }));
        } else {
          prevBtn.removeAttribute("href");
        }
      }
      if (nextBtn) {
        const hasNext = page < totalPages;
        nextBtn.setAttribute("aria-disabled", hasNext ? "false" : "true");
        if (hasNext) {
          nextBtn.setAttribute("href", buildUrl({ ...nextState, page: page + 1 }));
        } else {
          nextBtn.removeAttribute("href");
        }
      }
    }

    if (searchForm && searchInput) {
      searchForm.addEventListener("submit", (event) => {
        event.preventDefault();
        const cur = readStateFromUrl();
        applyState({ ...cur, q: searchInput.value.trim(), page: 1 }, true);
      });
      searchInput.addEventListener("input", () => {
        const cur = readStateFromUrl();
        applyState({ ...cur, q: searchInput.value.trim(), page: 1 }, true);
      });
      searchInput.addEventListener("keydown", (event) => {
        if (event.key === "Escape") {
          if (searchInput.value) {
            event.preventDefault();
            searchInput.value = "";
            const cur = readStateFromUrl();
            applyState({ ...cur, q: "", page: 1 }, true);
          } else {
            searchInput.blur();
          }
        }
      });
    }

    if (clearSearch) {
      clearSearch.addEventListener("click", (event) => {
        event.preventDefault();
        if (searchInput) searchInput.value = "";
        const cur = readStateFromUrl();
        applyState({ ...cur, q: "", page: 1 }, true);
        if (searchInput) searchInput.focus();
      });
    }

    if (clearAll) {
      clearAll.addEventListener("click", (event) => {
        event.preventDefault();
        if (searchInput) searchInput.value = "";
        applyState(
          {
            q: "",
            filter: "all",
            sort: defaultSort,
            dir: defaultDir,
            page: 1,
            perPage: defaultPerPage,
          },
          true,
        );
      });
    }

    for (const link of filterLinks) {
      link.addEventListener("click", (event) => {
        event.preventDefault();
        const key = link.getAttribute("data-admin-filter") || "all";
        const cur = readStateFromUrl();
        applyState({ ...cur, filter: key, page: 1 }, true);
      });
    }

    for (const th of sortHeaders) {
      const link = th.querySelector(".cw-sort-link");
      if (!link) continue;
      link.addEventListener("click", (event) => {
        event.preventDefault();
        const col = th.getAttribute("data-sort-col") || "";
        const initialDir = th.getAttribute("data-sort-initial") || "asc";
        const cur = readStateFromUrl();
        const nextDir = cur.sort === col ? (cur.dir === "asc" ? "desc" : "asc") : initialDir;
        applyState({ ...cur, sort: col, dir: nextDir, page: 1 }, true);
      });
    }

    if (prevBtn) {
      prevBtn.addEventListener("click", (event) => {
        event.preventDefault();
        if (prevBtn.getAttribute("aria-disabled") === "true") return;
        const cur = readStateFromUrl();
        if (cur.page > 1) {
          applyState({ ...cur, page: cur.page - 1 }, true);
        }
      });
    }

    if (nextBtn) {
      nextBtn.addEventListener("click", (event) => {
        event.preventDefault();
        if (nextBtn.getAttribute("aria-disabled") === "true") return;
        const cur = readStateFromUrl();
        applyState({ ...cur, page: cur.page + 1 }, true);
      });
    }

    window.addEventListener("popstate", () => {
      applyState(readStateFromUrl(), false);
    });

    applyState(readStateFromUrl(), false);
  }

  document.addEventListener("keydown", (event) => {
    if (
      event.key !== "/" ||
      event.metaKey ||
      event.ctrlKey ||
      event.altKey ||
      isEditable(document.activeElement)
    ) {
      return;
    }
    const input = document.querySelector("[data-admin-search-input]");
    if (input) {
      event.preventDefault();
      input.focus();
      input.select();
    }
  });

  for (const root of document.querySelectorAll('[data-admin-table="client"]')) {
    initClientTable(root);
  }
})();
