// A Sandbox's Audit log page (#6189). The server writes times in UTC; this
// shows them, and the day headings, in the viewer's own time zone, as `cw
// audit` uses the local one. A change to a filter applies at once. When the
// live stream says this Sandbox has a new event, or resyncs, the page reads
// itself again through its own route, which re-authorizes, and says how many
// events are new.
(() => {
  const root = () => document.querySelector("[data-audit]");
  const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const longDay = new Intl.DateTimeFormat(undefined, { weekday: "long", day: "numeric", month: "long" });
  const dayKey = (date) => `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;

  const heading = (date, now) => {
    const yesterday = new Date(now);
    yesterday.setDate(now.getDate() - 1);
    if (dayKey(date) === dayKey(now)) return "Today";
    if (dayKey(date) === dayKey(yesterday)) return "Yesterday";
    return longDay.format(date);
  };

  // Every time in local time, and the events regrouped under local days,
  // still newest first.
  const localize = (region) => {
    region.querySelectorAll("time[datetime]").forEach((time) => {
      const date = new Date(time.getAttribute("datetime"));
      if (!Number.isNaN(date.getTime())) time.textContent = clock.format(date);
    });
    const sections = [...region.querySelectorAll("[data-audit-day]")];
    if (!sections.length) return;
    const rows = sections.flatMap((section) => [...section.querySelectorAll(".cw-audit-event")]);
    const template = sections[0];
    const now = new Date();
    const groups = [];
    for (const row of rows) {
      const date = new Date(row.querySelector(":scope > time")?.getAttribute("datetime") ?? "");
      const key = Number.isNaN(date.getTime()) ? "unknown" : dayKey(date);
      if (groups.at(-1)?.key !== key) groups.push({ key, date, rows: [] });
      groups.at(-1).rows.push(row);
    }
    const built = groups.map((group, index) => {
      const section = template.cloneNode(false);
      const title = template.querySelector("h2").cloneNode(false);
      const list = template.querySelector(".cw-audit-list").cloneNode(false);
      title.id = `audit-day-local-${index}`;
      title.textContent = Number.isNaN(group.date.getTime()) ? template.querySelector("h2").textContent : heading(group.date, now);
      section.setAttribute("aria-labelledby", title.id);
      section.dataset.auditDay = group.key;
      list.append(...group.rows);
      section.append(title, list);
      return section;
    });
    sections[0].before(...built);
    sections.forEach((section) => section.remove());
  };

  // A row this read added is marked New, beside any action it offers, until
  // the page is next read.
  const mark = (row) => {
    row.setAttribute("data-new", "");
    const action = row.lastElementChild;
    if (!action || action.classList.contains("cw-audit-copy")) return;
    action.classList.add("cw-audit-action");
    const label = document.createElement("span");
    label.className = "cw-audit-new";
    label.textContent = "New";
    action.prepend(label);
  };

  const ids = (region) =>new Set([...region.querySelectorAll("[data-event-id]")].map((row) => row.dataset.eventId));

  let reading = null;
  const reread = async () => {
    const region = root();
    if (!region || reading) return;
    // An open form or a focused control keeps the page still; the next
    // event catches up.
    if (region.querySelector("form:focus-within")) return;
    reading = fetch(window.location.href, { credentials: "same-origin", cache: "no-store", headers: { Accept: "text/html" } });
    try {
      const response = await reading;
      if (!response.ok) return;
      const next = new DOMParser().parseFromString(await response.text(), "text/html").querySelector("[data-audit]");
      if (!next || next.dataset.environmentId !== region.dataset.environmentId) return;
      const before = ids(region);
      const fresh = [...next.querySelectorAll("[data-event-id]")].filter((row) => !before.has(row.dataset.eventId));
      fresh.forEach(mark);
      localize(next);
      region.replaceChildren(...next.childNodes);
      wire(region);
      const status = region.querySelector("[data-audit-live]");
      if (status && fresh.length) {
        const sentence = fresh[0].querySelector(".cw-audit-copy p")?.textContent.trim();
        status.textContent = fresh.length === 1 && sentence ? `1 new event: ${sentence}` : `${fresh.length} new events`;
      }
    } catch {
      // The next event or resync tries again.
    } finally {
      reading = null;
    }
  };

  const wire = (region) => {
    const filters = region.querySelector("[data-audit-filters]");
    filters?.addEventListener("change", () => filters.requestSubmit());
  };

  const start = () => {
    const region = root();
    if (!region) return;
    localize(region);
    wire(region);
    document.body.addEventListener("codewire:live:audit", (event) => {
      const { organization, environment } = event.detail || {};
      const current = root();
      if (current && organization === current.dataset.organizationId && environment === current.dataset.environmentId) void reread();
    });
    document.body.addEventListener("codewire:live:resync", () => void reread());
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
