(() => {
  const mounted = new WeakSet();
  const autoNameForms = new WeakMap();
  const adjectives = [
    "amber", "brisk", "calm", "clear", "cool", "coral", "crisp", "deep",
    "fair", "fresh", "golden", "green", "ivory", "keen", "light", "misty",
    "mossy", "pale", "quiet", "silver", "soft", "still", "warm", "wild",
  ];
  const nouns = [
    "alder", "aspen", "birch", "brook", "cedar", "cliff", "cove", "creek",
    "dune", "fern", "field", "glade", "grove", "heath", "knoll", "marsh",
    "meadow", "mesa", "peak", "pine", "ridge", "shore", "willow", "wood",
  ];
  const names = adjectives.flatMap((adjective) => nouns.map((noun) => `${adjective}-${noun}`));

  // Live Sandbox names already visible on the page so pre-filled Create names
  // never collide with an active Sandbox in the same organization.
  const existingSandboxNames = () => {
    const taken = new Set();
    document.querySelectorAll(".cw-rail-item[data-rail-sandbox-name]").forEach((item) => {
      if (!(item instanceof HTMLElement)) return;
      if (item.dataset.railSandboxDeleting === "true") return;
      if (["destroyed", "destroying"].includes(item.dataset.railSandboxState || "")) return;
      const value = (item.dataset.railSandboxName || "").trim().toLowerCase();
      if (value) taken.add(value);
    });
    document.querySelectorAll("#environment-list tr[data-environment-name]").forEach((row) => {
      if (!(row instanceof HTMLElement)) return;
      if (["destroyed", "destroying"].includes(row.dataset.environmentState || "")) return;
      const value = (row.dataset.environmentName || "").trim().toLowerCase();
      if (value) taken.add(value);
    });
    return taken;
  };

  const NETWORK_POLICY_COPY = {
    en: {
      saved: "Network policy saved.",
      failed: "The network policy could not be saved. Open Edit again to review the current policy.",
    },
    ja: {
      saved: "ネットワークポリシーを保存しました。",
      failed: "ネットワークポリシーを保存できませんでした。編集を再度開いて現在のポリシーを確認してください。",
    },
    "zh-CN": {
      saved: "网络策略已保存。",
      failed: "无法保存网络策略。请重新打开编辑以查看当前策略。",
    },
  };
  const networkPolicyCopy = () => {
    const lang = (document.documentElement.lang || "en").trim();
    if (lang.startsWith("ja")) return NETWORK_POLICY_COPY.ja;
    if (lang.startsWith("zh")) return NETWORK_POLICY_COPY["zh-CN"];
    return NETWORK_POLICY_COPY.en;
  };
  const portsSummary = (count) => count === 0 ? "No preview ports" : `${count} preview port${count === 1 ? "" : "s"}`;
  const setSpriteIcon = (useEl, iconId) => {
    if (!useEl) return;
    const base = (useEl.getAttribute("href") || "/assets/codewire/icons-v2.svg").split("#")[0];
    useEl.setAttribute("href", `${base}#${iconId}`);
  };
  const resourcesSummary = (root, diskLabel) => {
    const parts = [];
    for (const name of ["cpu", "memory", "disk"]) {
      const control = root.querySelector(`[name="${name}"]`);
      if (control instanceof HTMLSelectElement && control.selectedOptions[0]) {
        const label = control.selectedOptions[0].textContent.trim();
        const suffix = name === "cpu" && root.querySelector('[name="dedicated_cpu"]:checked')
          ? " reserved"
          : name === "disk" && diskLabel ? " " + diskLabel : "";
        parts.push(label + suffix);
      }
    }
    const ttl = root.querySelector('[name="ttl"]')?.value?.trim();
    if (ttl && !diskLabel) parts.push(`delete after ${ttl}`);
    if (!diskLabel) {
      for (const [name, label] of [
        ["idle_stop", "idle stop"],
        ["idle_suspend", "idle suspend"],
        ["idle_hibernate", "idle hibernate"],
      ]) {
        const value = root.querySelector(`[name="${name}"]`)?.value?.trim();
        if (value && !["off", "false", "0"].includes(value.toLowerCase())) {
          parts.push(`${label} ${value}`);
        }
      }
    }
    return parts.length ? parts.join(" · ") : "Default";
  };
  const sourcesSummary = (root) => {
    const parts = [];
    const profile = root.querySelector('[name="credential_profile"]');
    if (profile instanceof HTMLSelectElement && profile.value) {
      const label = profile.selectedOptions[0]?.textContent?.trim();
      if (label) parts.push(label.split(" · ")[0].replace(/ \(default\)$/, ""));
    }
    const secretParts = [];
    const project = root.querySelector('[name="secret_project"]');
    if (project instanceof HTMLSelectElement && project.value) {
      const label = project.selectedOptions[0]?.textContent?.trim();
      const environment = root.querySelector('[name="secret_project_environment"]');
      if (label) secretParts.push(environment?.value ? label + " / " + environment.selectedOptions[0].label : label);
    }
    if (root.querySelector('[name="include_org_secrets"]:checked')) secretParts.push("org");
    if (root.querySelector('[name="include_user_secrets"]:checked')) secretParts.push("personal");
    if (secretParts.length) parts.push(`${secretParts.join(" + ")} secrets`);
    return parts.length ? parts.join(" · ") : "None";
  };

  const launchCopy = {
    en: {
      start: "Start from", empty: "Empty", repositories: "Repositories", snapshot: "Snapshot",
      resources: "Resources", disk: "disk", more: "More settings", edit: "Edit", presets: "Preset",
      connectivity: "Connectivity", access: "Access", runtime: "Runtime", image: "Image", custom: "Custom image",
      standardImage: "Codewire default", fromSnapshot: "From snapshot", profile: "Profile",
      private: "Private", organization: "Organization", soon: "Coming soon", beta: "For beta access, email",
      confidential: "Runs your code in a virtual machine with hardware-encrypted memory.",
      gvisor: "A user-space kernel isolates your app from the host. Docker and nested VMs aren’t supported.",
      hostOnly: "Enrolled hosts use Standard isolation.", snapshotOnly: "Confidential isolation doesn’t support snapshots.",
      off: "Off", on: "On", back: "Back",
    },
    ja: {
      start: "開始方法", empty: "空", repositories: "リポジトリ", snapshot: "スナップショット",
      resources: "リソース", disk: "ディスク", more: "その他の設定", edit: "編集", presets: "プリセット",
      connectivity: "接続", access: "アクセス", runtime: "ランタイム", image: "イメージ", custom: "カスタムイメージ",
      standardImage: "Codewire 標準", fromSnapshot: "スナップショットから", profile: "プロファイル",
      private: "非公開", organization: "組織", soon: "近日公開", beta: "ベータ版のお申し込み先",
      confidential: "ハードウェアでメモリを暗号化する仮想マシンでコードを実行します。",
      gvisor: "ユーザー空間のカーネルがアプリをホストから隔離します。Docker とネストされた VM は利用できません。",
      hostOnly: "登録済みホストは Standard のみ利用できます。", snapshotOnly: "Confidential はスナップショットに対応していません。",
      off: "オフ", on: "オン", back: "戻る",
    },
    zh: {
      start: "创建来源", empty: "空白", repositories: "代码仓库", snapshot: "快照",
      resources: "资源", disk: "磁盘", more: "更多设置", edit: "编辑", presets: "预设",
      connectivity: "连接", access: "访问权限", runtime: "运行时", image: "镜像", custom: "自定义镜像",
      standardImage: "Codewire 默认", fromSnapshot: "来自快照", profile: "配置文件",
      private: "私有", organization: "组织", soon: "即将推出", beta: "申请测试版请发邮件至",
      confidential: "在使用硬件加密内存的虚拟机中运行代码。",
      gvisor: "用户空间内核将应用与主机隔离。不支持 Docker 和嵌套虚拟机。",
      hostOnly: "已注册的主机仅支持 Standard 隔离。", snapshotOnly: "Confidential 隔离不支持快照。",
      off: "关闭", on: "开启", back: "返回",
    },
  };
  const element = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = text;
    return node;
  };
  const presetDetails = ({ description, cpu, memory, disk }) => [
    description, cpu && cpu / 1000 + " vCPU", memory && memory / 1024 + " GiB", disk && disk + " GiB",
  ].filter(Boolean).join(" · ");

  // These radios only drive the native controls. Keeping the original fields as
  // the single submission path also preserves draft restoration and no-JS forms.
  function radio(name, value, label) {
    const input = element("input", "cw-radio");
    input.type = "radio";
    input.name = name;
    input.value = value;
    input.setAttribute("form", "sandbox-display-only");
    const row = element("label", "cw-sandbox-policy-option");
    row.append(label, input);
    return row;
  }

  function optionList(select, name) {
    const list = element("div", "cw-sandbox-option-list");
    list.setAttribute("role", "radiogroup");
    list.setAttribute("aria-label", select.labels[0]?.textContent || name);
    const selectDisabled = select.disabled || Boolean(select.closest("fieldset:disabled"));
    for (const option of select.options) {
      const [title, ...metadata] = option.label.split(" · ");
      const copy = element("span", "cw-sandbox-policy-copy");
      copy.append(element("span", "", title));
      const details = presetDetails(option.dataset) || metadata.join(" · ");
      if (details) copy.append(element("small", "", details));
      const row = radio(name, option.value, copy);
      const input = row.querySelector("input");
      input.disabled = selectDisabled || option.disabled;
      input.defaultChecked = input.checked = option.selected;
      input.addEventListener("change", () => {
        select.value = option.value;
        select.dispatchEvent(new Event("change", { bubbles: true }));
      });
      list.append(row);
    }
    select.hidden = true;
    return list;
  }

  function setupLaunch(panel, form, copy) {
    const find = (selector) => form.querySelector(selector);
    const icon = (id) => {
      const svg = panel.querySelector("[data-sandbox-back] svg").cloneNode(true);
      setSpriteIcon(svg.querySelector("use"), "icon-" + id);
      return svg;
    };
    const segments = (name, label, options) => {
      const field = element("div", "cw-field");
      const strip = element("div");
      strip.dataset.launchOptions = name;
      strip.setAttribute("role", "radiogroup");
      strip.setAttribute("aria-label", label);
      for (const [value, text, glyph] of options) {
        const row = radio(name, value, element("span", "", text));
        row.prepend(icon(glyph));
        strip.append(row);
      }
      field.append(element("span", "cw-label", label), strip);
      return field;
    };
    const primary = element("div");
    primary.dataset.sandboxPrimary = "";
    primary.dataset.launchName = "";
    const name = find('[name="name"]').closest("[data-sandbox-primary]");
    name.before(primary);
    primary.append(name, find("[data-create-preset]"));
    const start = segments("start_from", copy.start, [
      ["empty", copy.empty, "box"], ["repositories", copy.repositories, "git-branch"], ["snapshot", copy.snapshot, "history"],
    ]);
    start.dataset.sandboxPrimary = "";
    primary.after(start);
    const presets = element("section", "cw-sandbox-inline");
    presets.dataset.sandboxDetail = "presets";
    primary.before(presets);
    const bar = element("div");
    bar.dataset.launchBar = "";
    bar.dataset.sandboxOverview = "";
    const settings = element("div");
    settings.dataset.launchSettings = "";
    settings.dataset.sandboxOverview = "";
    find("[data-sandbox-manual]").after(bar, settings);
    find(".cw-sandbox-preset-divider")?.remove();

    const opener = (key) => find(`[data-sandbox-open="${key}"]`);
    function pill(button, glyph) {
      button.className = "cw-button cw-button--outline cw-button--pill cw-button--small";
      button.dataset.title = button.querySelector(".cw-sandbox-section-name").textContent;
      const summary = element("span");
      summary.dataset.sandboxSummary = "";
      button.replaceChildren(icon(glyph), summary);
      bar.append(button);
    }
    if (opener("resources")) pill(opener("resources"), "cpu");
    const imageRow = opener("image");
    const imageButton = imageRow.cloneNode(true);
    pill(imageButton, "layers");
    if (opener("privacy")) pill(opener("privacy"), "eye-off");

    const more = imageRow.closest("[data-sandbox-overview]");
    more.removeAttribute("data-sandbox-overview");
    more.dataset.sandboxDetail = "more";
    const moreButton = imageRow.cloneNode(true);
    moreButton.dataset.sandboxOpen = "more";
    moreButton.querySelector(".cw-sandbox-section-name").textContent = copy.more;
    settings.append(moreButton);
    function setting(button, glyph) {
      button.prepend(icon(glyph));
      button.querySelector(".cw-sandbox-section-chevron")?.remove();
      button.append(element("span", "cw-muted", copy.edit));
    }
    setting(moreButton, "sliders");
    more.prepend(element("h3", "cw-label", copy.connectivity));
    more.querySelector('[data-sandbox-open="image"]').before(element("h3", "cw-label", copy.runtime));
    const glyphs = { network: "network", ports: "plug", mesh: "mesh", tailscale: "tailscale", image: "layers", runtime: "terminal", "inbound-channels": "chat", wallpaper: "monitor" };
    for (const row of more.querySelectorAll("button")) {
      row.prepend(icon(glyphs[row.dataset.sandboxOpen]));
    }
    const tiers = [
      ["standard", "Standard", "box"], ["confidential", "Confidential", "lock"], ["gvisor", "gVisor", "shield"],
    ];
    function prepareChoices() {
      const select = find('select[name="preset_id"]');
      if (select && !select.hidden) {
        const field = select.closest("[data-create-preset]");
        const trigger = element("button", "cw-row-button");
        trigger.type = "button";
        trigger.id = "sandbox-presets";
        trigger.dataset.sandboxOpen = "presets";
        trigger.dataset.title = copy.presets;
        const summary = element("span");
        summary.dataset.sandboxSummary = "";
        trigger.append(icon("grid"), summary, icon("chevron-down"));
        trigger.disabled = select.disabled;
        const list = optionList(select, "preset_choice");
        field.querySelector("label").htmlFor = trigger.id;
        const manage = field.querySelector("a");
        presets.replaceChildren(list);
        if (manage) presets.append(manage);
        select.after(trigger, element("small", "cw-field-help"));
      }
      const sources = find("[data-create-optional-options] [data-sandbox-open]");
      if (sources) {
        setting(sources, "key");
        settings.prepend(sources);
        const profile = find('select[name="credential_profile"]');
        if (profile) {
          profile.after(optionList(profile, "profile_choice"));
          profile.closest(".cw-credential-panel")?.querySelector("h3")?.replaceChildren(copy.profile);
        }
      }
      const isolation = find('select[name="isolation_tier"]');
      if (isolation && !isolation.hidden) {
        const trigger = opener("isolation");
        pill(trigger, "box");
        imageButton.before(trigger);
        const field = segments("isolation_choice", trigger.dataset.title, tiers);
        isolation.closest(".cw-field").hidden = true;
        isolation.hidden = true;
        isolation.closest(".cw-field").after(field);
        const notice = element("div", "cw-sandbox-list-box cw-sandbox-inline");
        notice.dataset.isolationNotice = "";
        for (const [value, label] of tiers) {
          const option = [...isolation.options].find((item) => item.value === value);
          const input = field.querySelector(`[value="${value}"]`);
          input.addEventListener("change", () => {
            isolation.value = value;
            isolation.dispatchEvent(new Event("change", { bubbles: true }));
          });
          if (option && !option.disabled) {
            if (value === "gvisor" && option.label !== label) {
              input.setAttribute("aria-label", option.label);
              input.title = option.label;
            }
            continue;
          }
          const line = element("div");
          line.append(label, " ", element("span", "cw-badge", copy.soon), element("p", "cw-field-help", copy[value]));
          notice.append(line);
        }
        if (notice.childElementCount) {
          const mail = element("a", "", "support@codewire.sh");
          mail.href = "mailto:support@codewire.sh?subject=Sandbox%20isolation%20beta";
          const line = element("div", "cw-field-help", copy.beta + " ");
          line.append(mail);
          notice.append(line);
          field.append(notice);
        }
        const reason = element("p", "cw-field-help");
        reason.dataset.isolationReason = "";
        field.append(reason);
      }
    }
    return { start, bar, more, opener, prepareChoices };
  }


  function mount(panel) {
    if (mounted.has(panel)) return;
    const form = panel.querySelector("[data-environment-form]");
    const title = panel.querySelector("[data-sandbox-settings-title]");
    const back = panel.querySelector("[data-sandbox-back]");
    const getOverviews = () => [...(form?.querySelectorAll("[data-sandbox-overview]") || [])];
    if (!form || !title || !back || !getOverviews().length) return;
    mounted.add(panel);

    const heading = title.textContent;
    const customs = [...form.querySelectorAll("[data-sandbox-manual]")];
    const image = form.querySelector("[data-advanced-image]") || form.querySelector('[name="image"]');
    const imageLocked = Boolean(image?.disabled);
    let editingCustomImage = false;
    const script = form.querySelector("[data-sandbox-bash]");
    const install = form.querySelector('[name="install_command"]');
    const imageChoices = form.querySelector("[data-sandbox-image-choices]");
    const presetName = form.elements.namedItem("preset_name");
    const saveFooter = form.querySelector("[data-sandbox-save-footer]");
    const getScreens = () => [...form.querySelectorAll("[data-sandbox-detail]")];
    const getOpeners = () => [...form.querySelectorAll("[data-sandbox-open]")];
    const body = form.querySelector(".cw-drawer-body");
    const copy = launchCopy[document.documentElement.lang.split("-")[0]] || launchCopy.en;
    const { start, bar, more, opener, prepareChoices } = setupLaunch(panel, form, copy);
    const close = panel.querySelector("[data-drawer-close]");
    back.setAttribute("aria-label", copy.back);
    const history = [];
    let source = "";
    let current = "";
    let resize;

    function prepareDynamic() {
      prepareChoices();
      for (const button of getOpeners()) button.hidden = false;
      for (const screen of getScreens()) {
        if (screen instanceof HTMLDetailsElement) {
          screen.open = true;
          const summaryEl = screen.querySelector("summary");
          if (summaryEl) summaryEl.hidden = true;
        }
        // The modal title names the open screen, so its own heading would repeat it.
        const own = screen.querySelector("[data-sandbox-detail-heading]");
        if (own) own.hidden = true;
      }
    }

    function refreshDescriptions() {
      const field = (name) => form.elements.namedItem(name);
      const selection = (name) => form.querySelector(`[name="${name}"]:checked`);
      const snapshot = Boolean(field("source_snapshot_id")?.value);
      const custom = !imageLocked && image.value.trim() && image.value.trim() !== image.placeholder;
      const ports = [...form.querySelectorAll('[data-app-port-row] [name^="app_port_"]')].map((port) => port.value).filter(Boolean);
      const network = selection("network_policy");
      const tailscale = selection("tailscale_selection");
      const mesh = selection("mesh_network_selection");
      const meshCustomFields = form.querySelector("[data-mesh-custom-fields]");
      if (meshCustomFields) meshCustomFields.hidden = mesh?.value !== "custom";
      const tier = field("isolation_tier");
      const reservedCpuBox = field("dedicated_cpu");
      if (reservedCpuBox instanceof HTMLInputElement) {
        const isHostPlacement = Boolean(field("placement")?.value?.startsWith("host:"));
        const planDisallowed = reservedCpuBox.dataset.planDisallowed === "true";
        const disallowReserved = planDisallowed || isHostPlacement || (tier instanceof HTMLSelectElement && tier.value !== "standard");
        reservedCpuBox.disabled = disallowReserved;
        if (disallowReserved) reservedCpuBox.checked = false;
      }
      const priceEl = form.querySelector("[data-create-hourly-price]");
      if (priceEl) {
        const wrap = priceEl.closest("[data-create-reserved-cpu]");
        const cpu = Number(field("cpu")?.value || 0) / 1000;
        const mem = Number(field("memory")?.value || 0) / 1024;
        const disk = Number(field("disk")?.value || 0);
        const reserved = Boolean(form.querySelector('[name="dedicated_cpu"]:checked'));
        const iso = tier?.value || "standard";
        const cpuRate = iso === "confidential"
          ? Number(wrap?.dataset.confidentialCpuRate || 0.055)
          : iso === "gvisor"
            ? Number(wrap?.dataset.gvisorCpuRate || 0.005)
            : reserved
              ? Number(wrap?.dataset.reservedCpuRate || 0.035)
              : Number(wrap?.dataset.cpuRate || 0.010);
        const memRate = Number(wrap?.dataset.memoryRate || 0.005);
        const diskRate = Number(wrap?.dataset.diskRate || 0.0001);
        const hourly = cpu * cpuRate + mem * memRate + disk * diskRate;
        priceEl.textContent = cpu > 0 ? `$${hourly.toFixed(3)}/hr` : "";
      }
      const command = [install.value, script.value].map((text) => text.trim().split("\n").find((line) => !line.startsWith("#!"))).find(Boolean);
      const channels = field("inbound_channels_enabled")?.checked;
      const wallpaper = selection("desktop_wallpaper");
      const wallpaperDefault = form.querySelector('[name="desktop_wallpaper"][value="anime"]')?.closest("label")?.querySelector("strong")?.textContent || "Anime";
      const wallpaperLabel = wallpaper?.closest("label")?.querySelector("strong")?.textContent;
      const values = {
        network: network?.value && network.closest("label").querySelector(".cw-sandbox-policy-copy span")?.textContent,
        ports: ports.join(", "),
        mesh: mesh?.value === "custom" ? field("mesh_network_custom")?.value : mesh?.value && mesh.closest("label").querySelector("[data-mesh-option-name]")?.textContent,
        tailscale: tailscale?.value && tailscale.value !== "off" && tailscale.closest("label").querySelector("[data-tailscale-option-name]")?.textContent,
        image: snapshot ? copy.fromSnapshot : custom && image.value.trim(),
        runtime: command && (command.length > 24 ? command.slice(0, 24) + "…" : command),
        "inbound-channels": channels && copy.on,
        wallpaper: wallpaper?.value && wallpaper.value !== "anime" && wallpaperLabel,
      };
      const defaults = { network: "Hosted default", image: copy.standardImage, runtime: "Not set", ports: portsSummary(0), wallpaper: wallpaperDefault };
      const active = [];
      for (const row of more.querySelectorAll("[data-sandbox-open]")) {
        const key = row.dataset.sandboxOpen;
        const summary = row.querySelector("[data-sandbox-summary]");
        const label = row.querySelector(".cw-sandbox-section-name").textContent;
        summary.textContent = values[key] || defaults[key] || copy.off;
        if (values[key] && !(key === "image" && snapshot)) active.push(label + ": " + values[key]);
      }
      const preset = field("preset_id")?.selectedOptions?.[0];
      if (preset) {
        const button = opener("presets");
        button.querySelector("[data-sandbox-summary]").textContent = preset.label;
        const details = button.nextElementSibling;
        details.textContent = presetDetails(preset.dataset);
        details.hidden = !details.textContent;
      }
      const sources = opener("sources");
      if (sources) {
        const summary = sourcesSummary(form);
        sources.querySelector("[data-sandbox-summary]").textContent = summary === "None" ? "" : summary;
      }
      opener("more").querySelector("[data-sandbox-summary]").textContent = active.join(" · ");
      for (const button of bar.querySelectorAll("[data-sandbox-open]")) {
        const summary = button.querySelector("[data-sandbox-summary]");
        button.title = button.dataset.title;
        if (button.dataset.sandboxOpen === "resources") summary.textContent = resourcesSummary(form, copy.disk);
        if (button.dataset.sandboxOpen === "image") {
          summary.textContent = copy.image;
          button.setAttribute("aria-label", snapshot ? copy.fromSnapshot : custom ? copy.custom : copy.image);
          button.title = values.image || copy.standardImage;
        }
        if (button.dataset.sandboxOpen === "isolation") {
          summary.textContent = tier.selectedOptions[0]?.label.split(" (")[0] || "Standard";
          setSpriteIcon(button.querySelector("use"), { standard: "icon-box", confidential: "icon-lock", gvisor: "icon-shield" }[tier.value]);
          for (const radio of form.querySelectorAll('[name="isolation_choice"]')) {
            const option = [...tier.options].find((item) => item.value === radio.value);
            radio.defaultChecked = radio.checked = option?.selected || false;
            radio.disabled = !option || option.disabled;
          }
        }
        if (button.dataset.sandboxOpen === "privacy") {
          const isOrg = selection("visibility")?.value === "organization";
          const privacyScreen = form.querySelector('[data-sandbox-detail="privacy"]');
          setSpriteIcon(button.querySelector("use"), isOrg ? "icon-eye" : "icon-eye-off");
          summary.textContent = isOrg ? copy.organization : copy.private;
          const hasPersonalCreds = Boolean(form.querySelector('[name="credential_profile"]')?.value);
          const hasPersonalSecrets = Boolean(form.querySelector('[name="include_user_secrets"]:checked'));
          const warning = privacyScreen?.querySelector("[data-privacy-warning]");
          const helper = privacyScreen?.querySelector("[data-privacy-helper]");
          const members = privacyScreen?.querySelector("[data-privacy-access-members]");
          const admins = privacyScreen?.querySelector("[data-privacy-access-admins]");
          if (warning) warning.hidden = !(isOrg && (hasPersonalCreds || hasPersonalSecrets));
          if (helper) helper.hidden = isOrg;
          if (members) members.textContent = isOrg ? "Open, terminal, files, ports, start" : "No access unless explicitly granted";
          if (admins) admins.textContent = isOrg ? "Full access" : "Billing, audit logs, Stop and Delete only";
        }
      }
      const choices = [...imageChoices.querySelectorAll("input")];
      const activeImage = !editingCustomImage && choices.find((choice) => choice.value === (image.value.trim() || image.placeholder));
      for (const choice of choices) {
        choice.disabled = snapshot;
        choice.defaultChecked = choice.checked = activeImage ? choice === activeImage : !choice.value;
      }
      const registryHint = form.querySelector("[data-custom-image-registry-hint]");
      if (registryHint) registryHint.hidden = snapshot || !custom;
    }

    function syncPlacementConstraints() {
      const placementSelect = form.elements.namedItem("placement");
      const isHost = Boolean(
        placementSelect instanceof HTMLSelectElement && placementSelect.value.startsWith("host:")
      );
      const placementHelp = form.querySelector("[data-placement-host-help]");
      if (placementHelp instanceof HTMLElement) placementHelp.hidden = !isHost;

      const snapshotSelect = form.elements.namedItem("source_snapshot_id");
      if (snapshotSelect instanceof HTMLSelectElement) {
        if (isHost && snapshotSelect.value) snapshotSelect.value = "";
        if (form.dataset.createOptionsLoading !== "true") {
          snapshotSelect.disabled = isHost;
        }
      }

      return isHost;
    }

    function syncSnapshotConstraints(isHost) {
      const snapshotSelect = form.elements.namedItem("source_snapshot_id");
      const selectedOption = snapshotSelect instanceof HTMLSelectElement
        ? snapshotSelect.options[snapshotSelect.selectedIndex]
        : null;
      const hasSnapshot = Boolean(snapshotSelect instanceof HTMLSelectElement && snapshotSelect.value);
      const minDiskGib = hasSnapshot ? Number(selectedOption?.dataset.snapshotSizeGib || 0) : 0;

      const snapshotHelp = form.querySelector("[data-snapshot-selection-help]");
      if (snapshotHelp instanceof HTMLElement) snapshotHelp.hidden = !hasSnapshot;

      const repositories = form.querySelector("[data-create-repositories]");
      if (hasSnapshot || (!source && snapshotSelect?.getAttribute("aria-invalid") === "true")) source = "snapshot";
      if (!source) source = repositories?.querySelector("[data-repository-row], [role=alert]") ? "repositories" : "empty";
      const preset = form.elements.namedItem("preset_id");
      const fromPreset = preset?.selectedOptions?.[0]?.dataset.presetHasRepos === "true";
      if ((isHost && source === "snapshot") || (preset?.value && source === "repositories")) source = "empty";
      start.hidden = Boolean(current || (fromPreset && !hasSnapshot));
      for (const input of start.querySelectorAll("input")) {
        input.defaultChecked = input.checked = source === input.value;
        input.disabled = input.value === "snapshot" ? isHost || !snapshotSelect : input.value === "repositories" && Boolean(preset?.value);
      }
      if (repositories) {
        repositories.hidden = source !== "repositories";
        for (const field of repositories.querySelectorAll("[name]")) field.disabled = repositories.hidden;
      }
      if (snapshotSelect) {
        snapshotSelect.required = source === "snapshot";
        snapshotSelect.closest("[data-create-snapshot]").hidden = Boolean(current) || source !== "snapshot";
      }
      image.disabled = imageLocked || hasSnapshot;
      for (const button of form.querySelectorAll('[data-sandbox-open="image"]')) button.disabled = hasSnapshot;

      const diskSelect = form.elements.namedItem("disk");
      if (diskSelect instanceof HTMLSelectElement) {
        let firstEligible = null;
        for (const option of diskSelect.options) {
          const gib = Number(option.value || 0);
          const tooSmall = minDiskGib > 0 && gib > 0 && gib < minDiskGib;
          option.disabled = tooSmall;
          if (!tooSmall && firstEligible === null) firstEligible = option.value;
        }
        const currentGib = Number(diskSelect.value || 0);
        if (minDiskGib > 0 && currentGib < minDiskGib && firstEligible !== null) {
          diskSelect.value = firstEligible;
        }
      }

      const diskHelp = form.querySelector("[data-snapshot-disk-help]");
      if (diskHelp instanceof HTMLElement) {
        diskHelp.hidden = !(minDiskGib > 0);
        if (minDiskGib > 0) {
          diskHelp.textContent = `Minimum ${minDiskGib} GiB required for the selected snapshot.`;
        }
      }

      const isolationSelect = form.elements.namedItem("isolation_tier");
      if (isolationSelect instanceof HTMLSelectElement) {
        for (const option of isolationSelect.options) {
          option.dataset.baseDisabled ??= String(option.disabled);
          option.disabled = option.dataset.baseDisabled === "true"
            || (isHost && option.value !== "standard") || (hasSnapshot && option.value === "confidential");
          if (option.selected && option.disabled) isolationSelect.value = "standard";
        }
        const reason = form.querySelector("[data-isolation-reason]");
        reason.textContent = isHost ? copy.hostOnly : hasSnapshot ? copy.snapshotOnly : "";
        reason.hidden = !reason.textContent;
      }
      const reservedCpu = form.elements.namedItem("dedicated_cpu");
      if (reservedCpu instanceof HTMLInputElement) {
        const planDisallowed = reservedCpu.dataset.planDisallowed === "true";
        const disallowReserved = planDisallowed
          || isHost
          || (isolationSelect instanceof HTMLSelectElement && isolationSelect.value !== "standard");
        reservedCpu.disabled = disallowReserved;
        if (disallowReserved) reservedCpu.checked = false;
      }

      const conflictNote = form.querySelector("[data-snapshot-preset-conflict]");
      if (conflictNote) conflictNote.hidden = !(hasSnapshot && fromPreset);

      const submitIdle = form.querySelector("[data-create-footer] .cw-submit-idle");
      if (submitIdle instanceof HTMLElement) {
        submitIdle.textContent = hasSnapshot ? "Create from snapshot" : "Create Machine";
      }

      return hasSnapshot;
    }

    function syncRegionControls(isHost, hasSnapshot, resources) {
      const regionWrap = form.querySelector("[data-create-region]");
      const regionSelect = form.elements.namedItem("region");
      const hasMultipleRegions = regionSelect instanceof HTMLSelectElement && regionSelect.options.length > 1;
      const hidden = !resources || !hasMultipleRegions || isHost || hasSnapshot;
      if (regionWrap instanceof HTMLElement) regionWrap.hidden = hidden;
      if (regionSelect instanceof HTMLSelectElement) {
        regionSelect.disabled = !hasMultipleRegions || isHost || hasSnapshot || form.dataset.createOptionsLoading === "true";
      }
      const previewPattern = form.querySelector("[data-create-preview-hint] .cw-preview-pattern");
      if (previewPattern instanceof HTMLElement && previewPattern.dataset.previewOrgSlug) {
        const selectedDomain = !isHost && !hasSnapshot && hasMultipleRegions
          ? regionSelect.options[regionSelect.selectedIndex]?.dataset.regionPreviewDomain || ""
          : "";
        const activeDomain = selectedDomain || previewPattern.dataset.defaultPreviewDomain || "";
        if (activeDomain) {
          previewPattern.textContent = `https://{label}-{sandbox-id-prefix}-${previewPattern.dataset.previewOrgSlug}.${activeDomain}`;
        }
      }
    }

    function render() {
      prepareDynamic();
      const preset = form.elements.namedItem("preset_id");
      const chosen = Boolean(preset?.value);
      const isHost = syncPlacementConstraints();
      for (const primary of form.querySelectorAll("[data-sandbox-primary]")) primary.hidden = Boolean(current);
      const hasSnapshot = syncSnapshotConstraints(isHost);
      const screens = getScreens();
      const active = screens.find((screen) => screen.dataset.sandboxDetail === current);
      for (const custom of customs) {
        custom.disabled = chosen;
        // A fieldset with only overview rows has nothing to show on a detail screen.
        custom.hidden = chosen || Boolean(current && !custom.contains(active));
      }
      const resources = current === "resources";
      const isolationWrap = form.querySelector("[data-create-isolation]");
      if (isolationWrap) isolationWrap.hidden = !resources;
      form.dataset.sandboxDetailActive = current;
      const placement = form.querySelector("[data-create-placement]");
      if (placement) placement.hidden = !resources;
      syncRegionControls(isHost, hasSnapshot, resources);
      for (const overview of getOverviews()) overview.hidden = Boolean(current);
      for (const key of ["resources", "image", "more"]) {
        const button = opener(key);
        if (button) button.hidden = chosen;
      }
      back.hidden = !current;
      if (close) close.hidden = Boolean(current);
      for (const screen of screens) screen.hidden = screen !== active && !(resources && screen.dataset.sandboxDetail === "isolation");
      const footer = form.querySelector("[data-create-footer]");
      footer.toggleAttribute("data-sandbox-detail-active", Boolean(current));
      const save = footer.querySelector("[data-sandbox-preset-open]");
      if (save) save.hidden = chosen || hasSnapshot || isHost || form.dataset.createOptionsLoading === "true";
      if (saveFooter) saveFooter.hidden = current !== "preset";
      refreshDescriptions();
    }

    function show(key, trigger, previous) {
      if (key === "isolation") key = "resources";
      if (key === current) return;
      if (!previous) history.push({ key: current, trigger, scroll: body.scrollTop });
      resize?.cancel();
      for (const help of panel.querySelectorAll("[data-field-help-popover]:popover-open")) help.hidePopover();
      const before = panel.getBoundingClientRect().height;
      current = key;
      editingCustomImage = false;
      render();
      const button = opener(key);
      const label = { resources: copy.resources, more: copy.more, presets: copy.presets, preset: "Save as preset" }[key]
        || button?.dataset.title || button?.querySelector(".cw-sandbox-section-name")?.textContent;
      title.textContent = key ? label : heading;
      body.scrollTop = previous?.scroll || 0;
      const focus = previous?.trigger || (key === "preset" ? presetName : title);
      focus?.focus({ preventScroll: true });
      const after = panel.getBoundingClientRect().height;
      if (before && before !== after && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
        resize = panel.animate([{ height: `${before}px` }, { height: `${after}px` }], { duration: 160, easing: "ease-out" });
      }
    }

    function populateImages() {
      if (imageLocked) {
        imageChoices.replaceChildren();
        imageChoices.hidden = true;
        return;
      }
      const catalog = form.querySelector("[data-create-image-options]");
      const unique = new Map([[image.placeholder, copy.standardImage]]);
      for (const option of catalog.options) {
        if (option.value && !unique.has(option.value)) unique.set(option.value, option.label);
      }
      unique.set("", copy.custom);
      imageChoices.replaceChildren();
      for (const [value, label] of unique) {
        const description = element("span", "cw-sandbox-policy-copy");
        description.append(element("span", "", label));
        if (value) description.append(element("small", "", value));
        const item = element("li");
        item.append(radio("image_choice", value, description));
        imageChoices.append(item);
      }
    }

    const name = form.elements.namedItem("name");
    const generate = panel.querySelector("[data-sandbox-name]");
    let autoGeneratedName = "";
    function newName() {
      const taken = existingSandboxNames();
      const current = (name?.value || "").trim().toLowerCase();
      const choices = names.filter((candidate) => candidate !== current && !taken.has(candidate));
      if (choices.length) return choices[Math.floor(Math.random() * choices.length)];
      const base = names[Math.floor(Math.random() * names.length)];
      for (let suffix = 2; suffix < 10_000; suffix += 1) {
        const candidate = `${base}-${suffix}`;
        if (candidate !== current && !taken.has(candidate)) return candidate;
      }
      return `${base}-${Date.now().toString(36)}`;
    }
    const reconcileAutoName = (force = false) => {
      if (!(name instanceof HTMLInputElement) || !autoGeneratedName || name.value !== autoGeneratedName) return;
      if (form.dataset.createSubmitting === "true") return;
      if (!force && !existingSandboxNames().has(autoGeneratedName.toLowerCase())) return;
      autoGeneratedName = newName();
      name.defaultValue = name.value = autoGeneratedName;
    };
    autoNameForms.set(form, reconcileAutoName);
    if (name instanceof HTMLInputElement && !name.value && !name.hasAttribute("aria-invalid")) {
      autoGeneratedName = newName();
      name.defaultValue = name.value = autoGeneratedName;
    }
    name?.addEventListener("input", () => {
      if (name.value !== autoGeneratedName) autoGeneratedName = "";
    });
    generate.hidden = false;
    generate.addEventListener("click", () => {
      autoGeneratedName = newName();
      name.value = autoGeneratedName;
      name.dispatchEvent(new Event("input", { bubbles: true }));
    });

    function goBack() {
      const previous = history.pop();
      if (previous) show(previous.key, null, previous);
    }
    back.addEventListener("click", goBack);
    panel.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || !current || panel.querySelector(":popover-open, details.cw-menu[open], .cw-menu-panel details[open]")) return;
      event.stopPropagation();
      event.preventDefault();
      goBack();
    });
    form.addEventListener("click", (event) => {
      if (event.target.closest("[data-sandbox-preset-open]") && form.reportValidity()) {
        show("preset", event.target.closest("button"));
        return;
      }
      const openButton = event.target.closest("[data-sandbox-open]");
      if (openButton && form.contains(openButton)) {
        show(openButton.dataset.sandboxOpen, openButton);
        return;
      }
      const jumpButton = event.target.closest("[data-sandbox-jump]");
      if (jumpButton && form.contains(jumpButton)) show(jumpButton.dataset.sandboxJump);
    });
    presetName?.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        form.requestSubmit(saveFooter.querySelector("button"));
      }
    });
    prepareDynamic();

    const repositoryPicker = form.querySelector("[data-sandbox-repository-picker]");
    const repositoryOpen = form.querySelector("[data-sandbox-repository-open]");
    repositoryPicker.setAttribute("popover", "auto");
    repositoryOpen.hidden = false;
    form.querySelector("[data-sandbox-repository-manual]").hidden = true;
    repositoryPicker.addEventListener("beforetoggle", ({ newState }) => {
      const input = repositoryPicker.querySelector("[data-github-filter]");
      if (newState === "open") {
        window.requestAnimationFrame(() => input?.focus({ preventScroll: true }));
      } else if (input && input.value) {
        input.value = "";
        input.dispatchEvent(new Event("input", { bubbles: true }));
      }
    });
    for (const row of form.querySelectorAll("[data-repository-row]")) {
      if ([...row.querySelectorAll("input")].every((field) => !field.value)) row.remove();
    }

    if (!imageLocked) {
      image.removeAttribute("list");
      imageChoices.hidden = false;
      const screen = image.closest("[data-sandbox-detail]");
      screen.prepend(imageChoices);
      image.addEventListener("input", () => { editingCustomImage = false; });
      imageChoices.addEventListener("input", (event) => {
        editingCustomImage = !event.target.value;
        if (event.target.value) {
          image.value = event.target.value;
          image.dispatchEvent(new Event("input", { bubbles: true }));
        } else {
          image.focus();
          image.select();
        }
      });
    }
    mountBashEditor(script, { example: "#!/usr/bin/env bash\nnpm run dev", copyLabel: "Copy startup script", maxBytes: 16 * 1024 });
    panel.querySelector(".cw-bash-footer span").textContent = "Files up to 16 KB";
    form.addEventListener("input", refreshDescriptions);
    form.addEventListener("codewire:form-structure-edited", refreshDescriptions);
    form.addEventListener("change", (event) => {
      if (event.target.name === "start_from") {
        source = event.target.value;
        const snapshot = form.elements.namedItem("source_snapshot_id");
        if (snapshot && source !== "snapshot") snapshot.value = "";
        render();
        return;
      }
      if (event.target.name === "preset_id" || event.target.name === "source_snapshot_id" || event.target.name === "placement" || event.target.name === "region") render();
      else refreshDescriptions();
    });
    form.addEventListener("invalid", (event) => {
      const detail = event.target.closest("[data-sandbox-detail]");
      if (detail?.hidden) show(detail.dataset.sandboxDetail);
    }, true);
    form.addEventListener("codewire:sandbox-choices-loaded", () => {
      populateImages();
      render();
    });
    populateImages();
    render();
    if (form.querySelector("[data-sandbox-show-on-load]")) show("preset");
    else if (form.querySelector('[data-create-placement] [aria-invalid="true"]')) show("resources");
    else if (!form.querySelector("[data-sandbox-manual]:disabled")) {
      const refused = getScreens().find((screen) => screen.dataset.sandboxDetail !== "preset" && screen.querySelector('[aria-invalid="true"]'));
      if (refused) show(refused.dataset.sandboxDetail);
    }
  }

  const workspaceDialogs = new WeakMap();
  function ensureWorkspaceDialog(dialog) {
    if (!dialog || workspaceDialogs.has(dialog)) return;
    const state = { onBack: null, onOpen: null, onClose: null, onEscape: null, onBeforeSwap: null };
    workspaceDialogs.set(dialog, state);
    dialog.querySelector("[data-workspace-back]")?.addEventListener("click", () => state.onBack?.());
    dialog.addEventListener("codewire:dialog-open", () => state.onOpen?.());
    dialog.addEventListener("close", () => state.onClose?.());
    dialog.addEventListener("keydown", (event) => {
      if (event.key === "Escape") state.onEscape?.(event);
    });
    dialog.addEventListener("htmx:beforeSwap", (event) => state.onBeforeSwap?.(event));
  }

  function mountWorkspace(content) {
    const overview = content.querySelector("[data-workspace-settings-overview]");
    const details = [...content.querySelectorAll("[data-workspace-detail]")];
    if (!overview || !details.length || mounted.has(overview)) return;
    mounted.add(overview);
    const dialog = content.closest("dialog");
    ensureWorkspaceDialog(dialog);
    const dialogState = dialog ? workspaceDialogs.get(dialog) : null;
    const headerBack = dialog?.querySelector("[data-workspace-back]");
    const headerTitle = dialog?.querySelector("[data-workspace-settings-title]");
    const defaultTitle = headerTitle?.dataset.defaultTitle || headerTitle?.textContent?.trim() || "Edit Machine";
    if (headerTitle && !headerTitle.dataset.defaultTitle) headerTitle.dataset.defaultTitle = defaultTitle;
    const copy = launchCopy[document.documentElement.lang.split("-")[0]] || launchCopy.en;
    const templateSvg = dialog?.querySelector("[data-workspace-back] svg") || content.querySelector("svg.cw-icon");
    const makeIcon = (id) => {
      if (templateSvg) {
        const svg = templateSvg.cloneNode(true);
        svg.className.baseVal = "cw-icon";
        setSpriteIcon(svg.querySelector("use"), `icon-${id}`);
        return svg;
      }
      const ns = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(ns, "svg");
      svg.setAttribute("class", "cw-icon");
      svg.setAttribute("aria-hidden", "true");
      const use = document.createElementNS(ns, "use");
      use.setAttribute("href", `/assets/codewire/icons-v2.svg#icon-${id}`);
      svg.append(use);
      return svg;
    };
    const save = content.querySelector("[data-workspace-network-save]");
    const summary = overview.querySelector("[data-workspace-network-summary]");
    const network = details.find((detail) => detail.dataset.workspaceDetail === "network");
    const sources = details.find((detail) => detail.dataset.workspaceDetail === "sources");
    const sourcesValue = overview.querySelector("[data-workspace-sources-summary]");
    let initial = network?.querySelector('[name="network_policy"]:checked')?.value;
    const networkForm = network?.querySelector("#workspace-network-policy");
    const networkStatus = network?.querySelector("[data-workspace-network-status]");
    const networkRefusals = network?.querySelector("[data-workspace-network-refusals]");
    let networkRefusalsInFlight = false;
    const refreshNetworkRefusals = async (statusNotice = null) => {
      if (!networkRefusals || !networkRefusals.isConnected || networkRefusalsInFlight) return;
      const rawUrl = networkRefusals.dataset.refusalsUrl;
      if (!rawUrl) return;
      let url;
      try {
        url = new URL(rawUrl, window.location.origin);
      } catch {
        return;
      }
      if (url.origin !== window.location.origin) return;
      networkRefusalsInFlight = true;
      try {
        const response = await fetch(url.href, {
          credentials: "same-origin",
          cache: "no-store",
          headers: { Accept: "text/html" },
        });
        if (!response.ok) return;
        const contentType = (response.headers.get("content-type") || "").toLowerCase();
        if (!contentType.includes("text/html")) return;
        const doc = new DOMParser().parseFromString(await response.text(), "text/html");
        const next = doc.body.firstElementChild;
        if (!next || next.querySelector("script") || !networkRefusals.isConnected) return;
        networkRefusals.replaceChildren(next);
        if (statusNotice) {
          const statusEl = networkRefusals.querySelector("[data-workspace-network-refusals-status]");
          if (statusEl) {
            statusEl.className = statusNotice.error ? "cw-alert cw-alert--error" : "cw-alert";
            statusEl.setAttribute("role", statusNotice.error ? "alert" : "status");
            statusEl.textContent = statusNotice.text;
            statusEl.hidden = false;
          }
        }
      } catch {
        // The next live event or resync tries again.
      } finally {
        networkRefusalsInFlight = false;
      }
    };
    if (networkRefusals) {
      const orgId = networkRefusals.dataset.organizationId || "";
      const envId = networkRefusals.dataset.environmentId || "";
      document.body.addEventListener("codewire:live:audit", (event) => {
        if (!networkRefusals.isConnected) return;
        const { organization, environment } = event.detail || {};
        if (organization === orgId && environment === envId) void refreshNetworkRefusals();
      });
      document.body.addEventListener("codewire:live:network_policy", (event) => {
        if (!networkRefusals.isConnected) return;
        const { organization } = event.detail || {};
        if (organization && organization === orgId) void refreshNetworkRefusals();
      });
      document.body.addEventListener("codewire:live:resync", () => {
        if (networkRefusals.isConnected) void refreshNetworkRefusals();
      });
      networkRefusals.addEventListener("submit", async (event) => {
        const form = event.target instanceof HTMLFormElement ? event.target : null;
        if (!form || !form.matches("[data-workspace-network-refusal-allow]")) return;
        event.preventDefault();
        const button = form.querySelector('button[type="submit"]');
        if (button?.getAttribute("aria-disabled") === "true") return;
        let endpoint;
        try {
          endpoint = new URL(form.action, window.location.origin);
        } catch {
          return;
        }
        if (endpoint.origin !== window.location.origin) return;
        const showStatus = (text, error) => {
          const statusEl = networkRefusals.querySelector("[data-workspace-network-refusals-status]");
          if (!statusEl) return;
          statusEl.className = error ? "cw-alert cw-alert--error" : "cw-alert";
          statusEl.setAttribute("role", error ? "alert" : "status");
          statusEl.textContent = text;
          statusEl.hidden = false;
        };
        if (button) button.setAttribute("aria-disabled", "true");
        try {
          const body = new URLSearchParams();
          for (const [key, value] of new FormData(form).entries()) {
            if (typeof value === "string") body.append(key, value);
          }
          const response = await fetch(endpoint.href, {
            method: "POST",
            credentials: "same-origin",
            headers: {
              Accept: "application/json",
              "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
            },
            body,
          });
          if (response.status === 401) {
            const target = new URL("/login", window.location.origin);
            target.searchParams.set("return_to", `${window.location.pathname}${window.location.search}`);
            window.location.replace(target.href);
            return;
          }
          let payload = null;
          try {
            payload = await response.json();
          } catch {
            payload = null;
          }
          if (response.ok && payload?.ok) {
            await refreshNetworkRefusals({
              text: payload.message || "Allowed. New refusals of it stop once the Sandbox enforces the new revision.",
              error: false,
            });
            return;
          }
          showStatus(payload?.error || "The policy could not be changed. Try again.", true);
        } catch {
          showStatus("The policy could not be changed. Try again.", true);
        } finally {
          button?.removeAttribute("aria-disabled");
        }
      });
    }
    const opener = (key) => overview.querySelector(`[data-workspace-detail-open="${key}"]`);
    const resizeDialog = document.getElementById("sandbox-resize");
    const resizeSlot = content.querySelector("[data-workspace-resize-slot]");
    let current = "";
    let embeddedResize = false;
    let resizeAnim;

    // Enhance Edit Sandbox overview into Create Sandbox parity: top pill strip
    // for Resources & Privacy, plus full-bleed hairline-divided rows with icons.
    const enhanceOverview = () => {
      const resourcesBtn = opener("resources");
      const privacyBtn = opener("privacy");
      let bar = null;
      if (resourcesBtn || privacyBtn) {
        bar = element("div");
        bar.dataset.launchBar = "";
        overview.prepend(bar);
      }
      if (resourcesBtn && bar) {
        const label = resourcesBtn.querySelector(".cw-sandbox-section-name")?.textContent?.trim() || copy.resources;
        const summaryEl = resourcesBtn.querySelector("[data-workspace-resources-summary]") || element("span");
        summaryEl.className = "";
        resourcesBtn.className = "cw-button cw-button--outline cw-button--pill cw-button--small";
        resourcesBtn.dataset.title = label;
        resourcesBtn.title = label;
        resourcesBtn.replaceChildren(makeIcon("cpu"), summaryEl);
        bar.append(resourcesBtn);
      }
      if (privacyBtn && bar) {
        const label = privacyBtn.querySelector(".cw-sandbox-section-name")?.textContent?.trim() || "Privacy";
        const privacyDetail = details.find((detail) => detail.dataset.workspaceDetail === "privacy");
        const isOrg = privacyDetail
          ? privacyDetail.querySelector('[name="visibility"]:checked')?.value === "organization"
          : (privacyBtn.textContent || "").toLowerCase().includes("organization");
        const iconSvg = makeIcon(isOrg ? "eye" : "eye-off");
        iconSvg.querySelector("use")?.setAttribute("data-workspace-privacy-icon", "");
        const textEl = privacyBtn.querySelector("[data-workspace-privacy-text]") || element("span");
        textEl.setAttribute("data-workspace-privacy-text", "");
        textEl.textContent = isOrg ? copy.organization : copy.private;
        privacyBtn.className = "cw-button cw-button--outline cw-button--pill cw-button--small";
        privacyBtn.dataset.title = label;
        privacyBtn.title = label;
        privacyBtn.replaceChildren(iconSvg, textEl);
        bar.append(privacyBtn);
      }
      const listButtons = [...overview.querySelectorAll(":scope > [data-workspace-detail-open]")];
      if (listButtons.length) {
        const list = element("div");
        list.dataset.workspaceSettingsList = "";
        const glyphs = {
          sources: "key",
          network: "network",
          mesh: "mesh",
          ports: "plug",
          tailscale: "tailscale",
          "inbound-channels": "chat",
          "identity-groups": "shield",
        };
        const connectivityKeys = new Set(["network", "mesh", "ports", "tailscale", "inbound-channels"]);
        const hasContextAboveConnectivity = Boolean(bar || opener("sources"));
        let insertedConnectivity = false;
        let insertedAccess = false;
        for (const button of listButtons) {
          const key = button.dataset.workspaceDetailOpen || "";
          if (hasContextAboveConnectivity && !insertedConnectivity && connectivityKeys.has(key)) {
            list.append(element("h3", "cw-label", copy.connectivity));
            insertedConnectivity = true;
          }
          if (hasContextAboveConnectivity && !insertedAccess && key === "identity-groups") {
            list.append(element("h3", "cw-label", copy.access));
            insertedAccess = true;
          }
          if (glyphs[key]) button.prepend(makeIcon(glyphs[key]));
          if (!button.querySelector(".cw-sandbox-section-chevron")) {
            const chev = makeIcon("chevron-right");
            chev.classList.add("cw-sandbox-section-chevron");
            button.append(chev);
          }
          list.append(button);
        }
        overview.append(list);
      }
    };
    enhanceOverview();

    // Match Create Sandbox's Credentials & secrets subpage: radio Profile list
    // driving the native <select> as the single form submission path.
    if (sources) {
      const profile = sources.querySelector('select[name="credential_profile"]');
      if (profile && !profile.hidden) {
        profile.after(optionList(profile, "profile_choice"));
        profile.closest(".cw-credential-panel")?.querySelector("h3")?.replaceChildren(copy.profile);
      }
    }

    const attachResize = () => {
      if (embeddedResize || !resizeDialog || !resizeSlot) return;
      const resizeContent = resizeDialog.querySelector("[data-resize-content]");
      const resizeActions = resizeDialog.querySelector(".cw-dialog-actions");
      if (!resizeContent || !resizeActions) return;
      const fallback = resizeSlot.querySelector("[data-workspace-resize-fallback]");
      if (fallback) fallback.hidden = true;
      resizeSlot.append(resizeContent, resizeActions);
      embeddedResize = true;
      resizeDialog.dispatchEvent(new Event("codewire:resize-embed-open"));
    };
    const detachResize = () => {
      if (!embeddedResize || !resizeDialog || !resizeSlot) return;
      const resizeContent = resizeSlot.querySelector("[data-resize-content]");
      const resizeActions = resizeSlot.querySelector(".cw-dialog-actions");
      if (resizeContent) resizeDialog.append(resizeContent);
      if (resizeActions) resizeDialog.append(resizeActions);
      const fallback = resizeSlot.querySelector("[data-workspace-resize-fallback]");
      if (fallback) fallback.hidden = false;
      embeddedResize = false;
      resizeDialog.dispatchEvent(new Event("codewire:resize-embed-close"));
    };

    const show = (key, { animate = true } = {}) => {
      const shouldAnimate = animate && dialog?.open && key !== current && !matchMedia("(prefers-reduced-motion: reduce)").matches;
      resizeAnim?.cancel();
      const before = shouldAnimate ? dialog.getBoundingClientRect().height : 0;
      if (current === "resources" && key !== "resources") detachResize();
      current = key;
      overview.hidden = Boolean(key);
      for (const detail of details) detail.hidden = detail.dataset.workspaceDetail !== key;
      if (key === "resources") attachResize();
      if (headerBack) headerBack.hidden = !key;
      if (headerTitle) {
        const activeOpener = key ? opener(key) : null;
        const activeDetail = key ? details.find((detail) => detail.dataset.workspaceDetail === key) : null;
        const fallbackTitle = headerTitle.dataset.defaultTitle || defaultTitle;
        headerTitle.textContent = key
          ? activeOpener?.dataset.title
            || activeOpener?.querySelector(".cw-sandbox-section-name")?.textContent?.trim()
            || activeDetail?.querySelector("h3")?.textContent?.trim()
            || fallbackTitle
          : fallbackTitle;
      }
      content.scrollTop = 0;
      if (shouldAnimate && before) {
        const after = dialog.getBoundingClientRect().height;
        if (after && before !== after) {
          resizeAnim = dialog.animate([{ height: `${before}px` }, { height: `${after}px` }], { duration: 160, easing: "ease-out" });
        }
      }
    };

    const goBack = () => {
      if (current === "resources" && embeddedResize) {
        const reviewBack = resizeDialog?.querySelector("[data-resize-back]:not([hidden])");
        if (reviewBack instanceof HTMLButtonElement) {
          reviewBack.click();
          return;
        }
      }
      const previous = current;
      show("");
      opener(previous)?.focus({ preventScroll: true });
    };

    const applyPending = () => {
      if (!overview.isConnected) return;
      const pendingDetail = content.dataset.workspaceInitialDetail || dialog?.dataset.pendingWorkspaceDetail || "";
      if (content.dataset.workspaceInitialDetail) content.dataset.workspaceInitialDetail = "";
      if (dialog?.dataset.pendingWorkspaceDetail) delete dialog.dataset.pendingWorkspaceDetail;
      if (pendingDetail && details.some((detail) => detail.dataset.workspaceDetail === pendingDetail)) {
        show(pendingDetail, { animate: false });
        (headerTitle || details.find((detail) => detail.dataset.workspaceDetail === pendingDetail)?.querySelector("h3"))?.focus({ preventScroll: true });
      } else {
        show("", { animate: false });
      }
    };

    if (dialogState) {
      dialogState.onBack = () => { if (overview.isConnected) goBack(); };
      dialogState.onOpen = applyPending;
      dialogState.onClose = () => { if (overview.isConnected) show("", { animate: false }); };
      dialogState.onEscape = (event) => {
        if (!overview.isConnected || !current || dialog?.querySelector(":popover-open, details.cw-menu[open], .cw-menu-panel details[open]")) return;
        event.stopPropagation();
        event.preventDefault();
        goBack();
      };
      dialogState.onBeforeSwap = (event) => {
        if (event.target === content) detachResize();
      };
    }

    overview.addEventListener("click", (event) => {
      const open = event.target.closest("[data-workspace-detail-open]");
      if (!open) return;
      const key = open.dataset.workspaceDetailOpen;
      show(key);
      (headerTitle || details.find((detail) => detail.dataset.workspaceDetail === key)?.querySelector("h3"))?.focus({ preventScroll: true });
    });
    for (const detail of details) {
      detail.querySelector("[data-workspace-detail-back]")?.addEventListener("click", goBack);
    }
    sources?.addEventListener("change", () => {
      if (sourcesValue) sourcesValue.textContent = sourcesSummary(sources);
    });
    network?.addEventListener("change", (event) => {
      if (event.target.name !== "network_policy") return;
      if (networkStatus) {
        networkStatus.hidden = true;
        networkStatus.textContent = "";
      }
      if (save) save.hidden = event.target.value === initial;
      if (summary) summary.textContent = event.target.closest("label").querySelector(".cw-sandbox-policy-copy span").textContent;
    });
    // Save network policy in place so open terminal/agent/desktop tabs on the
    // Sandbox page are never reloaded or torn down by a 303 form navigation.
    networkForm?.addEventListener("submit", async (event) => {
      if (!(networkForm instanceof HTMLFormElement)) return;
      event.preventDefault();
      if (save?.getAttribute("aria-disabled") === "true") return;
      let endpoint;
      try {
        endpoint = new URL(networkForm.action, window.location.origin);
      } catch {
        return;
      }
      if (endpoint.origin !== window.location.origin) return;
      const checked = network?.querySelector('[name="network_policy"]:checked');
      const selectedValue = checked instanceof HTMLInputElement ? checked.value : "";
      const selectedLabel = checked?.closest("label")?.querySelector(".cw-sandbox-policy-copy span")?.textContent?.trim() || "";
      const copy = networkPolicyCopy();
      if (save) save.setAttribute("aria-disabled", "true");
      if (networkStatus) {
        networkStatus.hidden = true;
        networkStatus.textContent = "";
      }
      try {
        const body = new URLSearchParams();
        for (const [key, value] of new FormData(networkForm).entries()) {
          if (typeof value === "string") body.append(key, value);
        }
        const response = await fetch(endpoint.href, {
          method: "POST",
          credentials: "same-origin",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
          },
          body,
        });
        if (response.status === 401) {
          const target = new URL("/login", window.location.origin);
          target.searchParams.set("return_to", `${window.location.pathname}${window.location.search}`);
          window.location.replace(target.href);
          return;
        }
        let payload = null;
        try {
          payload = await response.json();
        } catch {
          payload = null;
        }
        if (response.ok && payload?.ok) {
          initial = selectedValue;
          if (save) save.hidden = true;
          if (summary && selectedLabel) summary.textContent = selectedLabel;
          if (selectedLabel) {
            document.querySelectorAll("[data-sandbox-network-policy]").forEach((node) => {
              node.textContent = selectedLabel;
            });
          }
          if (networkStatus) {
            networkStatus.className = "cw-alert";
            networkStatus.setAttribute("role", "status");
            networkStatus.textContent = copy.saved;
            networkStatus.hidden = false;
          }
          void refreshNetworkRefusals();
          return;
        }
        if (networkStatus) {
          networkStatus.className = "cw-alert cw-alert--error";
          networkStatus.setAttribute("role", "alert");
          networkStatus.textContent = copy.failed;
          networkStatus.hidden = false;
        }
      } catch {
        if (networkStatus) {
          networkStatus.className = "cw-alert cw-alert--error";
          networkStatus.setAttribute("role", "alert");
          networkStatus.textContent = copy.failed;
          networkStatus.hidden = false;
        }
      } finally {
        save?.removeAttribute("aria-disabled");
      }
    });
    const privacy = details.find((detail) => detail.dataset.workspaceDetail === "privacy");
    const privacySave = privacy?.querySelector("[data-workspace-privacy-save]");
    const initialPrivacy = privacy?.querySelector('[name="visibility"]:checked')?.value;
    privacy?.addEventListener("change", (event) => {
      if (event.target.name !== "visibility") return;
      const isOrg = event.target.value === "organization";
      const orgName = privacy.dataset.orgName || "Organization";
      const hasPersonal = privacy.dataset.hasPersonalSources === "true";
      if (privacySave) privacySave.hidden = event.target.value === initialPrivacy;
      const icon = overview.querySelector("[data-workspace-privacy-icon]");
      const text = overview.querySelector("[data-workspace-privacy-text]");
      if (icon) setSpriteIcon(icon, isOrg ? "icon-eye" : "icon-eye-off");
      if (text) text.textContent = isOrg ? copy.organization : copy.private;
      const warning = privacy.querySelector("[data-workspace-privacy-warning]");
      const helper = privacy.querySelector("[data-workspace-privacy-helper]");
      const members = privacy.querySelector("[data-workspace-privacy-members]");
      const admins = privacy.querySelector("[data-workspace-privacy-admins]");
      if (warning) warning.hidden = !(isOrg && hasPersonal);
      if (helper) {
        helper.textContent = isOrg
          ? "Switching to Private immediately ends other members' active sessions on this Sandbox."
          : "Organization owners and admins can still see Private Sandboxes in billing and audit logs, and may Stop or Delete them, but cannot open sessions or edit settings.";
      }
      if (members) members.textContent = isOrg ? "Open, terminal, files, ports, start" : "No access unless explicitly granted";
      if (admins) admins.textContent = isOrg ? "Full access" : "Billing, audit logs, Stop and Delete only";
    });
    applyPending();
    const ports = content.querySelector("#sandbox-ports-content");
    const portsValue = overview.querySelector("[data-workspace-ports-summary]");
    const countPorts = () => {
      // The fragment is still loading until its list arrives.
      if (portsValue && ports?.querySelector(".cw-port-list")) portsValue.textContent = portsSummary(ports.querySelectorAll(".cw-port-row").length);
    };
    ports?.addEventListener("htmx:afterSwap", countPorts);
    for (const failure of ["htmx:responseError", "htmx:sendError", "htmx:timeout"]) {
      ports?.addEventListener(failure, (event) => {
        if (portsValue && event.detail?.elt === ports) portsValue.textContent = "Preview ports could not be loaded";
      });
    }
    countPorts();
  }

  const wire = () => {
    document.querySelectorAll(".cw-sandbox-settings").forEach(mount);
    document.querySelectorAll("#sandbox-settings-content").forEach(mountWorkspace);
  };
  const openInventorySettings = (trigger, { detail = "" } = {}) => {
    const dialog = document.getElementById("sandbox-ports");
    if (!(dialog instanceof HTMLDialogElement) || dialog.open) return false;
    const settingsUrl = trigger.dataset.settingsUrl || "";
    const name = (trigger.dataset.environmentName || "").trim();
    const openMenu = trigger.closest("details.cw-menu[open]");
    if (openMenu instanceof HTMLDetailsElement) openMenu.open = false;

    const headerTitle = dialog.querySelector("[data-workspace-settings-title]");
    const headerBack = dialog.querySelector("[data-workspace-back]");
    const baseTitle = name ? `Edit ${name}` : "Edit Machine";
    if (headerTitle) {
      headerTitle.dataset.defaultTitle = baseTitle;
      headerTitle.textContent = detail === "ports" ? "Ports" : baseTitle;
    }
    if (headerBack) headerBack.hidden = true;
    if (detail) dialog.dataset.pendingWorkspaceDetail = detail;
    else delete dialog.dataset.pendingWorkspaceDetail;

    if (settingsUrl && /^\/[a-z0-9][a-z0-9-]*\/[0-9a-f-]{36}\/_fragments\/sandbox-settings$/.test(settingsUrl)) {
      dialog.setAttribute("hx-get", settingsUrl);
      const content = dialog.querySelector("#sandbox-settings-content");
      if (content) {
        const loading = document.createElement("p");
        loading.setAttribute("role", "status");
        loading.textContent = detail === "ports" ? "Loading preview ports…" : "Loading Sandbox settings…";
        content.replaceChildren(loading);
      }
      window.htmx?.process(dialog);
    }

    document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog, opener: trigger } }));
    return true;
  };

  document.addEventListener("click", (event) => {
    const inventoryTrigger = event.target instanceof Element
      ? event.target.closest("[data-inventory-edit], [data-inventory-ports]")
      : null;
    if (inventoryTrigger instanceof HTMLButtonElement) {
      const detail = inventoryTrigger.hasAttribute("data-inventory-ports") ? "ports" : "";
      if (openInventorySettings(inventoryTrigger, { detail })) {
        event.preventDefault();
        return;
      }
    }
    const trigger = event.target instanceof Element ? event.target.closest("[data-open-workspace-detail]") : null;
    if (!trigger) return;
    const dialogId = trigger.dataset.dialogOpen;
    const dialog = dialogId ? document.getElementById(dialogId) : null;
    if (dialog) dialog.dataset.pendingWorkspaceDetail = trigger.dataset.openWorkspaceDetail;
  }, true);
  const reconcileAllAutoNames = (force = false) => {
    document.querySelectorAll("[data-environment-form]").forEach((form) => {
      autoNameForms.get(form)?.(force);
    });
  };
  document.addEventListener("htmx:afterSwap", (event) => {
    wire();
    const target = event.target instanceof Element ? event.target : null;
    if (target?.matches("[data-sandbox-rail], #environment-list")) reconcileAllAutoNames(false);
  });
  document.addEventListener("codewire:row-replaced", () => reconcileAllAutoNames(false));
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) reconcileAllAutoNames(true);
  });
  document.addEventListener("codewire:drawer-replaced", wire);
  wire();
  const params = new URLSearchParams(window.location.search);
  if (params.get("edit") === "1") {
    const dialog = document.getElementById("sandbox-ports");
    if (dialog instanceof HTMLDialogElement) {
      params.delete("edit");
      const query = params.toString();
      window.history.replaceState(window.history.state, "", `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`);
      const openEditDialog = () => {
        window.htmx?.process(dialog);
        document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog } }));
      };
      // htmx parses its config and processes the DOM on DOMContentLoaded.
      // Deferring until DOMContentLoaded guarantees codewire:dialog-open
      // fires after htmx has bound the dialog's hx-get trigger.
      if (document.readyState === "complete") {
        window.requestAnimationFrame(openEditDialog);
      } else {
        document.addEventListener("DOMContentLoaded", () => {
          window.requestAnimationFrame(openEditDialog);
        }, { once: true });
      }
    }
  }
})();
