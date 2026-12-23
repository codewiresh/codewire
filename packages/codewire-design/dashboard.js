const app = document.querySelector("[data-dashboard-app]");

const cwI18nStrings = {
  en: {
    copied: "Copied",
    cancel: "Cancel",
    deleting: "Deleting…",
    discardTitle: "Discard changes?",
    discardDesc: "Your unsaved changes will be lost. Keep editing to return to the form.",
    keepEditing: "Keep editing",
    discardChanges: "Discard changes",
    discardDraft: "Discard draft",
    loadingSandboxSettings: "Loading Sandbox settings…",
    paymentSubmitting: "Submitting payment…",
    paymentWaiting: "Waiting for payment confirmation…",
    paymentUpdatingBalance: "Updating your balance…",
    paymentRedirecting: "Redirecting to confirm payment…",
    paymentTimeout: "Payment is taking longer than expected. Refresh the page to check your balance before trying again.",
    paymentUnavailable: "The billing service is temporarily unavailable. Try again in a moment.",
    paymentButtonSubmitting: "Submitting…",
    paymentButtonWaiting: "Waiting…",
    paymentButtonUpdating: "Updating…",
    paymentBalanceUpdated: "Your balance has been updated.",
  },
  ja: {
    copied: "コピーしました",
    cancel: "キャンセル",
    deleting: "削除中…",
    discardTitle: "変更を破棄しますか？",
    discardDesc: "未保存の変更は失われます。フォームに戻るには「編集を続ける」を選択してください。",
    keepEditing: "編集を続ける",
    discardChanges: "変更を破棄",
    discardDraft: "下書きを破棄",
    loadingSandboxSettings: "サンドボックス設定を読み込み中…",
    paymentSubmitting: "お支払いを送信中…",
    paymentWaiting: "お支払いの確認を待っています…",
    paymentUpdatingBalance: "残高を更新しています…",
    paymentRedirecting: "お支払い確認ページへ移動しています…",
    paymentTimeout: "お支払いの確認に時間がかかっています。再試行する前にページを更新して残高をご確認ください。",
    paymentUnavailable: "請求サービスが一時的に利用できません。しばらくしてからもう一度お試しください。",
    paymentButtonSubmitting: "送信中…",
    paymentButtonWaiting: "確認中…",
    paymentButtonUpdating: "更新中…",
    paymentBalanceUpdated: "残高が更新されました。",
  },
  "zh-CN": {
    copied: "已复制",
    cancel: "取消",
    deleting: "正在删除…",
    discardTitle: "放弃更改？",
    discardDesc: "未保存的更改将会丢失。选择「继续编辑」以返回表单。",
    keepEditing: "继续编辑",
    discardChanges: "放弃更改",
    discardDraft: "放弃草稿",
    loadingSandboxSettings: "正在加载沙箱设置…",
    paymentSubmitting: "正在提交付款…",
    paymentWaiting: "正在等待付款确认…",
    paymentUpdatingBalance: "正在更新您的余额…",
    paymentRedirecting: "正在跳转以确认付款…",
    paymentTimeout: "付款确认耗时超出预期。重试前请刷新页面查看余额。",
    paymentUnavailable: "账单服务暂时不可用。请稍后重试。",
    paymentButtonSubmitting: "提交中…",
    paymentButtonWaiting: "确认中…",
    paymentButtonUpdating: "更新中…",
    paymentBalanceUpdated: "您的余额已更新。",
  },
};

function cwT(key) {
  const lang = document.documentElement.lang || "en";
  const table = cwI18nStrings[lang] || cwI18nStrings[lang.split("-")[0]] || cwI18nStrings.en;
  return table[key] || cwI18nStrings.en[key] || key;
}

(() => {
  "use strict";
  document.addEventListener("submit", (event) => {
    if (!(event.target instanceof HTMLFormElement) || !event.target.matches("form#sign-out, form[data-sign-out-current], form[data-sign-out]")) return;
    for (const storage of [window.sessionStorage, window.localStorage]) {
      try {
        const keys = [];
        for (let index = 0; index < storage.length; index += 1) {
          const key = storage.key(index);
          if (key?.startsWith("codewire.create-selections.v1:") || key?.startsWith("codewire.swr.v1:")) keys.push(key);
        }
        keys.forEach((key) => storage.removeItem(key));
        storage.removeItem("codewire.create-draft-actor.v1");
      } catch { /* Signing out must remain possible when storage is denied. */ }
    }
  }, true);
  // An acknowledged Create lands on the Sandboxes list or on the new
  // Sandbox's page with ?message=environment-created. Remove exactly the
  // draft whose submission environments.js marked, and nothing else.
  (() => {
    if (new URLSearchParams(window.location.search).get("message") !== "environment-created") return;
    const prefix = "codewire.create-selections.v1:";
    const pendingKey = `${prefix}pending-create`;
    try {
      const storage = window.sessionStorage;
      const marker = JSON.parse(storage.getItem(pendingKey) || "null");
      storage.removeItem(pendingKey);
      const exact = marker && typeof marker === "object" && !Array.isArray(marker) && Object.keys(marker).length === 3
        && ["key", "slug", "at"].every((key) => Object.hasOwn(marker, key));
      if (exact && typeof marker.key === "string" && marker.key.startsWith(prefix) && marker.key !== pendingKey
          && /^[a-z0-9][a-z0-9-]{0,62}$/.test(marker.slug)
          && Number.isSafeInteger(marker.at) && marker.at <= Date.now() && Date.now() - marker.at < 60 * 60 * 1000
          && new RegExp(`^/${marker.slug}/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/)?$`).test(window.location.pathname)) {
        storage.removeItem(marker.key);
      }
    } catch { /* A failed cleanup cannot change the acknowledged Create result. */ }
  })();
  const fieldHelp = (trigger) => {
    if (!(trigger instanceof HTMLButtonElement)) return null;
    const target = document.getElementById(trigger.getAttribute("popovertarget") || "");
    return target instanceof HTMLElement && target.matches("[data-field-help-popover]") ? target : null;
  };
  // Help triggers need no id: remember each open help's trigger by reference.
  const fieldHelpTriggers = new WeakMap();
  const fieldHelpPinned = new WeakSet();
  const fieldHelpExitPoints = new WeakMap();
  const positionFieldHelp = (trigger, help) => {
    const bounds = trigger.getBoundingClientRect();
    const measured = help.matches(":popover-open") ? help.getBoundingClientRect().width : 0;
    const width = measured > 0 ? measured : Math.min(288, window.innerWidth - 16);
    const alignEnd = trigger.dataset.popoverAlign === "end";
    const idealLeft = alignEnd ? bounds.right - width : bounds.left;
    help.style.left = `${Math.max(8, Math.min(idealLeft, window.innerWidth - width - 8))}px`;
    help.style.top = `${bounds.bottom + 8}px`;
    if (help.matches(":popover-open")) {
      const height = help.getBoundingClientRect().height;
      if (bounds.bottom + 8 + height > window.innerHeight - 8) {
        help.style.top = `${Math.max(8, bounds.top - height - 8)}px`;
      }
    }
  };
  const showFieldHelp = (trigger) => {
    const help = fieldHelp(trigger);
    if (!help || typeof help.showPopover !== "function") return;
    window.clearTimeout(fieldHelpHideTimer);
    fieldHelpExitPoints.delete(help);
    fieldHelpTriggers.set(help, trigger);
    positionFieldHelp(trigger, help);
    if (!help.matches(":popover-open")) help.showPopover();
    positionFieldHelp(trigger, help);
  };
  const cross2d = (p1, p2, p3) => (p1.x - p3.x) * (p2.y - p3.y) - (p2.x - p3.x) * (p1.y - p3.y);
  const pointInTriangle = (pt, v1, v2, v3) => {
    const d1 = cross2d(pt, v1, v2);
    const d2 = cross2d(pt, v2, v3);
    const d3 = cross2d(pt, v3, v1);
    return !(((d1 < 0) || (d2 < 0) || (d3 < 0)) && ((d1 > 0) || (d2 > 0) || (d3 > 0)));
  };
  const pointInSafeCone = (pt, exit, rect) => {
    const pad = 12;
    const left = rect.left - pad;
    const right = rect.right + pad;
    const top = rect.top - pad;
    const bottom = rect.bottom + pad;
    if (pt.x >= left && pt.x <= right && pt.y >= top && pt.y <= bottom) return true;
    const tl = { x: left, y: top };
    const tr = { x: right, y: top };
    const bl = { x: left, y: bottom };
    const br = { x: right, y: bottom };
    if (exit.y <= top && pointInTriangle(pt, exit, tl, tr)) return true;
    if (exit.y >= bottom && pointInTriangle(pt, exit, bl, br)) return true;
    if (exit.x <= left && pointInTriangle(pt, exit, tl, bl)) return true;
    if (exit.x >= right && pointInTriangle(pt, exit, tr, br)) return true;
    return false;
  };
  let fieldHelpHideTimer;
  const scheduleFieldHelpHide = (help, delayMs = 160) => {
    window.clearTimeout(fieldHelpHideTimer);
    fieldHelpHideTimer = window.setTimeout(() => {
      if (fieldHelpPinned.has(help)) return;
      const trigger = fieldHelpTriggers.get(help);
      if (help.matches(":popover-open") && !help.matches(":hover") &&
          !trigger?.matches(":hover") && !trigger?.matches(":focus-visible")) {
        fieldHelpExitPoints.delete(help);
        help.hidePopover();
      }
    }, delayMs);
  };
  const hideFieldHelpAfterPointerExit = (help, exitPoint = null) => {
    if (fieldHelpPinned.has(help)) return;
    if (exitPoint) {
      fieldHelpExitPoints.set(help, exitPoint);
      scheduleFieldHelpHide(help, 280);
    } else {
      fieldHelpExitPoints.delete(help);
      scheduleFieldHelpHide(help, 140);
    }
  };
  // A switch saves as soon as it changes; its form's own button saves it
  // without script.
  document.addEventListener("change", (event) => {
    const control = event.target;
    if (control instanceof HTMLInputElement && control.matches("[data-submit-on-change]")) control.form?.requestSubmit();
  });
  // Add credit: a chip or the Other field chooses the amount, and the button
  // names what it pays ("Pay €100"). Typing an amount clears the chips, and
  // a chip clears the field; without script the button reads "Pay" and an
  // amount typed in Other wins over a chip.
  const creditEuros = (text) => {
    const match = /^(\d{1,4})(?:\.(\d{1,2}))?$/.exec(text.trim());
    if (!match) return null;
    const cents = Number(match[1]) * 100 + Number((match[2] || "").padEnd(2, "0"));
    if (cents < 500 || cents > 100000) return null;
    return cents % 100 === 0 ? String(cents / 100) : (cents / 100).toFixed(2);
  };
  const syncAddCredit = (form, changed) => {
    if (form.dataset.submitting === "true" || form.getAttribute("aria-busy") === "true") return;
    const other = form.querySelector("[data-add-credit-other]");
    const chips = form.querySelectorAll('input[name="choice"]');
    if (changed === other && other.value.trim()) chips.forEach((chip) => { chip.checked = false; });
    if (changed instanceof HTMLInputElement && changed.name === "choice" && other) other.value = "";
    const typed = other?.value.trim() || "";
    const choice = form.querySelector('input[name="choice"]:checked');
    const euros = typed ? creditEuros(typed) : choice ? creditEuros(choice.value) : null;
    const submit = form.querySelector("[data-add-credit-submit]");
    if (submit) submit.textContent = euros ? `Pay $${euros}` : "Pay";
  };
  const setPaymentButtonBusy = (button, text, busy) => {
    if (!button) return;
    if (busy) {
      button.setAttribute("aria-disabled", "true");
      button.setAttribute("aria-busy", "true");
      const spinner = document.createElement("span");
      spinner.className = "cw-spinner";
      spinner.setAttribute("aria-hidden", "true");
      const label = document.createElement("span");
      label.textContent = text;
      button.replaceChildren(spinner, label);
    } else {
      button.removeAttribute("aria-disabled");
      button.removeAttribute("aria-busy");
    }
  };
  const setAddCreditStatus = (form, text) => {
    const status = form.querySelector("[data-add-credit-status]");
    if (!status) return;
    const label = status.querySelector("[data-add-credit-status-text]");
    status.hidden = !text;
    if (label) label.textContent = text || "";
    else status.textContent = text || "";
  };
  const setAddCreditError = (form, text) => {
    const error = form.querySelector("[data-add-credit-error]");
    if (!error) return;
    error.hidden = !text;
    error.textContent = text || "";
  };
  const safeAddCreditLocation = (location) => {
    if (typeof location !== "string" || !location) return null;
    try {
      const url = new URL(location, window.location.origin);
      if (url.origin === window.location.origin) return url.href;
      if (url.protocol === "https:" && (url.hostname === "invoice.stripe.com" || url.hostname === "checkout.stripe.com")) {
        return url.href;
      }
    } catch {
      return null;
    }
    return null;
  };
  const addCreditTimers = new WeakMap();
  const clearAddCreditTimers = (form) => {
    const state = addCreditTimers.get(form);
    if (!state) return;
    if (state.stageTimer) window.clearTimeout(state.stageTimer);
    if (state.timeoutTimer) window.clearTimeout(state.timeoutTimer);
    if (state.controller) state.controller.abort();
    addCreditTimers.delete(form);
  };
  const setAddCreditControlsDisabled = (form, disabled) => {
    form.querySelectorAll('input[name="choice"], [data-add-credit-other]').forEach((control) => {
      if (control instanceof HTMLInputElement) control.disabled = disabled;
    });
  };
  const restoreAddCreditForm = (form) => {
    clearAddCreditTimers(form);
    delete form.dataset.submitting;
    form.removeAttribute("aria-busy");
    setAddCreditControlsDisabled(form, false);
    setPaymentButtonBusy(form.querySelector("[data-add-credit-submit]"), "", false);
    setAddCreditStatus(form, "");
    syncAddCredit(form);
  };
  const addCreditForms = () => document.querySelectorAll("form[data-add-credit]");
  addCreditForms().forEach(syncAddCredit);
  // A live refresh swaps the Billing stack in with the button's no-script
  // text, so the button names the amount again (#6159), and completes any
  // pending credit toast once the stack has refreshed.
  document.addEventListener("htmx:afterSwap", (event) => {
    addCreditForms().forEach((form) => syncAddCredit(form));
    if (event.detail?.target?.id === "billing-stack" || event.detail?.elt?.id === "billing-stack") {
      const pending = document.querySelector("[data-billing-pending-toast]");
      if (pending instanceof HTMLElement) {
        pending.removeAttribute("data-billing-pending-toast");
        pending.classList.remove("cw-toast--pending");
        pending.textContent = cwT("paymentBalanceUpdated");
      }
    }
  });
  for (const type of ["change", "input"]) {
    document.addEventListener(type, (event) => {
      const form = event.target instanceof Element ? event.target.closest("form[data-add-credit]") : null;
      if (form instanceof HTMLFormElement) syncAddCredit(form, event.target);
    });
  }
  document.addEventListener("click", (event) => {
    const submit = event.target instanceof Element ? event.target.closest("form[data-add-credit] [data-add-credit-submit]") : null;
    if (submit instanceof HTMLElement && submit.getAttribute("aria-disabled") === "true") {
      event.preventDefault();
    }
  });
  // One purchase per click: a second submit while the first is on its way is
  // dropped (billing also never charges a resubmitted form twice). Enhanced
  // submission keeps keyboard focus on Pay, shows staged progress copy and a
  // spinner, and recovers cleanly on timeout or error.
  document.addEventListener("submit", async (event) => {
    const form = event.target;
    // With no card yet, billing-cards.js owns the form: Stripe's card form
    // opens under it first.
    if (!(form instanceof HTMLFormElement) || !form.matches("form[data-add-credit]:not([data-add-credit-new-card])")) return;
    if (form.dataset.submitting === "true") {
      event.preventDefault();
      return;
    }
    const action = form.getAttribute("action") || "";
    if (!action || action.startsWith("#")) return;
    event.preventDefault();
    const fields = new URLSearchParams();
    for (const [key, value] of new FormData(form).entries()) {
      if (typeof value === "string") fields.append(key, value);
    }
    const submit = form.querySelector("[data-add-credit-submit]");
    form.dataset.submitting = "true";
    form.setAttribute("aria-busy", "true");
    setAddCreditError(form, "");
    setAddCreditControlsDisabled(form, true);
    setPaymentButtonBusy(submit, cwT("paymentButtonSubmitting"), true);
    setAddCreditStatus(form, cwT("paymentSubmitting"));

    const controller = new AbortController();
    let timedOut = false;
    const state = {
      controller,
      stageTimer: window.setTimeout(() => {
        if (form.dataset.submitting !== "true") return;
        setPaymentButtonBusy(submit, cwT("paymentButtonWaiting"), true);
        setAddCreditStatus(form, cwT("paymentWaiting"));
      }, 1500),
      timeoutTimer: window.setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, 30000),
    };
    addCreditTimers.set(form, state);

    let navigating = false;
    try {
      const response = await fetch(action, {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        signal: controller.signal,
        headers: { Accept: "application/json" },
        body: fields,
      });
      const json = (response.headers.get("content-type") || "").startsWith("application/json");
      const answer = json ? await response.json().catch(() => ({})) : {};
      if (typeof answer.next_request === "string" && answer.next_request) {
        const requestInput = form.querySelector('input[name="request"]');
        if (requestInput instanceof HTMLInputElement) requestInput.value = answer.next_request;
      }
      if (!response.ok || typeof answer.error === "string") {
        const loginNext = response.status === 401 ? safeAddCreditLocation(answer.location) : null;
        if (loginNext) {
          navigating = true;
          window.location.assign(loginNext);
          return;
        }
        throw new Error(answer.error || cwT("paymentUnavailable"));
      }
      const next = safeAddCreditLocation(answer.location);
      if (!next) throw new Error(cwT("paymentUnavailable"));
      window.clearTimeout(state.stageTimer);
      window.clearTimeout(state.timeoutTimer);
      if (answer.external) {
        setPaymentButtonBusy(submit, cwT("paymentButtonWaiting"), true);
        setAddCreditStatus(form, cwT("paymentRedirecting"));
      } else {
        setPaymentButtonBusy(submit, cwT("paymentButtonUpdating"), true);
        setAddCreditStatus(form, cwT("paymentUpdatingBalance"));
      }
      navigating = true;
      window.location.assign(next);
    } catch (error) {
      const message = timedOut
        ? cwT("paymentTimeout")
        : (error instanceof Error && error.message && error.name !== "AbortError" ? error.message : cwT("paymentUnavailable"));
      setAddCreditError(form, message);
    } finally {
      if (!navigating) {
        restoreAddCreditForm(form);
      } else {
        state.controller = null;
        clearAddCreditTimers(form);
      }
    }
  });
  window.addEventListener("pageshow", () => {
    addCreditForms().forEach(restoreAddCreditForm);
  });
  // Ignore synthetic pointerover on a help trigger that slides under a stationary
  // cursor right after a click (e.g. a Create Sandbox drill-in transition) until
  // the pointer actually moves away from the click point.
  let fieldHelpPointerSuppressedAt = null;
  const fieldHelpMovedPastSuppression = (event) => {
    if (!fieldHelpPointerSuppressedAt) return true;
    if (Math.hypot(event.clientX - fieldHelpPointerSuppressedAt.x, event.clientY - fieldHelpPointerSuppressedAt.y) < 4) return false;
    fieldHelpPointerSuppressedAt = null;
    return true;
  };
  document.addEventListener("pointerup", (event) => {
    if (event.pointerType !== "mouse") return;
    fieldHelpPointerSuppressedAt = { x: event.clientX, y: event.clientY };
  }, true);
  document.addEventListener("pointerover", (event) => {
    if (event.pointerType !== "mouse" || !(event.target instanceof Element)) return;
    const popover = event.target.closest("[data-field-help-popover]");
    if (popover) {
      window.clearTimeout(fieldHelpHideTimer);
      fieldHelpExitPoints.delete(popover);
      return;
    }
    const trigger = event.target.closest("[data-field-help-trigger]");
    if (trigger && !(event.relatedTarget instanceof Node && trigger.contains(event.relatedTarget))) {
      if (!fieldHelpMovedPastSuppression(event)) return;
      const help = fieldHelp(trigger);
      if (help && !fieldHelpPinned.has(help)) showFieldHelp(trigger);
    }
  });
  document.addEventListener("pointerout", (event) => {
    if (event.pointerType !== "mouse" || !(event.target instanceof Element)) return;
    const target = event.target.closest("[data-field-help-trigger], [data-field-help-popover]");
    if (!target || (event.relatedTarget instanceof Node && target.contains(event.relatedTarget))) return;
    const isTrigger = target.matches("[data-field-help-trigger]");
    const help = isTrigger ? fieldHelp(target) : target;
    if (!help) return;
    if (isTrigger) {
      hideFieldHelpAfterPointerExit(help, { x: event.clientX, y: event.clientY });
    } else {
      hideFieldHelpAfterPointerExit(help);
    }
  });
  document.addEventListener("pointermove", (event) => {
    if (event.pointerType !== "mouse") return;
    fieldHelpMovedPastSuppression(event);
    const help = document.querySelector("[data-field-help-popover]:popover-open");
    if (!help || fieldHelpPinned.has(help)) return;
    const exit = fieldHelpExitPoints.get(help);
    if (!exit) return;
    const trigger = fieldHelpTriggers.get(help);
    if (help.matches(":hover") || trigger?.matches(":hover")) {
      window.clearTimeout(fieldHelpHideTimer);
      fieldHelpExitPoints.delete(help);
      return;
    }
    const pt = { x: event.clientX, y: event.clientY };
    if (pointInSafeCone(pt, exit, help.getBoundingClientRect())) {
      scheduleFieldHelpHide(help, 280);
    } else {
      fieldHelpExitPoints.delete(help);
      scheduleFieldHelpHide(help, 120);
    }
  });
  document.addEventListener("focusin", (event) => {
    const trigger = event.target instanceof Element && event.target.closest("[data-field-help-trigger]");
    if (trigger?.matches(":focus-visible")) showFieldHelp(trigger);
  });
  document.addEventListener("focusout", (event) => {
    const trigger = event.target instanceof Element && event.target.closest("[data-field-help-trigger]");
    const help = fieldHelp(trigger);
    if (help) hideFieldHelpAfterPointerExit(help);
  });
  document.addEventListener("click", (event) => {
    const trigger = event.target instanceof Element && event.target.closest("[data-field-help-trigger]");
    const help = fieldHelp(trigger);
    if (!help) return;
    event.preventDefault();
    if (help.matches(":popover-open") && fieldHelpPinned.has(help) && fieldHelpTriggers.get(help) === trigger) {
      fieldHelpPinned.delete(help);
      fieldHelpExitPoints.delete(help);
      help.hidePopover();
      return;
    }
    fieldHelpPinned.add(help);
    showFieldHelp(trigger);
    window.requestAnimationFrame(() => { if (help.matches(":popover-open")) positionFieldHelp(trigger, help); });
  });
  document.addEventListener("toggle", (event) => {
    const help = event.target;
    if (help instanceof HTMLElement && help.matches("[data-field-help-popover]") && event.newState === "closed") {
      fieldHelpPinned.delete(help);
      fieldHelpExitPoints.delete(help);
    }
  }, true);
  document.addEventListener("scroll", () => {
    const help = document.querySelector("[data-field-help-popover]:popover-open");
    if (!help) return;
    const trigger = fieldHelpTriggers.get(help);
    if (trigger?.getClientRects().length) positionFieldHelp(trigger, help);
    else help.hidePopover();
  }, true);
  // Native dialogs own focus trapping and Escape. Keep only presentation state
  // here: no form values, credentials, terminal output or capabilities.
  const dialogOpeners = new WeakMap();
  const dialogReturnFocus = new WeakMap();
  const initializedDialogs = new WeakSet();
  const dialogVersions = new WeakMap();
  const dialogRequests = new WeakMap();
  const dialogRequestSequences = new WeakMap();
  const structuralEdits = new WeakSet();
  const submittedForms = new WeakSet();
  const currentDialogRequest = (request) => request?.dialog.open
    && dialogVersions.get(request.dialog) === request.version
    && dialogRequestSequences.get(request.target) === request.sequence;
  const guardedControls = (dialog) => Array.from(dialog.querySelectorAll("form[data-dirty-guard] input, form[data-dirty-guard] textarea, form[data-dirty-guard] select"))
    .filter((control) => !control.disabled && !control.readOnly
      && !["hidden", "submit", "button", "reset"].includes(control.type)
      && (!control.hasAttribute("form") || control.form?.matches("form[data-dirty-guard]")));
  // Reset only a detached select, never the owner's form or authority fields.
  // Native reset handles implicit first options, optgroups and single/multiple.
  const defaultSelect = (control) => {
    const copy = control.cloneNode(true);
    const form = document.createElement("form");
    form.append(copy);
    form.reset();
    return copy;
  };
  const isDirty = (dialog) => Array.from(dialog.querySelectorAll("form[data-dirty-guard]")).some((form) => structuralEdits.has(form)) || guardedControls(dialog).some((control) => {
    if (control instanceof HTMLSelectElement) {
      const baseline = defaultSelect(control);
      return Array.from(control.options).some((option, index) => option.selected !== baseline.options[index].selected);
    }
    if (["checkbox", "radio"].includes(control.type)) return control.checked !== control.defaultChecked;
    return control.value !== control.defaultValue;
  });
  const discardEdits = (dialog, preserveDraft = false) => {
    // Invalidate asynchronous Restore/autosave before making the DOM pristine.
    dialog.dispatchEvent(new CustomEvent("codewire:discard-edits", { bubbles: true, detail: { preserveDraft } }));
    const affectedDialogs = Array.from(dialog.querySelectorAll("dialog[data-dialog]"));
    if (dialog instanceof HTMLDialogElement) affectedDialogs.push(dialog);
    affectedDialogs.forEach((owner) => dialogVersions.set(owner, (dialogVersions.get(owner) || 0) + 1));
    guardedControls(dialog).forEach((control) => {
      if (control instanceof HTMLSelectElement) {
        const baseline = defaultSelect(control);
        Array.from(control.options).forEach((option, index) => { option.selected = baseline.options[index].selected; });
      } else if (["checkbox", "radio"].includes(control.type)) control.checked = control.name === "confirm_reconnect" ? false : control.defaultChecked;
      else control.value = control.defaultValue;
    });
    dialog.querySelectorAll("form[data-dirty-guard]").forEach((form) => structuralEdits.delete(form));
    // Removed rows cannot be reconstructed without keeping private snapshots.
    // The next Create opener must fetch a fresh authoritative form instead.
    if (dialog.matches("[data-drawer]")) dialog.dataset.formDiscarded = "true";
  };
  let discardPrompt;
  let pendingDiscard;
  const clearPrivate = (dialog) => dialog.querySelectorAll("[data-dialog-private]").forEach((control) => {
    if (control instanceof HTMLInputElement || control instanceof HTMLTextAreaElement) {
      control.value = "";
      control.defaultValue = "";
    }
  });
  const cancelDiscard = () => {
    const pending = pendingDiscard;
    pendingDiscard = null;
    pending?.observer.disconnect();
    if (discardPrompt?.open) discardPrompt.close();
    if (pending?.owner.isConnected && (pending.owner.open || pending.owner.matches("[data-drawer]:not([hidden])"))
      && pending.focus instanceof HTMLElement && pending.focus.isConnected) {
      pending.focus.focus({ preventScroll: true });
    }
  };
  const draftNodes = "form, input, textarea, select, option, optgroup";
  const replacesDraft = (owner, records) => !owner.isConnected
    || records.some((record) => owner.contains(record.target)
      && [...record.addedNodes, ...record.removedNodes].some((node) => node instanceof Element
        && (node.matches(draftNodes) || node.querySelector(draftNodes))));
  // keepDraft is null for an ordinary form. A dirty Create whose draft is saved
  // in this tab passes { incomplete, detour }: leaving can keep that draft or
  // discard it. A Settings detour carries the draft handle, so it only keeps.
  const guardClose = (owner, perform, keepDraft = null) => {
    if (!isDirty(owner)) { perform(); return; }
    if (pendingDiscard) return;
    if (!discardPrompt) {
      discardPrompt = document.createElement("dialog");
      discardPrompt.className = "cw-dialog cw-discard-dialog";
      discardPrompt.setAttribute("aria-label", "Discard changes?");
      const header = document.createElement("header");
      header.className = "cw-dialog-header";
      const title = document.createElement("h2");
      title.textContent = cwT("discardTitle");
      const closeBtn = document.createElement("button");
      closeBtn.type = "button";
      closeBtn.className = "cw-icon-button cw-dialog-close";
      closeBtn.setAttribute("aria-label", "Close");
      const closeIcon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      closeIcon.setAttribute("class", "cw-icon");
      closeIcon.setAttribute("aria-hidden", "true");
      const closeUse = document.createElementNS("http://www.w3.org/2000/svg", "use");
      closeUse.setAttribute("href", "/assets/codewire/icons-v2.svg#icon-close");
      closeIcon.append(closeUse);
      closeBtn.append(closeIcon);
      closeBtn.addEventListener("click", cancelDiscard);
      header.append(title, closeBtn);
      const description = document.createElement("p");
      description.className = "cw-dialog-body";
      description.textContent = cwT("discardDesc");
      const actions = document.createElement("footer");
      actions.className = "cw-dialog-actions";
      const keep = document.createElement("button");
      keep.type = "button";
      keep.className = "cw-button cw-button--outline";
      keep.textContent = cwT("keepEditing");
      keep.autofocus = true;
      const discard = document.createElement("button");
      discard.type = "button";
      discard.className = "cw-button cw-danger-button";
      discard.textContent = cwT("discardChanges");
      const save = document.createElement("button");
      save.type = "button";
      save.className = "cw-button";
      save.dataset.saveDraft = "";
      save.hidden = true;
      const keepEditing = cancelDiscard;
      keep.addEventListener("click", keepEditing);
      discardPrompt.addEventListener("cancel", (event) => { event.preventDefault(); keepEditing(); });
      let backdropPress = false;
      const outside = (event) => {
        const bounds = discardPrompt.getBoundingClientRect();
        return event.target === discardPrompt && (event.clientX < bounds.left || event.clientX > bounds.right
          || event.clientY < bounds.top || event.clientY > bounds.bottom);
      };
      discardPrompt.addEventListener("pointerdown", (event) => { backdropPress = outside(event); });
      discardPrompt.addEventListener("click", (event) => {
        if (backdropPress && outside(event)) keepEditing();
        backdropPress = false;
      });
      const leave = (preserveDraft) => {
        const pending = pendingDiscard;
        // HTMX may replace the form or its controls while confirmation is
        // open. Never apply an old dismissal decision to that new draft.
        // Autosave/status text updates do not replace the user's draft.
        if (!pending || replacesDraft(pending.owner, pending.observer.takeRecords())) {
          cancelDiscard();
          return;
        }
        pendingDiscard = null;
        pending.observer.disconnect();
        discardPrompt.close();
        if (pending?.owner.isConnected && (pending.owner.open || pending.owner.matches("[data-drawer]:not([hidden])"))) {
          discardEdits(pending.owner, preserveDraft);
          pending.perform();
        }
      };
      discard.addEventListener("click", () => leave(false));
      save.addEventListener("click", () => leave(true));
      actions.append(keep, discard, save);
      discardPrompt.append(header, description, actions);
      document.body.append(discardPrompt);
    }
    const title = discardPrompt.querySelector(".cw-dialog-header h2");
    const description = discardPrompt.querySelector(".cw-dialog-body");
    const discard = discardPrompt.querySelector(".cw-danger-button");
    const save = discardPrompt.querySelector("[data-save-draft]");
    const heading = keepDraft ? "Leave Create Machine?" : "Discard changes?";
    discardPrompt.setAttribute("aria-label", heading);
    if (title) title.textContent = heading;
    if (description) description.textContent = !keepDraft
      ? "Your changes will be discarded. Keep editing to return to the form."
      : keepDraft.incomplete
        ? "Your draft is saved in this tab, except a repository URL that may contain credentials. You will need to re-enter that URL when you return."
        : keepDraft.detour
          ? "Your draft is saved in this tab. Return here to restore it after managing settings."
          : "Your draft is saved in this tab and comes back when you open Create Machine again.";
    if (discard) {
      discard.hidden = !!keepDraft?.detour;
      discard.textContent = keepDraft ? cwT("discardDraft") : cwT("discardChanges");
    }
    if (save) {
      save.hidden = !keepDraft;
      save.textContent = keepDraft?.incomplete ? "Leave without repository URL" : "Save draft and leave";
    }
    const observer = new MutationObserver((records) => {
      if (pendingDiscard?.owner === owner && replacesDraft(owner, records)) cancelDiscard();
    });
    pendingDiscard = { owner, perform, focus: document.activeElement, observer };
    observer.observe(document.body, { childList: true, subtree: true });
    discardPrompt.showModal();
  };
  const closeDialog = (dialog) => guardClose(dialog, () => { clearPrivate(dialog); dialog.close(); });
  const navigationEligible = (owner) => owner?.isConnected
    && owner.getAttribute("aria-busy") !== "true"
    && !Array.from(owner.querySelectorAll("form[data-dirty-guard]")).some((form) => submittedForms.has(form));
  const navigationOwner = () => {
    const owners = document.querySelectorAll("dialog[data-dialog][open], [data-drawer]:not([hidden])");
    return Array.from(owners).find((owner) => navigationEligible(owner) && isDirty(owner));
  };
  document.addEventListener("codewire:form-structure-edited", (event) => {
    const form = event.target instanceof Element ? event.target.closest("form[data-dirty-guard]") : null;
    if (form) structuralEdits.add(form);
  });
  document.addEventListener("codewire:dirty-navigation-query", (event) => {
    const owner = event.detail?.owner || navigationOwner();
    if (navigationEligible(owner) && isDirty(owner)) event.preventDefault();
  });
  document.addEventListener("codewire:guard-navigation", (event) => {
    const owner = event.detail?.owner || navigationOwner();
    if (navigationEligible(owner) && isDirty(owner)) {
      event.preventDefault();
      // Create saves its draft in this tab as it changes, so every way out of
      // a dirty Create (Close, Escape, Back, a link) can keep that draft.
      const detour = !!event.detail?.preserveCreateDraft;
      const save = { saved: false };
      if (owner.querySelector("[data-environment-form]"))
        owner.dispatchEvent(new CustomEvent("codewire:save-create-draft", { bubbles: true, detail: save }));
      if (detour && !save.saved) return;
      guardClose(owner, event.detail.perform, save.saved ? { incomplete: !!save.incomplete, detour } : null);
    }
  });
  document.addEventListener("submit", (event) => {
    if (event.target instanceof HTMLFormElement && event.target.matches("[data-dirty-guard]")) submittedForms.add(event.target);
  }, true);
  document.addEventListener("htmx:afterRequest", (event) => {
    const form = event.detail?.elt?.closest("form");
    if (form) submittedForms.delete(form);
  });
  window.addEventListener("beforeunload", (event) => {
    if (!navigationOwner()) return;
    event.preventDefault();
    event.returnValue = "";
  });
  document.addEventListener("click", (event) => {
    const link = event.target instanceof Element ? event.target.closest("a[href]") : null;
    if (!(link instanceof HTMLAnchorElement) || event.defaultPrevented || event.button !== 0
      || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || link.hasAttribute("download")
      || (link.target && link.target !== "_self") || link.matches("[data-drawer-close]")) return;
    if (link.matches("[data-drawer-trigger]")) {
      const drawer = document.querySelector("[data-drawer]");
      const rendered = drawer?.getAttribute("data-create-url");
      if (rendered && drawer.dataset.formDiscarded !== "true") {
        const local = new URL(rendered, location.origin);
        const requested = new URL(link.href, location.origin);
        if (local.pathname === requested.pathname && local.search === requested.search) return;
      }
    }
    const target = new URL(link.href, location.href);
    if (!["http:", "https:"].includes(target.protocol)
      || (target.hash && target.origin === location.origin && target.pathname === location.pathname && target.search === location.search)) return;
    if (!document.dispatchEvent(new CustomEvent("codewire:guard-navigation", {
      cancelable: true, detail: { perform: () => location.assign(target.href), preserveCreateDraft: link.hasAttribute("data-create-draft-setup") },
    }))) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }, true);
  const openDialog = (dialog, opener = document.activeElement) => {
    if (!(dialog instanceof HTMLDialogElement) || dialog.open) return;
    const previous = opener instanceof Element ? opener.closest("dialog[data-dialog]") : null;
    const nestedInPrevious = Boolean(previous?.open && previous.contains(dialog));
    const originalOpener = previous && !nestedInPrevious ? dialogOpeners.get(previous) : opener;
    const show = () => {
      const returnFocus = dialogReturnFocus.get(dialog);
      if (previous?.open && !nestedInPrevious) {
        dialogReturnFocus.set(previous, opener);
        clearPrivate(previous);
        previous.close();
      }
      dialogOpeners.set(dialog, originalOpener);
      dialogVersions.set(dialog, (dialogVersions.get(dialog) || 0) + 1);
      dialog.showModal();
      if (opener instanceof Element && opener.matches("[data-dialog-back]")
        && returnFocus instanceof HTMLElement && dialog.contains(returnFocus)) {
        returnFocus.focus({ preventScroll: true });
      }
      dialog.dispatchEvent(new Event("codewire:dialog-open", { bubbles: !nestedInPrevious }));
    };
    if (previous?.open && !nestedInPrevious) guardClose(previous, show);
    else show();
  };

  const closeOpenMenuInDialog = (dialog) => {
    const openMenu = Array.from(dialog.querySelectorAll("details.cw-menu[open], details.cw-account-menu[open], .cw-menu-panel details[open]")).at(-1);
    if (!openMenu) return false;
    openMenu.removeAttribute("open");
    openMenu.querySelector(":scope > summary")?.focus({ preventScroll: true });
    return true;
  };

  // Any open modal <dialog> (with or without data-dialog) closes a nested open
  // menu on Escape before the dialog's own cancel/close runs.
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || event.defaultPrevented) return;
    const topmost = Array.from(document.querySelectorAll("dialog:modal")).at(-1);
    if (!(topmost instanceof HTMLDialogElement)) return;
    if (topmost.querySelector(":popover-open")) return;
    if (closeOpenMenuInDialog(topmost)) {
      event.preventDefault();
      event.stopPropagation();
    }
  }, true);

  const initializeDialogs = (root = document) => {
    const dialogs = Array.from(root.querySelectorAll?.("dialog[data-dialog]") || []);
    if (root instanceof HTMLDialogElement && root.matches("[data-dialog]")) dialogs.unshift(root);
    dialogs.forEach((dialog) => {
      if (initializedDialogs.has(dialog)) return;
      initializedDialogs.add(dialog);
      let backdropPress = false;
      const outside = (event) => {
        const bounds = dialog.getBoundingClientRect();
        return event.target === dialog && (event.clientX < bounds.left || event.clientX > bounds.right
          || event.clientY < bounds.top || event.clientY > bounds.bottom);
      };
      dialog.addEventListener("pointerdown", (event) => { backdropPress = outside(event); });
      dialog.addEventListener("click", (event) => {
        // Dragging from a form field onto the backdrop must not discard a form.
        if (backdropPress && outside(event)) closeDialog(dialog);
        backdropPress = false;
      });
      dialog.addEventListener("keydown", (event) => {
        if (event.key !== "Escape" || event.defaultPrevented || dialog.querySelector(":popover-open")) return;
        if (closeOpenMenuInDialog(dialog)) {
          event.preventDefault();
          event.stopImmediatePropagation();
        }
      });
      dialog.addEventListener("cancel", (event) => {
        event.preventDefault();
        if (closeOpenMenuInDialog(dialog)) return;
        closeDialog(dialog);
      });
      dialog.addEventListener("close", () => {
        if (dialog.open) return;
        if (pendingDiscard?.owner === dialog) cancelDiscard();
        dialogVersions.set(dialog, (dialogVersions.get(dialog) || 0) + 1);
        clearPrivate(dialog);
        const opener = dialogOpeners.get(dialog);
        dialogOpeners.delete(dialog);
        // A chooser may have switched directly to another dialog. Do not steal
        // focus from that dialog when the queued close event is delivered,
        // unless this was a nested confirmation closing back to its parent.
        const remainingModal = document.querySelector("dialog:modal");
        if (opener instanceof HTMLElement && opener.isConnected
          && (!remainingModal || remainingModal.contains(opener))) {
          opener.focus({ preventScroll: true });
        }
      });
      if (dialog.hasAttribute("data-dialog-auto-open") && !document.querySelector("dialog:modal")) openDialog(dialog);
    });
  };

  const stopMetadata = (trigger) => {
    const { environmentId, environmentName, listSearch = "", listState = "" } = trigger.dataset;
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(environmentId || "")
      || !environmentName || environmentName.length > 512
      || /[\u0000-\u001f\u007f]/.test(environmentName + listSearch)
      || Array.from(listSearch).length > 128
      || !["", "all", "running", "stopped", "pending", "creating", "starting", "stopping", "error", "destroyed"].includes(listState)) return null;
    return { environment_id: environmentId, name: environmentName, list_search: listSearch, list_state: listState };
  };
  const initializeStopButtons = (root = document) => {
    const dialog = document.querySelector("[data-inventory-stop-dialog]");
    if (!(dialog instanceof HTMLDialogElement)) return;
    root.querySelectorAll?.("[data-inventory-stop]").forEach((trigger) => {
      if (!(trigger instanceof HTMLButtonElement) || !stopMetadata(trigger)) return;
      trigger.hidden = false;
      const fallback = trigger.parentElement?.querySelector("[data-inventory-stop-fallback]");
      if (fallback) fallback.hidden = true;
    });
  };
  initializeDialogs();
  initializeStopButtons();
  // Navigation (including a successful native POST) must not leave write-only
  // values in a retained BFCache document. Do not clear them on failed submits.
  window.addEventListener("pagehide", () => {
    cancelDiscard();
    document.querySelectorAll("dialog[data-dialog]").forEach(clearPrivate);
  });
  document.addEventListener("htmx:beforeRequest", (event) => {
    const dialog = event.detail?.target?.closest("dialog[data-dialog]");
    if (!(dialog instanceof HTMLDialogElement)) return;
    const target = event.detail.target;
    const sequence = (dialogRequestSequences.get(target) || 0) + 1;
    dialogRequestSequences.set(target, sequence);
    dialogRequests.set(event.detail.xhr, { dialog, target, sequence, version: dialogVersions.get(dialog) });
    // Keep Close available, but don't allow stale forms to submit while their
    // fresh state or a mutation acknowledgement is still in flight.
    target.inert = true;
    target.setAttribute("aria-busy", "true");
    const error = dialog.querySelector("[data-dialog-load-error]");
    if (error) error.hidden = true;
  });
  document.addEventListener("htmx:beforeSwap", (event) => {
    const request = dialogRequests.get(event.detail?.xhr);
    if (request && !currentDialogRequest(request)) {
      event.detail.shouldSwap = false;
    }
  });
  document.addEventListener("htmx:beforeOnLoad", (event) => {
    const request = dialogRequests.get(event.detail?.xhr);
    if (request && !currentDialogRequest(request)) {
      // HTMX handles redirect/refresh headers before beforeSwap. A late response
      // for a dismissed dialog must not navigate or replace this document.
      event.preventDefault();
    }
  });
  document.addEventListener("htmx:afterRequest", (event) => {
    const request = dialogRequests.get(event.detail?.xhr);
    if (!currentDialogRequest(request)) return;
    request.target.removeAttribute("aria-busy");
    const status = event.detail.xhr.status;
    request.target.inert = !((status >= 200 && status < 300) || status === 422);
  });
  const dialogRequestError = (event) => {
    const request = dialogRequests.get(event.detail?.xhr);
    if (!currentDialogRequest(request)) return;
    const error = request.dialog.querySelector("[data-dialog-load-error]");
    if (error) error.hidden = false;
  };
  document.addEventListener("htmx:sendError", dialogRequestError);
  document.addEventListener("htmx:responseError", dialogRequestError);
  document.addEventListener("htmx:timeout", dialogRequestError);
  document.addEventListener("codewire:open-dialog", (event) => {
    const dialog = event.detail?.dialog;
    if (dialog instanceof HTMLDialogElement && dialog.matches("dialog[data-dialog]")) {
      initializeDialogs(dialog);
      openDialog(dialog, event.detail?.opener || document.activeElement);
    }
  });
  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const stopTrigger = target?.closest("[data-inventory-stop]");
    if (stopTrigger instanceof HTMLButtonElement) {
      const dialog = document.querySelector("[data-inventory-stop-dialog]");
      if (!(dialog instanceof HTMLDialogElement) || dialog.open) return;
      const metadata = stopMetadata(stopTrigger);
      if (!metadata) return;
      const form = dialog.querySelector("form");
      const name = dialog.querySelector("[data-inventory-stop-name]");
      const controls = ["environment_id", "list_search", "list_state"].map((key) => form?.elements.namedItem(key));
      if (!name || !controls.every((control) => control instanceof HTMLInputElement)) return;
      event.preventDefault();
      controls.forEach((control) => { control.value = metadata[control.name]; });
      name.textContent = metadata.name;
      openDialog(dialog, stopTrigger);
      return;
    }
    const trigger = target?.closest("[data-dialog-open]");
    if (trigger instanceof HTMLButtonElement) {
      const dialog = document.getElementById(trigger.dataset.dialogOpen);
      if (dialog?.matches("dialog[data-dialog]")) {
        event.preventDefault();
        openDialog(dialog, trigger);
      }
    } else if (target?.closest("[data-dialog-close]")) {
      const dialog = target.closest("dialog[data-dialog]");
      if (dialog instanceof HTMLDialogElement) {
        event.preventDefault();
        closeDialog(dialog);
      }
    }
  });
  document.addEventListener("htmx:afterSwap", (event) => {
    const root = event.target instanceof Element ? event.target : document;
    initializeDialogs(root);
    initializeStopButtons(root);
  });
  // A live update replaces one Sandboxes row outside htmx's swap (#4762).
  document.addEventListener("codewire:row-replaced", (event) => {
    if (!(event.target instanceof Element)) return;
    initializeDialogs(event.target);
    initializeStopButtons(event.target);
  });
})();

const nameToSlug = (name) => name
  .toLowerCase()
  .replace(/[^a-z0-9]+/g, "-")
  .replace(/^-+|-+$/g, "")
  .slice(0, 48);

const initializeSlugSuggestion = (root = document) => {
  const source = root.querySelector?.("[data-slug-source]");
  const target = root.querySelector?.("[data-slug-target]");
  if (source && target) target.dataset.suggested = nameToSlug(source.value);
};

initializeSlugSuggestion();

document.addEventListener("input", (event) => {
  const target = event.target instanceof HTMLInputElement ? event.target : null;
  if (target?.matches("[data-slug-source]")) {
    const slug = document.querySelector("[data-slug-target]");
    if (!(slug instanceof HTMLInputElement)) return;
    const previous = slug.dataset.suggested || "";
    const suggested = nameToSlug(target.value);
    if (!slug.value || slug.value === previous) slug.value = suggested;
    slug.dataset.suggested = suggested;
  } else if (target?.matches("[data-slug-target]")) {
    target.value = target.value.toLowerCase();
  }
});

document.addEventListener("htmx:afterSwap", (event) => {
  const target = event.target instanceof Element ? event.target : document;
  initializeSlugSuggestion(target);
});

// The Sandbox rail is rendered twice, in the desktop sidebar and in the
// mobile drawer, and CSS shows at most one. It makes no request of its own:
// the copy on screen refreshes when the live stream says a Sandbox changed or
// asks for a resync (#4762; private-docs designs/live-updates.md §3a), at
// most once a second: at once, then once more a second later if the burst
// went on, so it follows a long change and still ends on its last state. A
// copy that is still loading, or that missed an update while hidden,
// refreshes when the drawer opens or the tab returns.
(() => {
  "use strict";
  const THROTTLE_MS = 1000;
  const SWR_ROOT_PREFIX = "codewire.swr.v1:";
  const SWR_TTL_MS = 24 * 60 * 60 * 1000;
  const SWR_MAX_BYTES = 128 * 1024;
  const rails = () => Array.from(document.querySelectorAll("[data-sandbox-rail]"));
  const stale = (rail) => rail.dataset.railLoading === "true" || rail.dataset.railStale === "true";
  const railSlug = (rail) => rail.closest(".cw-console-sandboxes")?.dataset.railSlug || "";
  const currentActor = () =>
    (document.querySelector("[data-account-id]")?.getAttribute("data-account-id")
      || document.querySelector("[data-create-draft-actor]")?.getAttribute("data-create-draft-actor")
      || "").trim();
  const swrRailKey = (slug, actor) =>
    actor ? `${SWR_ROOT_PREFIX}actor:${actor}:rail:${slug}` : `${SWR_ROOT_PREFIX}rail:${slug}`;
  // Evict any SWR entries belonging to a different actor (or legacy unscoped
  // keys) before hydrating so a shared browser never leaks private sandboxes
  // across accounts if a prior tab closed without signing out.
  const evictOtherActors = (actor) => {
    if (!actor) return;
    const allowedPrefix = `${SWR_ROOT_PREFIX}actor:${actor}:`;
    for (const storage of [window.sessionStorage, window.localStorage]) {
      try {
        const staleKeys = [];
        for (let index = 0; index < storage.length; index += 1) {
          const key = storage.key(index);
          if (key?.startsWith(SWR_ROOT_PREFIX) && !key.startsWith(allowedPrefix)) staleKeys.push(key);
        }
        staleKeys.forEach((key) => storage.removeItem(key));
      } catch { /* Storage denial is non-fatal. */ }
    }
  };
  const swrStorages = (actor) => (actor ? [window.sessionStorage, window.localStorage] : [window.sessionStorage]);
  const readSwrEntry = (key, actor) => {
    for (const storage of swrStorages(actor)) {
      try {
        const raw = storage.getItem(key);
        if (raw) return raw;
      } catch { /* Optional SWR cache. */ }
    }
    return null;
  };
  const writeSwrEntry = (key, payload, actor) => {
    for (const storage of swrStorages(actor)) {
      try { storage.setItem(key, payload); } catch { /* Storage quota or denial is non-fatal. */ }
    }
  };
  const removeSwrEntry = (key, actor) => {
    for (const storage of swrStorages(actor)) {
      try { storage.removeItem(key); } catch { /* Storage denial is non-fatal. */ }
    }
  };
  const parseSafeFragment = (html) => {
    if (typeof html !== "string" || !html || html.length > SWR_MAX_BYTES) return null;
    const doc = new DOMParser().parseFromString(html, "text/html");
    if (doc.querySelector("script, iframe, object, embed")) return null;
    return doc;
  };
  const hydrateRailFromCache = (rail) => {
    if (rail.dataset.railLoading !== "true") return;
    const slug = railSlug(rail);
    if (!slug) return;
    const actor = currentActor();
    try {
      const raw = readSwrEntry(swrRailKey(slug, actor), actor);
      if (!raw) return;
      const entry = JSON.parse(raw);
      if (!entry || typeof entry.html !== "string" || typeof entry.at !== "number") return;
      if (Date.now() - entry.at > SWR_TTL_MS || entry.at > Date.now() + 5000) return;
      const doc = parseSafeFragment(entry.html);
      if (!doc || !doc.body.querySelector(".cw-rail-list")) return;
      if (Array.from(doc.body.querySelectorAll(".cw-rail-actions")).some((actions) => !actions.querySelector("[data-rail-more]"))) {
        removeSwrEntry(swrRailKey(slug, actor), actor);
        return;
      }
      rail.replaceChildren(...doc.body.childNodes);
      window.htmx?.process(rail);
    } catch { /* Optional SWR cache. */ }
  };
  const saveRailToCache = (rail) => {
    const slug = railSlug(rail);
    if (!slug || rail.dataset.railLoading === "true") return;
    const actor = currentActor();
    const key = swrRailKey(slug, actor);
    if (!rail.querySelector(".cw-rail-list")) {
      // Empty rail ("No Sandboxes yet") has no role="status"; loading and
      // unavailable states carry role="status" and must not evict valid cache.
      if (rail.querySelector('.cw-rail-status:not([role="status"])')) {
        removeSwrEntry(key, actor);
      }
      return;
    }
    try {
      const html = rail.innerHTML;
      if (html.length <= SWR_MAX_BYTES) {
        writeSwrEntry(key, JSON.stringify({ html, at: Date.now() }), actor);
      }
    } catch { /* Storage quota or denial is non-fatal. */ }
  };
  evictOtherActors(currentActor());
  for (const rail of rails()) {
    hydrateRailFromCache(rail);
    if (rail.dataset.railLoading !== "true") saveRailToCache(rail);
  }
  document.addEventListener("htmx:afterSwap", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (target?.matches("[data-sandbox-rail]")) saveRailToCache(target);
  });
  document.addEventListener("codewire:rail-cache-sync", () => {
    for (const rail of rails()) {
      if (rail.querySelector(".cw-rail-list")) saveRailToCache(rail);
    }
  });

  // First-party zero-dependency keyed DOM morphing HTMX extension (#7515).
  // Preserves scroll position, DOM node identity, focus, and client-rendered
  // sidebar session rows across live updates and SWR background revalidation.
  const morphRailItemInPlace = (existing, nextItem) => {
    const preservedAttrs = new Set(["data-rail-expanded", "data-menu-open"]);
    for (const attr of Array.from(existing.attributes)) {
      if (attr.name.startsWith("data-rail-") && !preservedAttrs.has(attr.name) && !nextItem.hasAttribute(attr.name)) {
        existing.removeAttribute(attr.name);
      }
    }
    for (const attr of Array.from(nextItem.attributes)) {
      if (attr.name.startsWith("data-rail-") && !preservedAttrs.has(attr.name) && existing.getAttribute(attr.name) !== attr.value) {
        existing.setAttribute(attr.name, attr.value);
      }
    }
    const existingRow = existing.querySelector(".cw-rail-row");
    const nextRow = nextItem.querySelector(".cw-rail-row");
    if (existingRow && nextRow) {
      const nextHref = nextRow.getAttribute("href");
      if (nextHref !== null && existingRow.getAttribute("href") !== nextHref) existingRow.setAttribute("href", nextHref);
      const nextSearch = nextRow.getAttribute("data-search-text");
      if (nextSearch !== null && existingRow.getAttribute("data-search-text") !== nextSearch) {
        existingRow.setAttribute("data-search-text", nextSearch);
      }
      const existingName = existingRow.querySelector(".cw-rail-name");
      const nextName = nextRow.querySelector(".cw-rail-name");
      if (existingName && nextName && existingName.textContent !== nextName.textContent) {
        existingName.textContent = nextName.textContent;
      }
      const existingVis = existingRow.querySelector(".cw-rail-visibility");
      const nextVis = nextRow.querySelector(".cw-rail-visibility");
      if (existingVis && nextVis) {
        const nextTitle = nextVis.getAttribute("title") || "";
        if (existingVis.getAttribute("title") !== nextTitle) existingVis.setAttribute("title", nextTitle);
        const existingUse = existingVis.querySelector("use");
        const nextUse = nextVis.querySelector("use");
        if (existingUse && nextUse && existingUse.getAttribute("href") !== nextUse.getAttribute("href")) {
          existingUse.setAttribute("href", nextUse.getAttribute("href") || "");
        }
        const existingSr = existingVis.querySelector(".cw-sr-only");
        const nextSr = nextVis.querySelector(".cw-sr-only");
        if (existingSr && nextSr && existingSr.textContent !== nextSr.textContent) {
          existingSr.textContent = nextSr.textContent;
        }
      }
      const existingDot = existingRow.querySelector(".cw-rail-dot");
      const nextDot = nextRow.querySelector(".cw-rail-dot");
      if (existingDot instanceof HTMLElement && nextDot instanceof HTMLElement) {
        if (nextDot.dataset.tone) existingDot.dataset.tone = nextDot.dataset.tone;
        else delete existingDot.dataset.tone;
      }
      const existingMeta = existingRow.querySelector(".cw-rail-meta");
      const existingDeleting = existingMeta?.querySelector(".cw-rail-deleting-label") || null;
      const nextDeleting = nextRow.querySelector(".cw-rail-deleting-label");
      if (nextDeleting && existingMeta) {
        if (existingDeleting) {
          if (existingDeleting.textContent !== nextDeleting.textContent) existingDeleting.textContent = nextDeleting.textContent;
        } else {
          existingMeta.insertBefore(nextDeleting.cloneNode(true), existingDot || null);
        }
      } else if (existingDeleting) {
        existingDeleting.remove();
      }
    }
    const existingActions = existing.querySelector(".cw-rail-actions");
    const nextActions = nextItem.querySelector(".cw-rail-actions");
    if (existingActions && nextActions) {
      const existingNew = existingActions.querySelector("[data-rail-new-session]");
      const nextNew = nextActions.querySelector("[data-rail-new-session]");
      const existingMore = existingActions.querySelector("[data-rail-more]");
      if (nextNew && !existingNew) {
        existingActions.insertBefore(nextNew.cloneNode(true), existingMore || null);
      } else if (!nextNew && existingNew) {
        existingNew.remove();
      }
    }
  };
  const morphKeyedChildren = (container, nextItems, getKey, shouldKeep) => {
    const existingById = new Map();
    for (const child of Array.from(container.children)) {
      const key = getKey(child);
      if (key) existingById.set(key, child);
    }
    const kept = new Set();
    const changed = [];
    let cursor = container.firstElementChild;
    for (const nextNode of nextItems) {
      const key = getKey(nextNode);
      const existing = key ? existingById.get(key) : null;
      if (existing) {
        if (shouldKeep(existing, nextNode)) {
          kept.add(existing);
          if (existing === cursor) cursor = cursor.nextElementSibling;
          else container.insertBefore(existing, cursor);
        } else {
          if (existing === cursor) cursor = cursor.nextElementSibling;
          container.insertBefore(nextNode, cursor);
          existing.remove();
          kept.add(nextNode);
          changed.push(nextNode);
        }
      } else {
        container.insertBefore(nextNode, cursor);
        kept.add(nextNode);
        changed.push(nextNode);
      }
    }
    for (const existing of existingById.values()) {
      if (!kept.has(existing) && existing.parentNode === container) existing.remove();
    }
    return changed;
  };
  if (window.htmx?.defineExtension) {
    window.htmx.defineExtension("morph", {
      isInlineSwap(swapStyle) {
        return swapStyle === "morph:innerHTML";
      },
      handleSwap(swapStyle, target, fragment) {
        if (swapStyle !== "morph:innerHTML" || !(target instanceof Element) || !fragment) return false;
        if (fragment.querySelector?.("script, iframe, object, embed")) return false;
        if (target.matches("[data-sandbox-rail]")) {
          const currentList = target.querySelector(":scope > .cw-rail-list");
          const nextList = fragment.querySelector?.(".cw-rail-list");
          if (!currentList || !nextList) return false;
          const prevScroll = target.scrollTop;
          const nextItems = Array.from(nextList.querySelectorAll(":scope > .cw-rail-item[data-rail-sandbox-id]"));
          if (!nextItems.length) return false;
          const changed = morphKeyedChildren(
            currentList,
            nextItems,
            (el) => (el instanceof HTMLElement ? el.dataset.railSandboxId || "" : ""),
            (existing, nextItem) => {
              morphRailItemInPlace(existing, nextItem);
              return true;
            },
          );
          target.scrollTop = prevScroll;
          return changed;
        }
        if (target.id === "environment-list") {
          const currentShell = target.querySelector(":scope > .cw-sandbox-table-shell");
          const nextShell = fragment.querySelector?.(".cw-sandbox-table-shell");
          const currentBody = currentShell?.querySelector("tbody");
          const nextBody = nextShell?.querySelector("tbody");
          if (!currentShell || !nextShell || !currentBody || !nextBody) return false;
          const currentRows = currentBody.querySelectorAll(":scope > tr[data-environment-id]");
          const nextRows = Array.from(nextBody.querySelectorAll(":scope > tr[data-environment-id]"));
          if (!currentRows.length || !nextRows.length) return false;
          if (nextShell.dataset.listSearch !== undefined) currentShell.dataset.listSearch = nextShell.dataset.listSearch;
          if (nextShell.dataset.listState !== undefined) currentShell.dataset.listState = nextShell.dataset.listState;
          return morphKeyedChildren(
            currentBody,
            nextRows,
            (el) => (el instanceof HTMLElement ? el.dataset.environmentId || "" : ""),
            (existing, nextRow) => existing.isEqualNode(nextRow) || Boolean(existing.querySelector("details[open], dialog[open]")),
          );
        }
        if (target.id === "snapshots-list") {
          const currentBody = target.querySelector(".cw-snapshots-table tbody");
          const nextBody = fragment.querySelector?.(".cw-snapshots-table tbody");
          if (!currentBody || !nextBody) return false;
          const currentRows = currentBody.querySelectorAll(":scope > tr[data-snapshot-id]");
          const nextRows = Array.from(nextBody.querySelectorAll(":scope > tr[data-snapshot-id]"));
          if (!currentRows.length || !nextRows.length) return false;
          return morphKeyedChildren(
            currentBody,
            nextRows,
            (el) => (el instanceof HTMLElement ? el.dataset.snapshotId || "" : ""),
            (existing, nextRow) => existing.isEqualNode(nextRow) || Boolean(existing.querySelector("details[open], dialog[open]")),
          );
        }
        return false;
      },
    });
    const existingExt = (document.body.getAttribute("hx-ext") || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (!existingExt.includes("morph")) {
      existingExt.push("morph");
      document.body.setAttribute("hx-ext", existingExt.join(","));
    }
    document.addEventListener("htmx:beforeSwap", (event) => {
      const target = event.target instanceof Element ? event.target : null;
      if (!target || !event.detail?.shouldSwap || event.detail?.isError) return;
      if (target.matches("[data-sandbox-rail], #environment-list, #snapshots-list")) {
        const currentSwap = event.detail.swapOverride || target.getAttribute("hx-swap") || "innerHTML";
        if (currentSwap === "innerHTML") event.detail.swapOverride = "morph:innerHTML";
      }
    });
  }
  let lastRefresh = -Infinity;
  let trailing = 0;
  const held = (rail) => rail.dataset.railHold === "true";
  const refresh = (rail) => {
    rail.dataset.railStale = "false";
    rail.dataset.railLoading = "false";
    rail.dispatchEvent(new CustomEvent("sandbox-rail-refresh"));
  };
  // Every copy is out of date; the one on screen refreshes now unless the user
  // holds a rail menu or confirmation dialog open (#5383).
  const refreshAll = () => {
    lastRefresh = Date.now();
    for (const rail of rails()) {
      if (!document.hidden && !held(rail) && rail.getClientRects().length > 0) refresh(rail);
      else rail.dataset.railStale = "true";
    }
  };
  // Changes while a trailing refresh waits are covered by it.
  const changed = () => {
    if (trailing) return;
    const wait = lastRefresh + THROTTLE_MS - Date.now();
    if (wait <= 0) { refreshAll(); return; }
    trailing = window.setTimeout(() => { trailing = 0; refreshAll(); }, wait);
  };
  const refreshShownStale = () => {
    if (document.hidden) return;
    for (const rail of rails()) {
      if (!held(rail) && rail.getClientRects().length > 0 && stale(rail)) refresh(rail);
    }
  };
  // htmx binds the rail's trigger on DOMContentLoaded before this listener runs.
  document.addEventListener("DOMContentLoaded", refreshShownStale);
  document.addEventListener("visibilitychange", refreshShownStale);
  document.body.addEventListener("codewire:live:sandbox", changed);
  document.body.addEventListener("codewire:live:resync", changed);
  document.body.addEventListener("codewire:rail-menu-closed", refreshShownStale);
  if (app) {
    new MutationObserver(refreshShownStale).observe(app, { attributes: true, attributeFilter: ["data-mobile-open", "data-sidebar-collapsed"] });
  }
})();

if (app) {
  const closeSidebar = () => app.setAttribute("data-mobile-open", "false");
  // The desktop sidebar collapses to a rail and expands again. The choice is
  // this browser's own, kept in a cookie so every page renders it at once.
  const setSidebarCollapsed = (collapsed) => {
    if (collapsed) {
      app.querySelectorAll(".cw-sidebar-slot details[open]").forEach((d) => { d.open = false; });
    }
    app.setAttribute("data-sidebar-collapsed", String(collapsed));
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = collapsed
      ? `codewire.sidebar=collapsed; Path=/; Max-Age=31536000; SameSite=Lax${secure}`
      : `codewire.sidebar=; Path=/; Max-Age=0; SameSite=Lax${secure}`;
    app.querySelector(`.cw-sidebar-slot ${collapsed ? "[data-sidebar-expand]" : "[data-sidebar-close]"}`)?.focus();
  };
  const currentDrawer = () => document.querySelector("[data-drawer]");
  let historyIndex = 0;
  let historyRollback = null;
  let allowedTraversal = null;
  const ownedIndex = (state) => Number.isSafeInteger(state?.codewireDrawerIndex) ? state.codewireDrawerIndex : null;
  // Tag only this document's current entry; preserve other history metadata.
  window.history.replaceState({ ...(window.history.state || {}), codewireDrawerIndex: historyIndex }, "");
  const guardDrawerNavigation = (drawer, perform) => {
    if (document.dispatchEvent(new CustomEvent("codewire:guard-navigation", {
      cancelable: true, detail: { owner: drawer, perform },
    }))) perform();
  };

  const drawerPathMatches = (drawer) => {
    const createUrl = drawer?.getAttribute("data-create-url");
    // A rejected native form submission renders the open drawer at its POST URL.
    // Keep that response visible, including when background fragments refresh.
    const actionUrl = drawer?.querySelector("form")?.getAttribute("action");
    return [createUrl, actionUrl].some((url) => {
      if (!url) return false;
      const target = new URL(url, window.location.origin);
      return target.pathname === window.location.pathname && target.search === window.location.search;
    });
  };

  const focusDrawer = (drawer) => {
    const panel = drawer?.querySelector("[data-drawer-panel]");
    const target = panel?.querySelector("#environment-name")
      || panel?.querySelector("input:not([type='hidden']):not(:disabled), select:not(:disabled), textarea:not(:disabled), button:not(:disabled), a[href]");
    if (target instanceof HTMLElement) target.focus({ preventScroll: true });
    else if (panel instanceof HTMLElement) panel.focus({ preventScroll: true });
  };

  // The drawer is a modal (#4531): while it is open the rest of the page is inert, apart from the native
  // dialogs and popovers that open above it. Only elements this code made inert are released.
  let inertOutside = [];
  let drawerOpener = null;
  const releaseOutside = () => {
    inertOutside.forEach((element) => { element.inert = false; });
    inertOutside = [];
  };
  const holdOutside = (drawer) => {
    releaseOutside();
    const above = Array.from(document.querySelectorAll("dialog, [popover]")).filter((element) => !drawer.contains(element));
    const keep = [drawer, ...above];
    const walk = (parent) => {
      for (const child of parent.children) {
        if (keep.includes(child) || child.matches("script, style, template, link, meta")) continue;
        if (keep.some((element) => child.contains(element))) walk(child);
        else if (!child.inert) {
          child.inert = true;
          inertOutside.push(child);
        }
      }
    };
    walk(document.body);
  };
  const returnFocus = (drawer) => {
    const opener = drawerOpener;
    drawerOpener = null;
    const fallback = Array.from(document.querySelectorAll("[data-drawer-trigger]"))
      .find((trigger) => trigger instanceof HTMLElement && !drawer.contains(trigger) && trigger.offsetParent !== null);
    const target = opener?.isConnected && opener.offsetParent !== null ? opener : fallback;
    if (target instanceof HTMLElement) target.focus({ preventScroll: true });
  };

  const setDrawerOpen = (open, focus = true) => {
    const drawer = currentDrawer();
    if (!(drawer instanceof HTMLElement)) return;
    const wasOpen = !drawer.hidden;
    if (open) holdOutside(drawer);
    else releaseOutside();
    // Hiding the drawer drops focus held inside it, so decide where focus goes before hiding.
    const focusedInside = drawer.contains(document.activeElement);
    drawer.hidden = !open;
    drawer.dataset.open = String(open);
    drawer.setAttribute("aria-hidden", String(!open));
    document.body.toggleAttribute("data-drawer-open", open);
    // The focus waits for the first frame, which can come late on a busy page: by then someone may already be
    // typing in one of the drawer's fields, and moving focus would send the rest of their keystrokes elsewhere.
    if (open && focus) window.requestAnimationFrame(() => { if (!drawer.contains(document.activeElement)) focusDrawer(drawer); });
    if (!open && wasOpen && (focusedInside || [null, document.body].includes(document.activeElement))) returnFocus(drawer);
  };

  const openDrawer = (href, opener = document.activeElement) => {
    const drawer = currentDrawer();
    if (!drawer || drawer.dataset.formDiscarded === "true") return false;
    const target = new URL(href || drawer.getAttribute("data-create-url"), window.location.origin);
    const rendered = new URL(drawer.getAttribute("data-create-url"), window.location.origin);
    // A different form needs fresh server-rendered selection and concurrency metadata.
    if (target.pathname !== rendered.pathname || target.search !== rendered.search) return false;
    if (opener instanceof HTMLElement && !drawer.contains(opener) && opener !== document.body) drawerOpener = opener;
    setDrawerOpen(true);
    if (target.pathname !== window.location.pathname || target.search !== window.location.search) {
      historyIndex += 1;
      window.history.pushState({ codewireDrawer: true, codewireDrawerIndex: historyIndex }, "", `${target.pathname}${target.search}${target.hash}`);
    }
    return true;
  };

  const closeDrawer = () => {
    const drawer = currentDrawer();
    if (!drawer || drawer.hidden) return false;
    if (historyRollback) return true;
    guardDrawerNavigation(drawer, () => {
      if (window.history.state?.codewireDrawer) {
        allowedTraversal = historyIndex - 1;
        window.history.back();
      } else {
        const closeUrl = new URL(drawer.getAttribute("data-close-url") || window.location.pathname, window.location.origin);
        window.history.replaceState({ ...(window.history.state || {}), codewireDrawerIndex: historyIndex }, "", `${closeUrl.pathname}${closeUrl.search}${closeUrl.hash}`);
        setDrawerOpen(false, false);
      }
    });
    return true;
  };

  const isHiddenByAncestor = (node) => {
    for (let el = node.parentElement; el; el = el.parentElement) {
      if (getComputedStyle(el).display === "none") return true;
    }
    return false;
  };

  const openQuickSearch = () => {
    const dialogs = Array.from(document.querySelectorAll("[data-quick-search]"))
      .filter((el) => el instanceof HTMLDialogElement);
    const dialog = dialogs.find((el) => !isHiddenByAncestor(el)) || dialogs[0];
    if (!(dialog instanceof HTMLDialogElement)) return;
    // sidebar.html renders the quick-search dialog inside the sidebar/drawer;
    // at phone widths both ancestors can be display:none when '/' is pressed,
    // which prevents showModal() from painting unless temporarily hoisted.
    if (isHiddenByAncestor(dialog)) {
      const placeholder = document.createComment("quick-search-home");
      dialog.before(placeholder);
      document.body.append(dialog);
      dialog.addEventListener("close", () => {
        if (placeholder.parentNode) placeholder.replaceWith(dialog);
      }, { once: true });
    }
    if (!dialog.open) dialog.showModal();
    const input = dialog.querySelector("[data-quick-search-input]");
    if (input instanceof HTMLInputElement) {
      input.value = "";
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.focus();
    }
  };

  // Every shared menu, and disclosures nested inside one, closes on an outside click.
  const menuSelector = ".cw-menu[open], .cw-menu-panel details[open], .cw-org-details[open]";
  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    // A dialog's close/backdrop event can reach here after it has closed.
    // Preserve the underlying menus so its original opener stays focusable.
    if (target?.closest("dialog") || document.querySelector("dialog:modal")) return;
    document.querySelectorAll(menuSelector).forEach((details) => {
      if (target && !details.contains(target)) details.removeAttribute("open");
    });
    const drawerTrigger = target?.closest("[data-drawer-trigger]");
    if (drawerTrigger instanceof HTMLAnchorElement && openDrawer(drawerTrigger.href, drawerTrigger)) {
      event.preventDefault();
      return;
    }
    if (target?.closest("[data-drawer-close]")) {
      event.preventDefault();
      closeDrawer();
      return;
    }
    if (target?.closest("[data-sidebar-toggle]")) {
      const open = app.getAttribute("data-mobile-open") === "true";
      app.setAttribute("data-mobile-open", String(!open));
      return;
    }
    if (target?.closest("[data-quick-search-open]")) {
      openQuickSearch();
      return;
    }
    if (target?.closest(".cw-sidebar-slot [data-sidebar-close], .cw-sidebar-slot [data-sidebar-expand]")) {
      setSidebarCollapsed(!!target.closest("[data-sidebar-close]"));
      return;
    }
    if (target?.closest("[data-sidebar-close], .cw-mobile-drawer a")) {
      closeSidebar();
    }
  });

  document.addEventListener("change", (event) => {
    const select = event.target instanceof Element ? event.target.closest("select[data-auto-submit]") : null;
    if (select && select.form) select.form.requestSubmit();
  });

  // A menu marked data-menu-close-on-action closes once one of its actions has
  // run, as a desktop menu does, and returns focus to its own button. An
  // action that opens a dialog (aria-haspopup) leaves it open so the dialog
  // can return focus to that action.
  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const action = target?.closest("button:not([aria-haspopup])");
    const menu = action?.closest("details[data-menu-close-on-action][open]");
    if (!menu || action.closest("summary") || !menu.querySelector(":scope > .cw-menu-panel")?.contains(action)) return;
    menu.removeAttribute("open");
    menu.querySelector(":scope > summary")?.focus({ preventScroll: true });
  });

  document.addEventListener("keydown", (event) => {
    if (event.defaultPrevented) return;
    // Native modal dialogs own Escape, focus and keyboard interaction above a
    // drawer. Do not close the underlying Create Sandbox draft as well.
    if (document.querySelector("dialog:modal")) return;
    if (event.key === "Escape" && document.querySelector(":popover-open, :is([data-rail-menu-popover], [data-rail-new-session-popover])[data-popover-open='true']")) return;
    const target = event.target instanceof HTMLElement ? event.target : null;
    const isEditing = target?.matches("input, textarea, select, [contenteditable='true']");
    if (event.key === "/" && !event.metaKey && !event.ctrlKey && !event.altKey && !isEditing) {
      event.preventDefault();
      openQuickSearch();
      return;
    }
    const drawer = currentDrawer();
    const drawerOpen = drawer instanceof HTMLElement && !drawer.hidden;
    const menuRoot = drawerOpen ? drawer : document;
    const openDetails = (target && menuRoot.contains(target) && target.closest(menuSelector))
      || Array.from(menuRoot.querySelectorAll(menuSelector)).filter((el) => !el.closest("[inert]")).at(-1);
    if (event.key === "Escape" && openDetails) {
      openDetails.removeAttribute("open");
      openDetails.querySelector(":scope > summary")?.focus({ preventScroll: true });
      event.preventDefault();
      return;
    }
    if (event.key === "Escape" && drawerOpen) {
      const subscreenBack = drawer.querySelector('[data-environment-form][data-sandbox-detail-active]:not([data-sandbox-detail-active=""])')
        ? drawer.querySelector("[data-sandbox-back]:not([hidden])")
        : null;
      if (subscreenBack instanceof HTMLButtonElement) {
        event.preventDefault();
        subscreenBack.click();
        return;
      }
      if (closeDrawer()) {
        event.preventDefault();
        return;
      }
    }
    if (event.key === "Escape") {
      closeSidebar();
    }
  });

  document.addEventListener("input", (event) => {
    const input = event.target instanceof HTMLInputElement ? event.target : null;
    if (!input?.matches("[data-quick-search-input]")) return;
    const dialog = input.closest("[data-quick-search]");
    if (!dialog) return;
    const query = input.value.trim().toLowerCase();
    let visible = 0;
    dialog.querySelectorAll("[data-search-item]").forEach((item) => {
      const matches = !query || (item.getAttribute("data-search-text") || item.textContent || "")
        .toLowerCase()
        .includes(query);
      const result = item.closest("li") || item;
      result.toggleAttribute("hidden", !matches);
      if (matches) visible += 1;
    });
    const empty = dialog.querySelector("[data-quick-search-empty]");
    if (empty instanceof HTMLElement) empty.hidden = visible !== 0;
  });

  window.addEventListener("popstate", (event) => {
    const drawer = currentDrawer();
    const next = ownedIndex(event.state);
    if (historyRollback) {
      if (next !== historyRollback.from) return;
      const rollback = historyRollback;
      historyRollback = null;
      guardDrawerNavigation(drawer, () => {
        allowedTraversal = rollback.to;
        window.history.go(rollback.to - rollback.from);
      });
      return;
    }
    if (next === allowedTraversal) allowedTraversal = null;
    else if (drawer && !drawer.hidden && !drawerPathMatches(drawer) && next !== null
      && historyIndex !== null && next !== historyIndex
      && !document.dispatchEvent(new CustomEvent("codewire:dirty-navigation-query", { cancelable: true, detail: { owner: drawer } }))) {
      // popstate cannot be cancelled. Reconcile an app-owned entry first,
      // keeping the actual form visible, then ask before the intended traversal.
      historyRollback = { from: historyIndex, to: next };
      window.history.go(historyIndex - next);
      return;
    }
    historyIndex = next;
    if (drawer?.dataset.formDiscarded === "true" && drawerPathMatches(drawer)) {
      // Forward must honor the same fresh-form policy as a Create opener.
      window.location.replace(window.location.href);
      return;
    }
    setDrawerOpen(drawerPathMatches(drawer));
  });
  document.addEventListener("codewire:drawer-replaced", () => setDrawerOpen(true));
  document.addEventListener("codewire:fixture-drawer-close", () => setDrawerOpen(false));
  document.addEventListener("htmx:afterSwap", () => {
    if (!historyRollback && allowedTraversal === null && !document.querySelector('dialog.cw-discard-dialog[open]')) setDrawerOpen(drawerPathMatches(currentDrawer()), false);
  });
  document.addEventListener("keydown", (event) => {
    if (document.querySelector("dialog:modal")) return;
    if (event.key !== "Tab") return;
    const drawer = currentDrawer();
    if (!drawer || drawer.hidden) return;
    const panel = drawer.querySelector("[data-drawer-panel]");
    if (!panel) return;
    const focusable = Array.from(panel.querySelectorAll("a[href], button:not(:disabled), input:not([type='hidden']):not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex='-1'])"))
      .filter((element) => element instanceof HTMLElement && element.offsetParent !== null);
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });
  setDrawerOpen(drawerPathMatches(currentDrawer()));
}

// Provider device authorization runs inside its Credentials dialog: the form
// asks for enrollment events, shows the one-time code while the provider waits
// for approval, and reloads Credentials once the connection is saved. Without
// JavaScript the same form opens the streamed fallback page.
(() => {
  "use strict";
  const running = new WeakMap();
  const element = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const reset = (dialog) => {
    running.get(dialog)?.abort();
    running.delete(dialog);
    dialog.querySelector(".cw-device-enrollment")?.remove();
    delete dialog.dataset.enrollmentState;
    const submit = dialog.querySelector('.cw-dialog-actions [type="submit"]');
    if (submit instanceof HTMLButtonElement) submit.disabled = false;
  };
  const view = (dialog, state, ...children) => {
    dialog.querySelector(".cw-device-enrollment")?.remove();
    const section = element("section", "cw-device-enrollment");
    section.setAttribute("aria-live", "polite");
    section.tabIndex = -1;
    section.append(...children);
    const held = document.activeElement;
    const focusLost = !(dialog.contains(held) && held.closest(".cw-dialog-actions") && !held.matches('[type="submit"]'));
    dialog.querySelector(".cw-dialog-body")?.append(section);
    dialog.dataset.enrollmentState = state;
    // Each state hides the form and its Connect button, or replaces the view that held focus, so focus moves
    // into the new view instead of falling to the page (#4533). A view with its own next step focuses it.
    if (focusLost) section.focus({ preventScroll: true });
    return section;
  };
  const svgIcon = (name) => {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "cw-icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", `/assets/codewire/icons-v2.svg#${name}`);
    svg.append(use);
    return svg;
  };
  // The service reports "YYYY-MM-DD HH:MM UTC"; show it in the viewer's time.
  const localTime = (text) => {
    const parts = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}) UTC$/.exec(text || "");
    if (!parts) return text;
    const [, year, month, day, hour, minute] = parts.map(Number);
    return new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" })
      .format(new Date(Date.UTC(year, month - 1, day, hour, minute)));
  };
  // The Clipboard API exists only in secure contexts. Elsewhere the code is
  // selected and copied; when that fails it stays selected for the keyboard.
  const copyText = async (text, node) => {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(node);
    selection?.removeAllRanges();
    selection?.addRange(range);
    if (!document.execCommand("copy")) throw new Error("copy unavailable");
    selection?.removeAllRanges();
  };
  const showChallenge = (dialog, form, challenge) => {
    let url;
    try { url = new URL(challenge.verificationUrl); } catch { url = null; }
    if (!url || url.protocol !== "https:" || typeof challenge.userCode !== "string") return false;
    const code = element("div", "cw-copy-code");
    const copy = element("button", "cw-icon-button");
    copy.type = "button";
    copy.setAttribute("aria-label", "Copy code");
    copy.append(svgIcon("icon-copy"));
    const value = element("code", "", challenge.userCode);
    copy.addEventListener("click", () => {
      copyText(challenge.userCode, value).then(() => {
        copy.replaceChildren(svgIcon("icon-check"));
        copy.setAttribute("aria-label", "Code copied");
        window.setTimeout(() => {
          copy.replaceChildren(svgIcon("icon-copy"));
          copy.setAttribute("aria-label", "Copy code");
        }, 1600);
      }, () => {});
    });
    code.append(value, copy);
    const open = element("a", "cw-button", `Open ${challenge.provider}`);
    open.href = url.href;
    open.target = "_blank";
    open.rel = "noopener noreferrer";
    const again = element("button", "cw-link-button", "Get a new code");
    again.type = "button";
    again.addEventListener("click", () => { void enroll(form, dialog); });
    const footer = element("div", "cw-device-footer");
    footer.append(element("p", "cw-device-status", `Waiting for approval. The code expires at ${localTime(challenge.expires)}.`), again);
    view(dialog, "waiting",
      element("p", "", `Enter this code in ${challenge.provider} to approve the connection.`),
      code,
      open,
      footer);
    open.focus({ preventScroll: true });
    return true;
  };
  const showFailure = (dialog, message, uncertain) => {
    const again = element("button", "cw-button cw-button--outline", "Try again");
    again.type = "button";
    again.addEventListener("click", () => {
      reset(dialog);
      dialog.querySelector("form[data-device-enrollment] :is(input:not([type='hidden']), select, textarea, button)")?.focus();
    });
    view(dialog, "failed",
      element("p", "cw-alert cw-alert--error", message),
      ...(uncertain ? [element("p", "cw-device-status", "It may already be saved. Check Credentials before connecting again.")] : []),
      again);
    dialog.querySelector(".cw-alert--error")?.setAttribute("role", "alert");
    again.focus({ preventScroll: true });
  };
  const isSafeEnrollmentLocation = (location) => typeof location === "string" && (
    location.startsWith("/settings/credentials/") ||
    /^\/[a-z0-9][a-z0-9-]{0,62}\/onboarding\/(?:code|ai)(?:\?|$)/.test(location)
  );
  const handle = (dialog, form, name, data) => {
    if (name === "challenge") return showChallenge(dialog, form, data) ? "continue" : "invalid";
    if (name === "connected" && isSafeEnrollmentLocation(data.location)) {
      const status = data.location.startsWith("/settings/credentials/")
        ? "Connected. Updating Credentials…"
        : "Connected. Returning to setup…";
      view(dialog, "connected", element("p", "cw-alert cw-alert--success", status));
      window.location.assign(data.location);
      return "done";
    }
    if (name === "failed" && typeof data.message === "string") {
      showFailure(dialog, data.message, data.uncertain === true);
      return "done";
    }
    return "invalid";
  };
  const enroll = async (form, dialog) => {
    reset(dialog);
    const controller = new AbortController();
    running.set(dialog, controller);
    view(dialog, "starting", element("p", "cw-device-status", "Requesting a sign-in code…"));
    const submit = dialog.querySelector('.cw-dialog-actions [type="submit"]');
    if (submit instanceof HTMLButtonElement) submit.disabled = true;
    try {
      const response = await fetch(form.action, {
        method: "POST",
        body: new URLSearchParams(new FormData(form)),
        headers: { Accept: "text/event-stream" },
        credentials: "same-origin",
        signal: controller.signal,
      });
      // Validation and session failures answer with the page itself.
      if (!response.body || !(response.headers.get("content-type") || "").startsWith("text/event-stream")) {
        window.location.assign(response.url);
        return;
      }
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += value;
        let boundary;
        while ((boundary = buffer.indexOf("\n\n")) >= 0) {
          const frame = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const name = /^event: (.+)$/m.exec(frame)?.[1];
          const data = /^data: (.+)$/m.exec(frame)?.[1];
          if (!name || !data) continue;
          const outcome = handle(dialog, form, name, JSON.parse(data));
          if (outcome === "done") return;
          if (outcome === "invalid") throw new Error("invalid enrollment event");
        }
      }
      throw new Error("enrollment ended without an outcome");
    } catch {
      if (controller.signal.aborted) return;
      showFailure(dialog, "The connection ended before Codewire confirmed it.", true);
    }
  };
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.matches("form[data-device-enrollment]")) return;
    const dialog = form.closest("dialog");
    if (!(dialog instanceof HTMLDialogElement) || typeof TextDecoderStream !== "function" || event.defaultPrevented) return;
    event.preventDefault();
    if (!dialog.dataset.enrollmentWired) {
      dialog.dataset.enrollmentWired = "true";
      dialog.addEventListener("close", () => reset(dialog));
    }
    // The submitted values now belong to the running connection, so closing
    // the dialog cancels it instead of asking to discard edits.
    form.querySelectorAll("input, textarea").forEach((control) => { control.defaultValue = control.value; });
    void enroll(form, dialog);
  });
})();

// Date picker: our calendar over a native datetime-local input. The input stays
// the submitted value, keeps keyboard entry and is the no-script fallback. The
// value is UTC wall-clock time, so every calculation here uses UTC.
(() => {
  "use strict";
  if (typeof HTMLElement.prototype.showPopover !== "function") return;
  const DAY_MS = 86400000;
  const pad = (number) => String(number).padStart(2, "0");
  const monthLabel = new Intl.DateTimeFormat(undefined, { month: "long", year: "numeric", timeZone: "UTC" });
  const dayLabel = new Intl.DateTimeFormat(undefined, { dateStyle: "full", timeZone: "UTC" });
  const weekdayShort = new Intl.DateTimeFormat(undefined, { weekday: "short", timeZone: "UTC" });
  const weekdayLong = new Intl.DateTimeFormat(undefined, { weekday: "long", timeZone: "UTC" });
  const date = (day) => new Date(day);
  const today = () => {
    const now = new Date();
    return Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  };
  const parse = (value) => {
    const parts = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(value || "");
    return parts ? { day: Date.UTC(Number(parts[1]), Number(parts[2]) - 1, Number(parts[3])), time: `${parts[4]}:${parts[5]}` } : null;
  };
  const isoDay = (day) => `${date(day).getUTCFullYear()}-${pad(date(day).getUTCMonth() + 1)}-${pad(date(day).getUTCDate())}`;
  const weekStart = (day) => day - ((date(day).getUTCDay() + 6) % 7) * DAY_MS;
  const addMonths = (day, count) => {
    const value = date(day);
    const first = Date.UTC(value.getUTCFullYear(), value.getUTCMonth() + count, 1);
    const last = date(Date.UTC(date(first).getUTCFullYear(), date(first).getUTCMonth() + 1, 0)).getUTCDate();
    return Date.UTC(date(first).getUTCFullYear(), date(first).getUTCMonth(), Math.min(value.getUTCDate(), last));
  };
  // Fixtures serve the sprite from a relative path; reuse whatever the page uses.
  const sprite = () => document.querySelector("svg.cw-icon use")?.getAttribute("href")?.split("#")[0] || "/assets/codewire/icons-v2.svg";
  const icon = (name) => {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "cw-icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", `${sprite()}#${name}`);
    svg.append(use);
    return svg;
  };
  const make = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  let sequence = 0;

  const enhance = (input) => {
    if (input.dataset.datePickerReady) return;
    input.dataset.datePickerReady = "true";
    const id = `cw-date-picker-${sequence += 1}`;
    const group = make("div", "cw-input-group cw-date-field");
    input.before(group);
    const toggle = make("button", "cw-icon-button");
    toggle.type = "button";
    toggle.setAttribute("aria-label", "Choose date and time");
    toggle.setAttribute("aria-haspopup", "dialog");
    toggle.setAttribute("aria-controls", id);
    toggle.setAttribute("aria-expanded", "false");
    toggle.append(icon("icon-calendar"));
    group.append(input, toggle);

    const picker = make("div", "cw-date-picker");
    picker.id = id;
    picker.popover = "auto";
    picker.setAttribute("role", "dialog");
    picker.setAttribute("aria-label", `Choose ${(input.labels?.[0]?.textContent || "date").trim()}`);
    const heading = make("h2");
    heading.id = `${id}-month`;
    heading.setAttribute("aria-live", "polite");
    const step = (name, label) => {
      const button = make("button", "cw-icon-button");
      button.type = "button";
      button.setAttribute("aria-label", label);
      button.append(icon(name));
      return button;
    };
    const previous = step("icon-chevron-left", "Previous month");
    const next = step("icon-chevron-right", "Next month");
    const header = make("div", "cw-date-picker-header");
    header.append(previous, heading, next);
    const grid = make("table");
    grid.setAttribute("role", "grid");
    grid.setAttribute("aria-labelledby", heading.id);
    const weekdays = make("tr");
    for (let index = 0; index < 7; index += 1) {
      const monday = Date.UTC(2024, 0, 1 + index);
      const cell = make("th", "", weekdayShort.format(date(monday)).slice(0, 2));
      cell.scope = "col";
      cell.abbr = weekdayLong.format(date(monday));
      weekdays.append(cell);
    }
    const head = make("thead");
    head.append(weekdays);
    const body = make("tbody");
    grid.append(head, body);
    const timeRow = make("div", "cw-date-picker-time");
    const timeLabel = make("label", "", "Time (UTC)");
    const time = make("input", "cw-input cw-mono");
    time.id = `${id}-time`;
    timeLabel.htmlFor = time.id;
    time.inputMode = "numeric";
    time.placeholder = "HH:MM";
    time.maxLength = 5;
    time.autocomplete = "off";
    timeRow.append(timeLabel, time);
    const clear = make("button", "cw-link-button", "Clear");
    clear.type = "button";
    const done = make("button", "cw-button cw-button--small", "Done");
    done.type = "button";
    const footer = make("div", "cw-date-picker-footer");
    footer.append(clear, done);
    picker.append(header, grid, timeRow, footer);
    group.after(picker);

    let selected = null;
    let focusDay = today();
    let month = focusDay;
    const write = () => {
      input.value = selected === null ? "" : `${isoDay(selected)}T${time.value || "00:00"}`;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.dispatchEvent(new Event("change", { bubbles: true }));
    };
    const render = () => {
      heading.textContent = monthLabel.format(date(month));
      const first = Date.UTC(date(month).getUTCFullYear(), date(month).getUTCMonth(), 1);
      const current = date(first).getUTCMonth();
      const floor = today();
      const rows = [];
      for (let start = weekStart(first); date(start).getUTCMonth() === current || start < first; start += 7 * DAY_MS) {
        const row = make("tr");
        for (let offset = 0; offset < 7; offset += 1) {
          const day = start + offset * DAY_MS;
          const cell = make("td");
          if (date(day).getUTCMonth() === current) {
            const button = make("button", "cw-date-picker-day", String(date(day).getUTCDate()));
            button.type = "button";
            button.dataset.day = String(day);
            button.setAttribute("aria-label", dayLabel.format(date(day)));
            button.tabIndex = day === focusDay ? 0 : -1;
            button.disabled = day < floor;
            if (day === floor) button.setAttribute("aria-current", "date");
            cell.setAttribute("aria-selected", String(day === selected));
            cell.append(button);
          }
          row.append(cell);
        }
        rows.push(row);
      }
      body.replaceChildren(...rows);
      previous.disabled = first <= Date.UTC(date(floor).getUTCFullYear(), date(floor).getUTCMonth(), 1);
    };
    const focusGrid = () => body.querySelector(`[data-day="${focusDay}"]`)?.focus();
    const moveTo = (day) => {
      focusDay = Math.max(day, today());
      month = focusDay;
      render();
      focusGrid();
    };
    const choose = (day) => {
      selected = day;
      focusDay = day;
      if (!time.value) time.value = "00:00";
      time.removeAttribute("aria-invalid");
      render();
      write();
      focusGrid();
    };
    const place = () => {
      const bounds = group.getBoundingClientRect();
      const width = picker.getBoundingClientRect().width;
      const height = picker.getBoundingClientRect().height;
      picker.style.left = `${Math.max(8, Math.min(bounds.left, window.innerWidth - width - 8))}px`;
      const below = bounds.bottom + 6;
      picker.style.top = `${below + height > window.innerHeight - 8 ? Math.max(8, bounds.top - height - 6) : below}px`;
    };
    const open = () => {
      const value = parse(input.value);
      selected = value?.day ?? null;
      time.value = value?.time ?? "";
      time.removeAttribute("aria-invalid");
      focusDay = Math.max(selected ?? today(), today());
      month = focusDay;
      render();
      picker.showPopover();
      place();
      focusGrid();
    };

    toggle.addEventListener("click", () => (picker.matches(":popover-open") ? picker.hidePopover() : open()));
    picker.addEventListener("toggle", (event) => {
      const opened = event.newState === "open";
      toggle.setAttribute("aria-expanded", String(opened));
      if (!opened && picker.contains(document.activeElement)) toggle.focus();
    });
    previous.addEventListener("click", () => { month = addMonths(month, -1); focusDay = Math.max(month, today()); render(); });
    next.addEventListener("click", () => { month = addMonths(month, 1); focusDay = month; render(); });
    body.addEventListener("click", (event) => {
      const button = event.target instanceof Element ? event.target.closest("button[data-day]") : null;
      if (button && !button.disabled) choose(Number(button.dataset.day));
    });
    body.addEventListener("keydown", (event) => {
      const moves = {
        ArrowLeft: () => focusDay - DAY_MS,
        ArrowRight: () => focusDay + DAY_MS,
        ArrowUp: () => focusDay - 7 * DAY_MS,
        ArrowDown: () => focusDay + 7 * DAY_MS,
        Home: () => weekStart(focusDay),
        End: () => weekStart(focusDay) + 6 * DAY_MS,
        PageUp: () => addMonths(focusDay, -1),
        PageDown: () => addMonths(focusDay, 1),
      };
      if (moves[event.key]) {
        event.preventDefault();
        moveTo(moves[event.key]());
      } else if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        choose(focusDay);
      }
    });
    time.addEventListener("change", () => {
      const valid = /^([01]\d|2[0-3]):[0-5]\d$/.test(time.value);
      if (valid || time.value === "") time.removeAttribute("aria-invalid");
      else time.setAttribute("aria-invalid", "true");
      if (valid && selected !== null) write();
    });
    clear.addEventListener("click", () => {
      selected = null;
      time.value = "";
      render();
      write();
    });
    done.addEventListener("click", () => picker.hidePopover());
    window.addEventListener("resize", () => { if (picker.matches(":popover-open")) place(); });
    document.addEventListener("scroll", () => { if (picker.matches(":popover-open")) place(); }, true);
  };

  const enhanceAll = (root) => root.querySelectorAll('input[type="datetime-local"][data-date-picker]').forEach(enhance);
  enhanceAll(document);
  document.addEventListener("htmx:afterSwap", (event) => {
    if (event.target instanceof Element) enhanceAll(event.target);
  });
})();

// Container registry credential form: automatically show/hide and
// enable/disable custom registry fields and update contextual labels,
// placeholders, and hints when switching presets.
(() => {
  "use strict";
  const presets = {
    "docker-hub": {
      presetHelp: "Binds registry-1.docker.io and auth.docker.io automatically.",
      namePlaceholder: "e.g. docker-hub-personal",
      usernameLabel: "Docker Hub username",
      usernamePlaceholder: "e.g. octocat",
      passwordLabel: "Access token",
      passwordPlaceholder: "dckr_pat_...",
      passwordHelp: "Use a Docker Hub personal access token or account password.",
    },
    ghcr: {
      presetHelp: "Binds ghcr.io and its token endpoint automatically.",
      namePlaceholder: "e.g. ghcr-work",
      usernameLabel: "GitHub username",
      usernamePlaceholder: "e.g. octocat",
      passwordLabel: "Personal access token",
      passwordPlaceholder: "ghp_... or github_pat_...",
      passwordHelp: "Needs read:packages (and write:packages to push images).",
    },
    custom: {
      presetHelp: "Enter your private registry hostname(s) and optional Bearer token endpoint.",
      namePlaceholder: "e.g. acme-registry",
      usernameLabel: "Username",
      usernamePlaceholder: "e.g. ci-bot",
      passwordLabel: "Password or access token",
      passwordPlaceholder: "Registry password or token",
      passwordHelp: "Basic password or Bearer token for this registry.",
    },
  };
  const hostsHelpCustom = "Comma-separated hostnames, no scheme or path.";
  const initialized = new WeakSet();

  const sync = (form) => {
    const presetSelect = form.querySelector("[data-registry-preset]");
    if (!(presetSelect instanceof HTMLSelectElement)) return;
    const mode = Object.prototype.hasOwnProperty.call(presets, presetSelect.value)
      ? presetSelect.value
      : "docker-hub";
    const copy = presets[mode];
    const isCustom = mode === "custom";
    form.dataset.registryMode = mode;

    const customSection = form.querySelector("[data-registry-custom-fields]");
    if (customSection instanceof HTMLElement) {
      customSection.hidden = !isCustom;
    }

    const hosts = form.querySelector("[data-registry-hosts]");
    if (hosts instanceof HTMLInputElement) {
      hosts.disabled = !isCustom;
      hosts.required = isCustom;
    }
    const hostsHelp = form.querySelector("[data-registry-hosts-help]");
    if (hostsHelp instanceof HTMLElement) {
      hostsHelp.textContent = hostsHelpCustom;
    }

    const tokenEndpoint = form.querySelector("[data-registry-token-endpoint]");
    if (tokenEndpoint instanceof HTMLInputElement) {
      tokenEndpoint.disabled = !isCustom;
    }

    const presetHelp = form.querySelector("[data-registry-preset-help]");
    if (presetHelp instanceof HTMLElement) presetHelp.textContent = copy.presetHelp;

    const nameInput = form.querySelector("[data-registry-name]");
    if (nameInput instanceof HTMLInputElement) nameInput.placeholder = copy.namePlaceholder;

    const usernameLabel = form.querySelector("[data-registry-username-label]");
    if (usernameLabel instanceof HTMLElement) usernameLabel.textContent = copy.usernameLabel;

    const usernameInput = form.querySelector("[data-registry-username]");
    if (usernameInput instanceof HTMLInputElement) usernameInput.placeholder = copy.usernamePlaceholder;

    const passwordLabel = form.querySelector("[data-registry-password-label]");
    if (passwordLabel instanceof HTMLElement) passwordLabel.textContent = copy.passwordLabel;

    const passwordInput = form.querySelector("[data-registry-password]");
    if (passwordInput instanceof HTMLInputElement) passwordInput.placeholder = copy.passwordPlaceholder;

    const passwordHelp = form.querySelector("[data-registry-password-help]");
    if (passwordHelp instanceof HTMLElement) passwordHelp.textContent = copy.passwordHelp;
  };

  const resetDisabledCustomFields = (form) => {
    form.querySelectorAll("[data-registry-hosts], [data-registry-token-endpoint]").forEach((field) => {
      if (field instanceof HTMLInputElement && field.disabled) {
        field.value = field.defaultValue;
      }
    });
  };

  const wire = (root) => {
    root.querySelectorAll("form[data-registry-form]").forEach((form) => {
      if (!(form instanceof HTMLFormElement) || initialized.has(form)) return;
      initialized.add(form);
      const presetSelect = form.querySelector("[data-registry-preset]");
      if (presetSelect instanceof HTMLSelectElement) {
        presetSelect.addEventListener("change", () => sync(form));
      }
      form.addEventListener("reset", () => queueMicrotask(() => sync(form)));
      const dialog = form.closest("dialog[data-dialog]");
      if (dialog instanceof HTMLDialogElement) {
        dialog.addEventListener("codewire:dialog-open", () => sync(form));
        dialog.addEventListener("codewire:discard-edits", () => {
          queueMicrotask(() => {
            form.querySelectorAll("[data-registry-hosts], [data-registry-token-endpoint]").forEach((field) => {
              if (field instanceof HTMLInputElement) field.value = field.defaultValue;
            });
            sync(form);
          });
        });
        dialog.addEventListener("close", () => {
          resetDisabledCustomFields(form);
          sync(form);
        });
      }
      sync(form);
    });
  };

  wire(document);
  document.addEventListener("htmx:afterSwap", (event) => {
    if (event.target instanceof Element) wire(event.target);
  });
})();

// Add host-bound token dialog (#add-bound): toggle between HTTP header and
// HTTP Basic fields, disable inactive controls so stale values are never
// submitted or validated, suggest an env var name from the credential name,
// and keep the live delivery preview in sync.
(() => {
  "use strict";
  const initialized = new WeakSet();
  const modeCopy = {
    header: {
      help: "Projects a proxy placeholder into Sandboxes and injects the token in an HTTP header on matching HTTPS hosts.",
      namePlaceholder: "e.g. forgejo-api",
    },
    basic: {
      help: "Configures a per-host Git HTTPS credential helper in Sandboxes and sends Authorization: Basic on matching hosts.",
      namePlaceholder: "e.g. forgejo-git",
    },
  };

  const deriveEnvVar = (name) => {
    const cleaned = name
      .trim()
      .replace(/[^A-Za-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .toUpperCase();
    if (!cleaned || /^[0-9]/.test(cleaned)) return "FORGEJO_API";
    return cleaned.slice(0, 64);
  };

  const setDisabled = (container, disabled) => {
    if (!(container instanceof HTMLElement)) return;
    container.hidden = disabled;
    container.querySelectorAll("input, select, textarea").forEach((field) => {
      if (
        field instanceof HTMLInputElement ||
        field instanceof HTMLSelectElement ||
        field instanceof HTMLTextAreaElement
      ) {
        field.disabled = disabled;
      }
    });
  };

  const updatePreview = (form, mode) => {
    const preview = form.querySelector("[data-bound-preview]");
    if (!(preview instanceof HTMLElement)) return;
    const hostsInput = form.querySelector("[data-bound-hosts]");
    const rawHosts =
      hostsInput instanceof HTMLTextAreaElement || hostsInput instanceof HTMLInputElement
        ? hostsInput.value
            .split(/[\n,\s]+/)
            .map((h) => h.trim())
            .filter(Boolean)
            .join(", ")
        : "";
    const hostLabel = rawHosts || "the hosts above";
    if (mode === "basic") {
      const userInput = form.querySelector("[data-bound-username]");
      const user = userInput instanceof HTMLInputElement && userInput.value.trim()
        ? userInput.value.trim()
        : "x-access-token";
      preview.textContent = `Git over HTTPS to ${hostLabel} sends Authorization: Basic (${user}) through the proxy.`;
      return;
    }
    const headersInput = form.querySelector("[data-bound-headers]");
    const schemeInput = form.querySelector("[data-bound-scheme]");
    const envVarInput = form.querySelector("[data-bound-env-var]");
    const prefixInput = form.querySelector("[data-bound-prefix]");
    const header = headersInput instanceof HTMLInputElement && headersInput.value.trim()
      ? headersInput.value.trim()
      : "Authorization";
    const rawScheme = schemeInput instanceof HTMLInputElement ? schemeInput.value.trim() : "";
    const schemePart = rawScheme.toLowerCase() === "none"
      ? header
      : `${header}: ${rawScheme || "Bearer"}`;
    const envVar = envVarInput instanceof HTMLInputElement ? envVarInput.value.trim() : "";
    const prefix = prefixInput instanceof HTMLInputElement ? prefixInput.value.trim() : "";
    const placeholder = prefix ? `${prefix}cwp1_...` : "a proxy placeholder";
    const sandboxPart = envVar
      ? `Sandboxes see $${envVar} (${placeholder})`
      : "Sandboxes hold a proxy placeholder";
    preview.textContent = `${sandboxPart}; outbound HTTPS requests to ${hostLabel} send ${schemePart}.`;
  };

  const sync = (form) => {
    const presentation = form.querySelector("[data-bound-presentation]");
    if (!(presentation instanceof HTMLSelectElement)) return;
    const mode = presentation.value === "basic" ? "basic" : "header";
    const copy = modeCopy[mode];
    form.dataset.boundMode = mode;

    setDisabled(form.querySelector("[data-bound-header-fields]"), mode !== "header");
    setDisabled(form.querySelector("[data-bound-basic-fields]"), mode !== "basic");

    const help = form.querySelector("[data-bound-presentation-help]");
    if (help instanceof HTMLElement) help.textContent = copy.help;

    const nameInput = form.querySelector("[data-bound-name]");
    if (nameInput instanceof HTMLInputElement) {
      nameInput.placeholder = copy.namePlaceholder;
      const envVarInput = form.querySelector("[data-bound-env-var]");
      if (envVarInput instanceof HTMLInputElement) {
        envVarInput.placeholder = `e.g. ${deriveEnvVar(nameInput.value)}`;
      }
    }
    updatePreview(form, mode);
  };

  const resetDisabledFields = (form) => {
    form.querySelectorAll("input, textarea").forEach((field) => {
      if (
        (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) &&
        field.disabled
      ) {
        field.value = field.defaultValue;
      }
    });
  };

  const wire = (root) => {
    root.querySelectorAll("form[data-bound-form]").forEach((form) => {
      if (!(form instanceof HTMLFormElement) || initialized.has(form)) return;
      initialized.add(form);
      form.addEventListener("change", () => sync(form));
      form.addEventListener("input", () => sync(form));
      form.addEventListener("reset", () => queueMicrotask(() => sync(form)));
      const dialog = form.closest("dialog[data-dialog]");
      if (dialog instanceof HTMLDialogElement) {
        dialog.addEventListener("codewire:dialog-open", () => sync(form));
        dialog.addEventListener("codewire:discard-edits", () => {
          queueMicrotask(() => {
            form.querySelectorAll("input, textarea").forEach((field) => {
              if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) {
                field.value = field.defaultValue;
              }
            });
            sync(form);
          });
        });
        dialog.addEventListener("close", () => {
          resetDisabledFields(form);
          sync(form);
        });
      }
      sync(form);
    });
  };

  wire(document);
  document.addEventListener("htmx:afterSwap", (event) => {
    if (event.target instanceof Element) wire(event.target);
  });
})();

// Personal secrets Add / Protect / Hosts forms (form[data-secret-binding-form]):
// toggle plain vs host-bound delivery on Add, auto-fill preset defaults without
// clobbering custom user edits, toggle header/basic/basic_user fields, and
// update the live delivery preview.
(() => {
  "use strict";
  const initialized = new WeakSet();
  const presets = {
    stripe: { hosts: "api.stripe.com", header: "Authorization", scheme: "Bearer", prefix: "sk_" },
    huggingface: { hosts: "huggingface.co", header: "Authorization", scheme: "Bearer", prefix: "hf_" },
    linear: { hosts: "api.linear.app", header: "Authorization", scheme: "", prefix: "lin_api_" },
  };
  const deliveryCopy = {
    plain: "Injected as an environment variable inside Sandboxes.",
    plainEdit: "Injected as an environment variable inside Sandboxes.",
    bound: "Value stays in the proxy and is injected only on HTTPS requests to this host.",
  };
  const valueHelpFor = (initialDelivery, delivery, renaming) => {
    if (initialDelivery === "bound") {
      if (delivery !== "bound") {
        return "Enter the value again to switch back to a plain environment variable. Every process in a Sandbox can read a plain secret directly from the environment.";
      }
      return renaming
        ? "Enter the value again to rename a proxy-injected secret. Changing the key creates a new proxy slot."
        : "Leave blank to keep current value.";
    }
    if (initialDelivery === "plain") {
      return "Leave blank to keep current value.";
    }
    return delivery === "bound"
      ? "Write-only printable ASCII (up to 8 KiB). Never shown after saving. In a cloud Sandbox, requests to these hosts without this secret are refused."
      : "Write-only UTF-8 text (up to 64 KiB). Never shown after saving.";
  };
  const presentationCopy = {
    header: "Projects a proxy placeholder into Sandboxes and injects the secret in an HTTP header on matching HTTPS hosts.",
    basic: "Projects a proxy placeholder into Sandboxes and sends Authorization: Basic (username + secret) on matching HTTPS hosts.",
    basic_user: "Projects a proxy placeholder into Sandboxes and sends Authorization: Basic with the secret as the username.",
  };

  const setDisabled = (container, disabled) => {
    if (!(container instanceof HTMLElement)) return;
    container.hidden = disabled;
    container.querySelectorAll("input, select, textarea").forEach((field) => {
      if (
        field instanceof HTMLInputElement ||
        field instanceof HTMLSelectElement ||
        field instanceof HTMLTextAreaElement
      ) {
        field.disabled = disabled;
      }
    });
  };

  const setAutoValue = (field, nextValue, previousAuto) => {
    if (!(field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement)) return;
    const current = field.value.trim();
    if (current === "" || (previousAuto !== undefined && current === previousAuto)) {
      field.value = nextValue;
    }
  };

  const applyPreset = (form, explicitKey) => {
    const presetInput = form.querySelector("[data-secret-preset]");
    const prevKey = form.dataset.secretAppliedPreset || "";
    const prev = presets[prevKey];
    const nextKey = explicitKey !== undefined
      ? explicitKey
      : (presetInput instanceof HTMLSelectElement || presetInput instanceof HTMLInputElement ? presetInput.value : "");
    if (presetInput instanceof HTMLSelectElement || presetInput instanceof HTMLInputElement) {
      presetInput.value = nextKey;
    }
    const next = presets[nextKey];
    form.dataset.secretAppliedPreset = nextKey;

    form.querySelectorAll("[data-secret-preset-option]").forEach((btn) => {
      if (btn instanceof HTMLButtonElement) {
        btn.setAttribute("aria-pressed", btn.dataset.secretPresetOption === nextKey ? "true" : "false");
      }
    });

    const hostsField = form.querySelector("[data-secret-hosts]");
    const headerField = form.querySelector("[data-secret-header]");
    const schemeField = form.querySelector("[data-secret-scheme]");
    const prefixField = form.querySelector("[data-secret-prefix]");
    const presentationControl = form.querySelector("[data-secret-presentation-select]");

    if (next) {
      if (presentationControl instanceof HTMLSelectElement || presentationControl instanceof HTMLInputElement) {
        presentationControl.value = "header";
      }
      setAutoValue(hostsField, next.hosts, prev?.hosts);
      setAutoValue(headerField, next.header, prev?.header);
      setAutoValue(schemeField, next.scheme, prev?.scheme);
      setAutoValue(prefixField, next.prefix, prev?.prefix);
    } else if (prev) {
      setAutoValue(hostsField, "", prev.hosts);
      setAutoValue(headerField, "", prev.header);
      setAutoValue(schemeField, "", prev.scheme);
      setAutoValue(prefixField, "", prev.prefix);
    }
  };

  const updatePreview = (form, presentation) => {
    const preview = form.querySelector("[data-secret-preview]");
    if (!(preview instanceof HTMLElement)) return;
    const keyInput = form.querySelector("[data-secret-key-input]");
    const keyName =
      (keyInput instanceof HTMLInputElement ? keyInput.value.trim() : "") ||
      (form.dataset.secretOriginalKey || form.dataset.secretKeyFixed || "").trim() ||
      "SECRET_NAME";
    const hostsField = form.querySelector("[data-secret-hosts]");
    const hosts =
      hostsField instanceof HTMLTextAreaElement || hostsField instanceof HTMLInputElement
        ? hostsField.value
            .split(/[\n,\s]+/)
            .map((h) => h.trim())
            .filter(Boolean)
            .join(", ")
        : "";
    const hostLabel = hosts || "the hosts above";
    const prefixField = form.querySelector("[data-secret-prefix]");
    const prefix = prefixField instanceof HTMLInputElement ? prefixField.value.trim() : "";
    const placeholder = prefix ? `${prefix}cwp1_...` : "a proxy placeholder";

    if (presentation === "basic") {
      const userField = form.querySelector("[data-secret-username]");
      const user = userField instanceof HTMLInputElement && userField.value.trim()
        ? userField.value.trim()
        : "x-access-token";
      preview.textContent = `Sandboxes see $${keyName} (${placeholder}); outbound HTTPS requests to ${hostLabel} send Authorization: Basic (${user}).`;
      return;
    }
    if (presentation === "basic_user") {
      preview.textContent = `Sandboxes see $${keyName} (${placeholder}); outbound HTTPS requests to ${hostLabel} send Authorization: Basic (secret as username).`;
      return;
    }
    const headerField = form.querySelector("[data-secret-header]");
    const schemeField = form.querySelector("[data-secret-scheme]");
    const header = headerField instanceof HTMLInputElement && headerField.value.trim()
      ? headerField.value.trim()
      : "Authorization";
    const rawScheme = schemeField instanceof HTMLInputElement ? schemeField.value.trim() : "";
    const sentAs = !rawScheme || rawScheme.toLowerCase() === "none"
      ? header
      : `${header}: ${rawScheme}`;
    preview.textContent = `Sandboxes see $${keyName} (${placeholder}); outbound HTTPS requests to ${hostLabel} send ${sentAs}.`;
  };

  const sync = (form) => {
    const hostDriven = form.hasAttribute("data-secret-host-driven");
    const hostsField = form.querySelector("[data-secret-hosts]");
    const hostText =
      hostsField instanceof HTMLInputElement || hostsField instanceof HTMLTextAreaElement
        ? hostsField.value.trim()
        : "";
    const deliveryControl = form.querySelector("[data-secret-delivery-select]");
    const delivery = hostDriven
      ? (hostText ? "bound" : "plain")
      : (deliveryControl instanceof HTMLSelectElement || deliveryControl instanceof HTMLInputElement
        ? (deliveryControl.value === "bound" ? "bound" : "plain")
        : (form.dataset.secretDelivery || "plain"));
    form.dataset.secretDelivery = delivery;
    if (hostDriven && deliveryControl instanceof HTMLInputElement) {
      deliveryControl.value = delivery;
    }

    const hostHelp = form.querySelector("[data-secret-host-help]");
    if (hostHelp instanceof HTMLElement) {
      hostHelp.textContent = delivery === "bound"
        ? "Routed through the credential proxy — added only to HTTPS requests to this host."
        : "Leave blank for a plain env var. Setting a host routes it through the credential proxy.";
    }

    form.querySelectorAll("[data-secret-delivery-option]").forEach((btn) => {
      if (btn instanceof HTMLButtonElement) {
        btn.setAttribute("aria-pressed", btn.dataset.secretDeliveryOption === delivery ? "true" : "false");
      }
    });

    const initialDelivery = form.dataset.secretInitialDelivery || "";
    const originalKey = (form.dataset.secretOriginalKey || "").trim();
    const keyInput = form.querySelector("[data-secret-key-input]");
    const currentKey = keyInput instanceof HTMLInputElement ? keyInput.value.trim() : originalKey;
    const renaming = Boolean(originalKey && currentKey && currentKey !== originalKey);
    const deliveryHelp = form.querySelector("[data-secret-delivery-help]");
    if (deliveryHelp instanceof HTMLElement) {
      deliveryHelp.textContent = delivery === "bound"
        ? deliveryCopy.bound
        : (initialDelivery ? deliveryCopy.plainEdit : deliveryCopy.plain);
    }

    const valueLabel = form.querySelector("[data-secret-value-label]");
    if (valueLabel instanceof HTMLElement) {
      valueLabel.textContent = initialDelivery ? "Value" : (delivery === "bound" ? "Token" : "Value");
    }

    const valueHelp = form.querySelector("[data-secret-value-help]");
    if (valueHelp instanceof HTMLElement && !valueHelp.hasAttribute("data-secret-concise")) {
      valueHelp.textContent = valueHelpFor(initialDelivery, delivery, renaming);
    }

    const valueInput = form.querySelector("[data-secret-value-input]");
    if (valueInput instanceof HTMLInputElement) {
      if (initialDelivery) {
        const mustReenter =
          (initialDelivery === "bound" && (delivery !== "bound" || renaming))
          || (initialDelivery === "plain" && delivery === "plain" && !renaming);
        valueInput.required = mustReenter;
        valueInput.placeholder = initialDelivery === "bound" && delivery !== "bound"
          ? "Paste secret value"
          : "••••••••••••";
      } else {
        valueInput.required = true;
        valueInput.placeholder = delivery === "bound" ? "Paste token or secret" : "Paste secret value";
      }
    }

    const presentationControl = form.querySelector("[data-secret-presentation-select]");
    const rawPresentation =
      presentationControl instanceof HTMLSelectElement || presentationControl instanceof HTMLInputElement
        ? presentationControl.value
        : (form.dataset.secretPresentation || "header");
    const presentation =
      rawPresentation === "basic" || rawPresentation === "basic_user" ? rawPresentation : "header";
    form.dataset.secretPresentation = presentation;

    form.querySelectorAll("[data-secret-presentation-option]").forEach((btn) => {
      if (btn instanceof HTMLButtonElement) {
        btn.setAttribute("aria-pressed", btn.dataset.secretPresentationOption === presentation ? "true" : "false");
      }
    });

    const presentationHelp = form.querySelector("[data-secret-presentation-help]");
    if (presentationHelp instanceof HTMLElement) {
      presentationHelp.textContent = presentationCopy[presentation] || presentationCopy.header;
    }

    const bindingSection = form.querySelector("[data-secret-binding-section]");
    const bound = delivery === "bound";
    if (bindingSection instanceof HTMLElement) {
      setDisabled(bindingSection, !bound);
    }

    if (bound) {
      setDisabled(form.querySelector("[data-secret-header-fields]"), presentation !== "header");
      setDisabled(form.querySelector("[data-secret-basic-fields]"), presentation !== "basic");
      updatePreview(form, presentation);
    }
  };

  const resetDisabledFields = (form) => {
    form.querySelectorAll("input, select, textarea").forEach((field) => {
      if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) {
        if (field.disabled) field.value = field.defaultValue;
      } else if (field instanceof HTMLSelectElement && field.disabled) {
        Array.from(field.options).forEach((opt) => {
          opt.selected = opt.defaultSelected;
        });
      }
    });
  };

  const wire = (root) => {
    root.querySelectorAll("form[data-secret-binding-form]").forEach((form) => {
      if (!(form instanceof HTMLFormElement) || initialized.has(form)) return;
      initialized.add(form);
      const presetControl = form.querySelector("[data-secret-preset]");
      if (presetControl instanceof HTMLSelectElement || presetControl instanceof HTMLInputElement) {
        form.dataset.secretAppliedPreset = presetControl.value;
        if (presetControl instanceof HTMLSelectElement) {
          presetControl.addEventListener("change", () => {
            applyPreset(form);
            sync(form);
          });
        }
      }
      form.addEventListener("click", (event) => {
        const target = event.target instanceof Element ? event.target.closest("button") : null;
        if (!(target instanceof HTMLButtonElement)) return;
        if (target.hasAttribute("data-secret-delivery-option")) {
          const val = target.dataset.secretDeliveryOption === "bound" ? "bound" : "plain";
          const deliveryControl = form.querySelector("[data-secret-delivery-select]");
          if (deliveryControl instanceof HTMLInputElement || deliveryControl instanceof HTMLSelectElement) {
            deliveryControl.value = val;
          }
          form.dataset.secretDelivery = val;
          sync(form);
        } else if (target.hasAttribute("data-secret-presentation-option")) {
          const val = target.dataset.secretPresentationOption || "header";
          const presControl = form.querySelector("[data-secret-presentation-select]");
          if (presControl instanceof HTMLInputElement || presControl instanceof HTMLSelectElement) {
            presControl.value = val;
          }
          form.dataset.secretPresentation = val;
          sync(form);
        } else if (target.hasAttribute("data-secret-preset-option")) {
          const val = target.dataset.secretPresetOption || "";
          const next = form.dataset.secretAppliedPreset === val ? "" : val;
          applyPreset(form, next);
          sync(form);
        }
      });
      form.addEventListener("change", (event) => {
        if (event.target !== presetControl) sync(form);
      });
      form.addEventListener("input", () => sync(form));
      form.addEventListener("reset", () => {
        queueMicrotask(() => {
          if (presetControl instanceof HTMLSelectElement) {
            form.dataset.secretAppliedPreset = presetControl.value;
          }
          sync(form);
        });
      });
      const dialog = form.closest("dialog[data-dialog]");
      if (dialog instanceof HTMLDialogElement) {
        dialog.addEventListener("codewire:dialog-open", () => sync(form));
        dialog.addEventListener("codewire:discard-edits", () => {
          queueMicrotask(() => {
            form.querySelectorAll("input, select, textarea").forEach((field) => {
              if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) {
                field.value = field.defaultValue;
              } else if (field instanceof HTMLSelectElement) {
                Array.from(field.options).forEach((opt) => {
                  opt.selected = opt.defaultSelected;
                });
              }
            });
            if (presetSelect instanceof HTMLSelectElement) {
              form.dataset.secretAppliedPreset = presetSelect.value;
            }
            sync(form);
          });
        });
        dialog.addEventListener("close", () => {
          resetDisabledFields(form);
          sync(form);
        });
      }
      sync(form);
    });
  };

  wire(document);
  document.addEventListener("htmx:afterSwap", (event) => {
    if (event.target instanceof Element) wire(event.target);
  });
})();

// Copy a command (data-copy-command, the text of its box's <code>) or an
// agent prompt (data-copy-prompt, its data-copy-text). The button says it
// worked with a check for a moment; where the Clipboard API is unavailable
// the text is selected so the keyboard can copy it.
(() => {
  "use strict";
  const icon = (button, name) => {
    const use = button.querySelector("use");
    if (use) use.setAttribute("href", use.getAttribute("href").replace(/#icon-[a-z-]+$/, `#icon-${name}`));
  };
  document.addEventListener("click", async (event) => {
    if (!(event.target instanceof Element)) return;
    const button = event.target.closest("[data-copy-command], [data-copy-prompt], [data-copy-text]");
    if (!(button instanceof HTMLButtonElement)) return;
    const code = button.hasAttribute("data-copy-command") ? button.parentElement?.querySelector("code") : null;
    const text = code ? code.textContent : button.dataset.copyText;
    if (!text) return;
    const label = button.getAttribute("aria-label");
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(text);
    } catch {
      if (code) {
        const range = document.createRange();
        range.selectNodeContents(code);
        window.getSelection()?.removeAllRanges();
        window.getSelection()?.addRange(range);
      }
      return;
    }
    const words = button.querySelector("svg") ? null : button.textContent;
    const doneLabel = button.dataset.copyDone || cwT("copied");
    icon(button, "check");
    if (label) button.setAttribute("aria-label", doneLabel);
    if (words) button.textContent = doneLabel;
    window.setTimeout(() => {
      icon(button, "copy");
      if (label) button.setAttribute("aria-label", label);
      if (words) button.textContent = words;
    }, 1600);
  });
})();

// Take-snapshot dialog on the Snapshots page: keep the suggested name and live
// vs stopped capture description synchronized when switching Sandboxes, and
// skip live HTMX list refreshes while a row menu or dialog is open (#5383).
(() => {
  "use strict";
  const LIVE_HELP = "Captures a private snapshot of this running Sandbox's workspace disk without stopping processes. Delivered sign-ins are cleared.";
  const STOPPED_HELP = "Saves this stopped Sandbox's workspace disk as a private snapshot. Delivered sign-ins are cleared.";
  const wired = new WeakSet();

  const wireTakeSnapshot = (root) => {
    root.querySelectorAll("form[data-take-snapshot-form]").forEach((form) => {
      if (!(form instanceof HTMLFormElement) || wired.has(form)) return;
      wired.add(form);
      const select = form.querySelector("[data-snapshot-source-select]");
      const nameInput = form.querySelector("[data-snapshot-name-input]");
      const help = form.querySelector("[data-snapshot-capture-help]");
      if (!(select instanceof HTMLSelectElement)) return;
      let userEditedName = false;
      if (nameInput instanceof HTMLInputElement) {
        nameInput.addEventListener("input", () => { userEditedName = true; });
      }
      const sync = () => {
        const option = select.options[select.selectedIndex];
        if (!option) return;
        const suggested = option.dataset.suggestedName || "";
        const isLive = option.dataset.liveCapture === "true";
        if (nameInput instanceof HTMLInputElement && !userEditedName && suggested) {
          nameInput.value = suggested;
        }
        if (help instanceof HTMLElement) {
          help.textContent = isLive ? LIVE_HELP : STOPPED_HELP;
        }
      };
      select.addEventListener("change", sync);
      const dialog = form.closest("dialog[data-dialog]");
      dialog?.addEventListener("close", () => { userEditedName = false; });
      sync();
    });
  };

  document.addEventListener("htmx:beforeRequest", (event) => {
    const target = event.detail?.target;
    if (!(target instanceof HTMLElement) || !target.hasAttribute("data-snapshots-list")) return;
    if (event.detail?.requestConfig?.triggeringEvent?.type?.startsWith("codewire:live:")
        && target.querySelector("dialog[open], details[open]")) {
      event.preventDefault();
    }
  });

  wireTakeSnapshot(document);
  document.addEventListener("htmx:afterSwap", (event) => {
    if (event.target instanceof Element) wireTakeSnapshot(event.target);
  });
})();

// The Sandbox rail's tools: sort newest or oldest first (the server lists
// newest first), and show one status. The choice is the viewer's, kept in
// this browser, and applies to every rail on the page (the desktop sidebar
// and the phone drawer) and again after each refresh replaces the list.
(() => {
  "use strict";
  const KEY = "codewire.sandbox-rail-view.v1";
  const STATUSES = ["all", "running", "starting", "stopped", "failed"];
  const STATUS_BY_TONE = { success: "running", warning: "starting", neutral: "stopped", danger: "failed" };
  const read = () => {
    try {
      const value = JSON.parse(window.localStorage.getItem(KEY) || "{}");
      return {
        order: value.order === "oldest" ? "oldest" : "newest",
        status: STATUSES.includes(value.status) ? value.status : "all",
      };
    } catch {
      return { order: "newest", status: "all" };
    }
  };
  const view = read();
  const save = () => {
    try { window.localStorage.setItem(KEY, JSON.stringify(view)); } catch { /* The page still works without storage. */ }
  };
  const apply = () => {
    for (const rail of document.querySelectorAll("[data-sandbox-rail]")) {
      const list = rail.querySelector(".cw-rail-list");
      let empty = rail.querySelector("[data-rail-filter-empty]");
      if (!list) {
        empty?.remove();
        continue;
      }
      const items = Array.from(list.children);
      items.forEach((item, index) => {
        if (!item.dataset.railIndex) item.dataset.railIndex = String(index);
      });
      const direction = view.order === "oldest" ? -1 : 1;
      items.sort((a, b) => (Number(a.dataset.railIndex) - Number(b.dataset.railIndex)) * direction);
      list.append(...items);
      let shown = 0;
      for (const item of items) {
        const tone = item.querySelector(".cw-rail-dot")?.dataset.tone || "neutral";
        const match = view.status === "all" || STATUS_BY_TONE[tone] === view.status;
        item.hidden = !match;
        if (match) shown += 1;
      }
      if (shown === 0 && items.length > 0) {
        if (!empty) {
          empty = document.createElement("p");
          empty.className = "cw-rail-status";
          empty.dataset.railFilterEmpty = "";
          rail.append(empty);
        }
        empty.textContent = `No ${view.status} Sandboxes.`;
        empty.hidden = false;
      } else if (empty) {
        empty.hidden = true;
      }
    }
    for (const button of document.querySelectorAll("[data-rail-sort]")) {
      button.setAttribute("aria-label", view.order === "oldest" ? "Sort: oldest first" : "Sort: newest first");
      const use = button.querySelector("use");
      if (use) use.setAttribute("href", use.getAttribute("href").replace(/#icon-[a-z-]+$/, view.order === "oldest" ? "#icon-sort-asc" : "#icon-sort"));
    }
    for (const menu of document.querySelectorAll("[data-rail-filter]")) {
      menu.dataset.active = String(view.status !== "all");
      for (const option of menu.querySelectorAll("[data-rail-filter-value]")) {
        option.setAttribute("aria-pressed", String(option.dataset.railFilterValue === view.status));
      }
      menu.querySelector("summary")?.setAttribute("aria-label", view.status === "all" ? "Filter by status" : `Filter by status: ${view.status}`);
    }
  };
  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element)) return;
    if (event.target.closest("[data-rail-sort]")) {
      view.order = view.order === "oldest" ? "newest" : "oldest";
      save();
      apply();
      return;
    }
    const option = event.target.closest("[data-rail-filter-value]");
    if (option && STATUSES.includes(option.dataset.railFilterValue)) {
      view.status = option.dataset.railFilterValue;
      save();
      apply();
      option.closest("details")?.removeAttribute("open");
    }
  });
  document.addEventListener("htmx:afterSwap", (event) => {
    if (event.target instanceof Element && event.target.matches("[data-sandbox-rail]")) apply();
  });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", apply);
  else apply();
})();

// Sandbox sidebar `...` (more) popover menu: state-aware lifecycle actions
// rendered in a top-layer popover so it never clips inside the scrollable rail,
// paired with a shared confirmation dialog for destructive or disconnecting
// transitions (Delete, Stop, Hibernate).
(() => {
  "use strict";
  const POPOVER_ID = "rail-menu-popover";
  const GAP = 4;
  const MARGIN = 8;
  const PROGRESS_LABELS = {
    pending: "Pending…",
    creating: "Creating…",
    starting: "Starting…",
    stopping: "Stopping…",
    archiving: "Archiving…",
    restoring: "Restoring…",
    resizing: "Resizing…",
    destroying: "Deleting…",
    destroyed: "Deleted",
  };
  const CONFIRM_COPY = {
    delete: {
      title: (name) => `Delete ${name}?`,
      body: "This permanently deletes the Sandbox, its workspace disk, and any running processes. This cannot be undone.",
      submit: "Delete permanently",
      danger: true,
    },
    stop: {
      title: (name) => `Stop ${name}?`,
      body: "Running processes and terminal sessions will end. Workspace files are kept so you can start the Sandbox again.",
      submit: "Stop Sandbox",
      danger: false,
    },
    hibernate: {
      title: (name) => `Hibernate ${name}?`,
      body: "Saves VM memory and running processes to its encrypted disk and releases compute. Active terminal sessions will disconnect; starting the Sandbox again restores your processes and files.",
      submit: "Hibernate Sandbox",
      danger: false,
    },
  };

  let popover = null;
  let confirmDialog = null;
  let activeTrigger = null;
  let activeItem = null;
  let heldRail = null;
  let pendingTrigger = null;
  let pendingContext = null;
  let suppressToggleClick = null;

  const holdRail = (rail) => {
    if (heldRail && heldRail !== rail) delete heldRail.dataset.railHold;
    heldRail = rail instanceof HTMLElement ? rail : null;
    if (heldRail) heldRail.dataset.railHold = "true";
  };

  const releaseRail = () => {
    if (!heldRail) return;
    if (document.querySelector("[data-rail-new-session-popover]:popover-open, [data-rail-new-session-popover][data-popover-open='true']")) {
      heldRail = null;
      return;
    }
    delete heldRail.dataset.railHold;
    heldRail = null;
    document.body.dispatchEvent(new CustomEvent("codewire:rail-menu-closed"));
  };

  const supportsPopover = () => typeof HTMLElement !== "undefined" && typeof HTMLElement.prototype.showPopover === "function";

  const isPopoverOpen = () => {
    if (!popover) return false;
    return supportsPopover() ? popover.matches(":popover-open") : popover.dataset.popoverOpen === "true";
  };

  const ensurePopover = () => {
    if (popover && popover.isConnected) return popover;
    popover = document.createElement("div");
    popover.id = POPOVER_ID;
    popover.className = "cw-menu-panel cw-menu-panel--popover cw-rail-popover";
    popover.setAttribute("role", "menu");
    popover.setAttribute("tabindex", "-1");
    popover.dataset.railMenuPopover = "";
    if (supportsPopover()) popover.setAttribute("popover", "auto");
    document.body.append(popover);

    popover.addEventListener("toggle", (event) => {
      if (event.newState === "closed") cleanupActive();
    });
    popover.addEventListener("click", (event) => {
      const target = event.target instanceof Element ? event.target.closest("[role='menuitem']") : null;
      if (!(target instanceof HTMLButtonElement) || target.disabled || target.getAttribute("aria-disabled") === "true") return;
      runAction(target.dataset.railAction || "");
    });
    popover.addEventListener("keydown", onMenuKeydown);
    return popover;
  };

  const ensureConfirmDialog = () => {
    if (confirmDialog && confirmDialog.isConnected) return confirmDialog;
    const dialog = document.createElement("dialog");
    dialog.className = "cw-dialog";
    dialog.dataset.dialog = "";
    dialog.dataset.railConfirmDialog = "";
    dialog.setAttribute("aria-labelledby", "rail-confirm-title");
    dialog.setAttribute("aria-describedby", "rail-confirm-description");

    const header = document.createElement("header");
    header.className = "cw-dialog-header";
    const title = document.createElement("h2");
    title.id = "rail-confirm-title";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "cw-icon-button cw-dialog-close";
    closeBtn.dataset.dialogClose = "";
    closeBtn.setAttribute("aria-label", "Close");
    const closeIcon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    closeIcon.setAttribute("class", "cw-icon");
    closeIcon.setAttribute("aria-hidden", "true");
    const closeUse = document.createElementNS("http://www.w3.org/2000/svg", "use");
    closeUse.setAttribute("href", "/assets/codewire/icons-v2.svg#icon-close");
    closeIcon.append(closeUse);
    closeBtn.append(closeIcon);
    header.append(title, closeBtn);

    const body = document.createElement("div");
    body.className = "cw-dialog-body";
    const description = document.createElement("p");
    description.id = "rail-confirm-description";
    const form = document.createElement("form");
    form.id = "rail-confirm-form";
    form.method = "post";
    const csrfInput = document.createElement("input");
    csrfInput.type = "hidden";
    csrfInput.name = "_csrf";
    const idInput = document.createElement("input");
    idInput.type = "hidden";
    idInput.name = "environment_id";
    const returnInput = document.createElement("input");
    returnInput.type = "hidden";
    returnInput.name = "return_to";
    form.append(csrfInput, idInput, returnInput);
    body.append(description, form);

    const footer = document.createElement("footer");
    footer.className = "cw-dialog-actions";
    const cancel = document.createElement("button");
    cancel.className = "cw-button cw-button--outline";
    cancel.type = "button";
    cancel.dataset.dialogClose = "";
    cancel.autofocus = true;
    cancel.textContent = cwT("cancel");
    const submit = document.createElement("button");
    submit.className = "cw-button";
    submit.type = "submit";
    submit.setAttribute("form", "rail-confirm-form");
    footer.append(cancel, submit);

    dialog.append(header, body, footer);
    document.body.append(dialog);

    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) {
        const bounds = dialog.getBoundingClientRect();
        const outside = event.clientX < bounds.left || event.clientX > bounds.right
          || event.clientY < bounds.top || event.clientY > bounds.bottom;
        if (outside) dialog.close();
      }
    });
    dialog.addEventListener("close", () => {
      const opener = pendingTrigger;
      pendingTrigger = null;
      pendingContext = null;
      if (!isPopoverOpen()) releaseRail();
      if (opener instanceof HTMLElement && opener.isConnected && opener.getClientRects().length > 0) {
        opener.focus({ preventScroll: true });
      }
    });
    const OPTIMISTIC_LIFECYCLE = {
      delete: { state: "destroying", label: "deleting…", text: () => cwT("deleting"), deleting: true },
      stop: { state: "stopping", label: "stopping", text: () => "Stopping…", deleting: false },
      start: { state: "starting", label: "starting", text: () => "Starting…", deleting: false },
      suspend: { state: "suspending", label: "suspending…", text: () => "Suspending…", deleting: false },
      resume: { state: "resuming", label: "resuming…", text: () => "Resuming…", deleting: false },
      hibernate: { state: "hibernating", label: "hibernating", text: () => "Hibernating…", deleting: false },
    };
    const markOptimisticLifecycle = (envId, action) => {
      const spec = OPTIMISTIC_LIFECYCLE[action];
      if (!envId || !spec) return;
      const text = spec.text();
      document.querySelectorAll(`.cw-rail-item[data-rail-sandbox-id="${CSS.escape(envId)}"]`).forEach((item) => {
        if (!(item instanceof HTMLElement)) return;
        if (spec.deleting) item.dataset.railSandboxDeleting = "true";
        item.dataset.railSandboxState = spec.state;
        item.dataset.railSandboxStateLabel = spec.label;
        const dot = item.querySelector(".cw-rail-dot");
        if (dot instanceof HTMLElement) dot.dataset.tone = "warning";
        const meta = item.querySelector(".cw-rail-meta");
        if (meta) {
          let label = meta.querySelector(".cw-rail-deleting-label");
          if (!label) {
            label = document.createElement("span");
            label.className = "cw-rail-deleting-label";
            meta.insertBefore(label, dot || null);
          }
          label.textContent = text;
        }
      });
      const row = document.querySelector(`#environment-list tr[data-environment-id="${CSS.escape(envId)}"]`);
      if (row instanceof HTMLElement) {
        row.dataset.environmentState = spec.state;
        row.dataset.environmentStateLabel = spec.label;
        const badge = row.querySelector(".cw-status");
        if (badge instanceof HTMLElement) {
          badge.dataset.tone = "warning";
          badge.textContent = text;
        }
      }
      document.dispatchEvent(new CustomEvent("codewire:rail-cache-sync"));
    };
    const postRailLifecycle = (ctx, action, actionUrl, body) => {
      markOptimisticLifecycle(ctx.id, action);
      const onDeletedDetail = action === "delete" && window.location.pathname === `/${ctx.org}/${ctx.id}/`;
      void (async () => {
        try {
          const response = await fetch(actionUrl, {
            method: "POST",
            credentials: "same-origin",
            cache: "no-store",
            redirect: "error",
            headers: {
              Accept: "application/json",
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: body.toString(),
          });
          if (response.ok && onDeletedDetail) {
            window.location.assign(`/${encodeURIComponent(ctx.org)}/`);
            return;
          }
        } catch { /* Refresh reconciles server state below. */ }
        document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: ctx.id } }));
        const list = document.getElementById("environment-list");
        if (list) list.dispatchEvent(new CustomEvent("codewire:sandbox-list-refresh"));
      })();
    };

    form.addEventListener("submit", (event) => {
      if (!pendingContext) return;
      const ctx = pendingContext;
      const custom = new CustomEvent("codewire:rail-action", {
        bubbles: true,
        cancelable: true,
        detail: ctx,
      });
      if (!ctx.item.dispatchEvent(custom)) {
        event.preventDefault();
        dialog.close();
        return;
      }
      if (OPTIMISTIC_LIFECYCLE[ctx.action] && ctx.org && ctx.id) {
        event.preventDefault();
        const actionUrl = form.action;
        const body = new URLSearchParams();
        for (const [key, val] of new FormData(form).entries()) {
          if (typeof val === "string") body.append(key, val);
        }
        dialog.close();
        postRailLifecycle(ctx, ctx.action, actionUrl, body);
      }
    });

    confirmDialog = dialog;
    return confirmDialog;
  };

  const cleanupActive = ({ keepHold = false } = {}) => {
    if (activeTrigger) {
      activeTrigger.setAttribute("aria-expanded", "false");
      activeTrigger.removeAttribute("aria-controls");
    }
    if (activeItem && !activeItem.querySelector("[aria-expanded='true']")) {
      activeItem.removeAttribute("data-menu-open");
    }
    activeTrigger = null;
    activeItem = null;
    if (!keepHold && !(confirmDialog instanceof HTMLDialogElement && confirmDialog.open)) {
      releaseRail();
    }
  };

  const closeMenu = ({ restoreFocus = false, keepHold = false } = {}) => {
    const opener = activeTrigger;
    if (popover && isPopoverOpen()) {
      if (supportsPopover()) popover.hidePopover();
      else popover.removeAttribute("data-popover-open");
    }
    cleanupActive({ keepHold });
    if (restoreFocus && opener instanceof HTMLElement && opener.isConnected) {
      opener.focus({ preventScroll: true });
    }
  };

  const readContext = (trigger) => {
    const item = trigger.closest(".cw-rail-item");
    if (!(item instanceof HTMLElement)) return null;
    const section = item.closest(".cw-console-sandboxes");
    const nav = item.closest("nav");
    const org = section?.dataset.railSlug || "";
    const csrf = nav?.querySelector('form[data-sign-out] input[name="_csrf"]')?.value || "";
    const data = item.dataset;
    return {
      item,
      trigger,
      org,
      csrf,
      id: data.railSandboxId || "",
      name: data.railSandboxName || item.querySelector(".cw-rail-name")?.textContent?.trim() || "Sandbox",
      state: data.railSandboxState || "",
      stateLabel: data.railSandboxStateLabel || data.railSandboxState || "",
      confidential: data.railSandboxConfidential === "true",
      hibernated: data.railSandboxHibernated === "true",
      suspended: data.railSandboxSuspended === "true",
      canStart: data.railSandboxCanStart === "true",
      canStop: data.railSandboxCanStop === "true",
      canSuspend: data.railSandboxCanSuspend === "true",
      canResume: data.railSandboxCanResume === "true",
      canHibernate: data.railSandboxCanHibernate === "true",
      canDestroy: data.railSandboxCanDestroy === "true",
      deleting: data.railSandboxDeleting === "true",
    };
  };

  const buildGroups = (ctx) => {
    if (ctx.deleting) {
      return [[{
        action: "",
        label: PROGRESS_LABELS[ctx.state] || "Deleting…",
        disabled: true,
      }]];
    }
    const groups = [];
    const primary = [];
    if (ctx.canResume) primary.push({ action: "resume", label: "Resume", shortcut: "R" });
    if (ctx.canStart) primary.push({ action: "start", label: "Start", shortcut: "S" });
    if (ctx.canSuspend) primary.push({ action: "suspend", label: "Suspend", shortcut: "S" });
    if (ctx.canHibernate) primary.push({ action: "hibernate", label: "Hibernate", shortcut: "H", confirm: true });
    if (primary.length) groups.push(primary);

    if (ctx.canStop) {
      groups.push([{ action: "stop", label: "Stop", confirm: true }]);
    }

    if (!groups.length) {
      const label = PROGRESS_LABELS[ctx.state] || (ctx.stateLabel ? `${ctx.stateLabel.charAt(0).toUpperCase()}${ctx.stateLabel.slice(1)}…` : "In progress…");
      groups.push([{ action: "", label, disabled: true }]);
    }

    const tools = [{ action: "edit", label: "Edit", shortcut: "E", confirm: true }];
    if (ctx.confidential) {
      tools.push({ action: "trust", label: "Attestation & trust", confirm: true });
    }
    groups.push(tools);

    if (ctx.canDestroy) {
      groups.push([{ action: "delete", label: "Delete", shortcut: "D", danger: true, confirm: true }]);
    }
    return groups;
  };

  const renderMenu = (menu, ctx) => {
    menu.textContent = "";
    menu.setAttribute("aria-label", `More actions for ${ctx.name}`);
    const groups = buildGroups(ctx);
    groups.forEach((group, groupIndex) => {
      if (groupIndex > 0) {
        const separator = document.createElement("hr");
        separator.className = "cw-menu-separator";
        separator.setAttribute("role", "separator");
        menu.append(separator);
      }
      for (const entry of group) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = entry.danger ? "cw-menu-item cw-menu-danger" : "cw-menu-item";
        button.setAttribute("role", "menuitem");
        button.tabIndex = -1;
        if (entry.disabled) {
          button.setAttribute("aria-disabled", "true");
        } else {
          button.dataset.railAction = entry.action;
          if (entry.shortcut) button.dataset.railShortcut = entry.shortcut.toLowerCase();
          if (entry.confirm) button.setAttribute("aria-haspopup", "dialog");
        }
        const label = document.createElement("span");
        label.textContent = entry.label;
        button.append(label);
        if (entry.shortcut) {
          const kbd = document.createElement("kbd");
          kbd.className = "cw-menu-shortcut";
          kbd.setAttribute("aria-hidden", "true");
          kbd.textContent = entry.shortcut;
          button.append(kbd);
        }
        menu.append(button);
      }
    });
  };

  const placeMenu = () => {
    if (!popover || !activeTrigger || !isPopoverOpen()) return;
    const rail = activeTrigger.closest("[data-sandbox-rail]");
    const triggerRect = activeTrigger.getBoundingClientRect();
    if (triggerRect.width === 0 && triggerRect.height === 0) {
      closeMenu();
      return;
    }
    if (rail) {
      const railRect = rail.getBoundingClientRect();
      if (triggerRect.bottom < railRect.top || triggerRect.top > railRect.bottom) {
        closeMenu();
        return;
      }
    }
    const menuRect = popover.getBoundingClientRect();
    const width = menuRect.width || 192;
    const height = menuRect.height || 140;
    const spaceRight = window.innerWidth - triggerRect.left - MARGIN;
    const spaceLeft = triggerRect.right - MARGIN;
    const flipLeft = spaceRight < width && spaceLeft > spaceRight;
    const maxLeft = Math.max(MARGIN, window.innerWidth - width - MARGIN);
    const left = Math.min(Math.max(MARGIN, flipLeft ? triggerRect.right - width : triggerRect.left), maxLeft);
    const spaceBelow = window.innerHeight - triggerRect.bottom - GAP - MARGIN;
    const spaceAbove = triggerRect.top - GAP - MARGIN;
    const flipUp = spaceBelow < height && spaceAbove > spaceBelow;
    const top = flipUp
      ? Math.max(MARGIN, triggerRect.top - height - GAP)
      : Math.max(MARGIN, Math.min(window.innerHeight - height - MARGIN, triggerRect.bottom + GAP));
    popover.dataset.placement = flipUp ? "top" : "bottom";
    popover.dataset.align = flipLeft ? "end" : "start";
    popover.style.left = `${Math.round(left)}px`;
    popover.style.top = `${Math.round(top)}px`;
  };

  const enabledItems = () => {
    if (!popover) return [];
    return Array.from(popover.querySelectorAll("[role='menuitem']")).filter(
      (node) => node instanceof HTMLButtonElement && !node.disabled && node.getAttribute("aria-disabled") !== "true",
    );
  };

  const openMenu = (trigger, { focus = "none" } = {}) => {
    const ctx = readContext(trigger);
    if (!ctx) return;
    const wasSame = activeTrigger === trigger && isPopoverOpen();
    if (wasSame) {
      closeMenu({ restoreFocus: focus !== "none" });
      return;
    }
    if (isPopoverOpen()) closeMenu();

    const menu = ensurePopover();
    renderMenu(menu, ctx);
    activeTrigger = trigger;
    activeItem = ctx.item;
    holdRail(ctx.item.closest("[data-sandbox-rail]"));
    ctx.item.setAttribute("data-menu-open", "true");
    trigger.setAttribute("aria-expanded", "true");
    trigger.setAttribute("aria-controls", POPOVER_ID);

    if (supportsPopover()) menu.showPopover();
    else menu.dataset.popoverOpen = "true";
    placeMenu();

    const items = enabledItems();
    if (focus === "first" && items.length) items[0].focus({ preventScroll: true });
    else if (focus === "last" && items.length) items[items.length - 1].focus({ preventScroll: true });
    else menu.focus({ preventScroll: true });
  };

  const returnToDetail = (ctx, action) => {
    if (action === "delete" || !ctx.org || !ctx.id) return "";
    const detailPath = `/${ctx.org}/${ctx.id}/`;
    return window.location.pathname === detailPath ? "detail" : "";
  };

  const submitAction = (ctx, action) => {
    const custom = new CustomEvent("codewire:rail-action", {
      bubbles: true,
      cancelable: true,
      detail: { ...ctx, action },
    });
    if (!ctx.item.dispatchEvent(custom)) return;
    if (!ctx.org || !ctx.id) return;
    const actionUrl = `/${encodeURIComponent(ctx.org)}/_actions/sandboxes/${encodeURIComponent(action)}`;
    const body = new URLSearchParams();
    body.append("_csrf", ctx.csrf);
    body.append("environment_id", ctx.id);
    const ret = returnToDetail(ctx, action);
    if (ret) body.append("return_to", ret);
    const optimisticMap = {
      start: { state: "starting", label: "starting", text: "Starting…" },
      stop: { state: "stopping", label: "stopping", text: "Stopping…" },
      suspend: { state: "suspending", label: "suspending…", text: "Suspending…" },
      resume: { state: "resuming", label: "resuming…", text: "Resuming…" },
      hibernate: { state: "hibernating", label: "hibernating", text: "Hibernating…" },
    };
    const spec = optimisticMap[action];
    if (spec) {
      document.querySelectorAll(`.cw-rail-item[data-rail-sandbox-id="${CSS.escape(ctx.id)}"]`).forEach((item) => {
        if (!(item instanceof HTMLElement)) return;
        item.dataset.railSandboxState = spec.state;
        item.dataset.railSandboxStateLabel = spec.label;
        const dot = item.querySelector(".cw-rail-dot");
        if (dot instanceof HTMLElement) dot.dataset.tone = "warning";
        const meta = item.querySelector(".cw-rail-meta");
        if (meta) {
          let label = meta.querySelector(".cw-rail-deleting-label");
          if (!label) {
            label = document.createElement("span");
            label.className = "cw-rail-deleting-label";
            meta.insertBefore(label, dot || null);
          }
          label.textContent = spec.text;
        }
      });
      const row = document.querySelector(`#environment-list tr[data-environment-id="${CSS.escape(ctx.id)}"]`);
      if (row instanceof HTMLElement) {
        row.dataset.environmentState = spec.state;
        row.dataset.environmentStateLabel = spec.label;
        const badge = row.querySelector(".cw-status");
        if (badge instanceof HTMLElement) {
          badge.dataset.tone = "warning";
          badge.textContent = spec.text;
        }
      }
      document.dispatchEvent(new CustomEvent("codewire:rail-cache-sync"));
      void (async () => {
        try {
          await fetch(actionUrl, {
            method: "POST",
            credentials: "same-origin",
            cache: "no-store",
            redirect: "error",
            headers: {
              Accept: "application/json",
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: body.toString(),
          });
        } catch { /* Refresh reconciles server state below. */ }
        document.body.dispatchEvent(new CustomEvent("codewire:live:sandbox", { detail: { environment: ctx.id } }));
        const list = document.getElementById("environment-list");
        if (list) list.dispatchEvent(new CustomEvent("codewire:sandbox-list-refresh"));
      })();
      return;
    }
    const form = document.createElement("form");
    form.method = "post";
    form.action = actionUrl;
    form.hidden = true;
    for (const [name, value] of body.entries()) {
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = name;
      input.value = value;
      form.append(input);
    }
    document.body.append(form);
    form.submit();
  };

  const openConfirm = (ctx, action) => {
    const spec = CONFIRM_COPY[action];
    if (!spec) return;
    const dialog = ensureConfirmDialog();
    const title = dialog.querySelector("#rail-confirm-title");
    const description = dialog.querySelector("#rail-confirm-description");
    const form = dialog.querySelector("form");
    const submit = dialog.querySelector('button[type="submit"]');
    if (!title || !description || !(form instanceof HTMLFormElement) || !(submit instanceof HTMLButtonElement)) return;

    title.textContent = spec.title(ctx.name);
    description.textContent = spec.body;
    submit.textContent = spec.submit;
    submit.className = spec.danger ? "cw-button cw-danger-button" : "cw-button";
    form.action = ctx.org ? `/${encodeURIComponent(ctx.org)}/_actions/sandboxes/${encodeURIComponent(action)}` : "#";
    const csrfField = form.elements.namedItem("_csrf");
    const idField = form.elements.namedItem("environment_id");
    const returnField = form.elements.namedItem("return_to");
    if (csrfField instanceof HTMLInputElement) csrfField.value = ctx.csrf;
    if (idField instanceof HTMLInputElement) idField.value = ctx.id;
    if (returnField instanceof HTMLInputElement) returnField.value = returnToDetail(ctx, action);

    pendingTrigger = ctx.trigger;
    pendingContext = { ...ctx, action };
    if (!dialog.open) dialog.showModal();
  };

  const runAction = (action) => {
    if (!action || !activeTrigger) return;
    const ctx = readContext(activeTrigger);
    if (!ctx) return;
    if (action === "edit") {
      closeMenu();
      const custom = new CustomEvent("codewire:rail-action", {
        bubbles: true,
        cancelable: true,
        detail: { ...ctx, action: "edit" },
      });
      if (!ctx.item.dispatchEvent(custom)) return;
      const dialog = document.getElementById("sandbox-ports");
      const onDetailPage = Boolean(ctx.org && ctx.id) && window.location.pathname === `/${ctx.org}/${ctx.id}/`;
      const isInventoryDialog = dialog instanceof HTMLDialogElement && dialog.hasAttribute("data-inventory-settings-dialog");
      const isFixture = window.location.pathname.includes("/reference/fixtures/");
      if (dialog instanceof HTMLDialogElement && isInventoryDialog && ctx.org && ctx.id) {
        const settingsUrl = `/${encodeURIComponent(ctx.org)}/${encodeURIComponent(ctx.id)}/_fragments/sandbox-settings`;
        const headerTitle = dialog.querySelector("[data-workspace-settings-title]");
        const headerBack = dialog.querySelector("[data-workspace-back]");
        const baseTitle = ctx.name ? `Edit ${ctx.name}` : "Edit Machine";
        if (headerTitle) {
          headerTitle.dataset.defaultTitle = baseTitle;
          headerTitle.textContent = baseTitle;
        }
        if (headerBack) headerBack.hidden = true;
        delete dialog.dataset.pendingWorkspaceDetail;
        dialog.setAttribute("hx-get", settingsUrl);
        const content = dialog.querySelector("#sandbox-settings-content");
        if (content) {
          const loading = document.createElement("p");
          loading.setAttribute("role", "status");
          loading.textContent = cwT("loadingSandboxSettings");
          content.replaceChildren(loading);
        }
        window.htmx?.process(dialog);
        document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog, opener: ctx.trigger } }));
      } else if (dialog instanceof HTMLDialogElement && (onDetailPage || isFixture || !ctx.org || !ctx.id)) {
        document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog, opener: ctx.trigger } }));
      } else if (ctx.org && ctx.id) {
        window.location.assign(`/${encodeURIComponent(ctx.org)}/${encodeURIComponent(ctx.id)}/?edit=1`);
      }
      return;
    }
    if (action === "trust") {
      closeMenu();
      const custom = new CustomEvent("codewire:rail-action", {
        bubbles: true,
        cancelable: true,
        detail: { ...ctx, action: "trust" },
      });
      if (!ctx.item.dispatchEvent(custom)) return;
      const onDetailPage = Boolean(ctx.org && ctx.id) && window.location.pathname === `/${ctx.org}/${ctx.id}/`;
      const detailDialog = onDetailPage ? document.getElementById("sandbox-trust") : null;
      const rowDialog = ctx.id ? document.getElementById(`sandbox-${ctx.id}-trust`) : null;
      if (detailDialog instanceof HTMLDialogElement) {
        document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog: detailDialog, opener: ctx.trigger } }));
        return;
      }
      if (rowDialog instanceof HTMLDialogElement) {
        document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog: rowDialog, opener: ctx.trigger } }));
        return;
      }
      if (ctx.org && ctx.id && window.htmx) {
        let dialog = document.getElementById("rail-trust-dialog");
        if (!(dialog instanceof HTMLDialogElement)) {
          dialog = document.createElement("dialog");
          dialog.id = "rail-trust-dialog";
          dialog.className = "cw-dialog cw-trust-dialog";
          dialog.setAttribute("data-dialog", "");
          dialog.setAttribute("aria-labelledby", "rail-trust-title");
          dialog.setAttribute("hx-trigger", "codewire:dialog-open");
          dialog.setAttribute("hx-request", '{"timeout":30000}');
          dialog.setAttribute("hx-target", "#rail-trust-content");
          const header = document.createElement("header");
          header.className = "cw-dialog-header";
          const h2 = document.createElement("h2");
          h2.id = "rail-trust-title";
          const headerCloseBtn = document.createElement("button");
          headerCloseBtn.type = "button";
          headerCloseBtn.className = "cw-icon-button cw-dialog-close";
          headerCloseBtn.setAttribute("data-dialog-close", "");
          headerCloseBtn.setAttribute("aria-label", "Close");
          const closeIcon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
          closeIcon.setAttribute("class", "cw-icon");
          closeIcon.setAttribute("aria-hidden", "true");
          const closeUse = document.createElementNS("http://www.w3.org/2000/svg", "use");
          closeUse.setAttribute("href", "/assets/codewire/icons-v2.svg#icon-close");
          closeIcon.append(closeUse);
          headerCloseBtn.append(closeIcon);
          header.append(h2, headerCloseBtn);
          const err = document.createElement("p");
          err.className = "cw-dialog-body cw-alert cw-alert--error";
          err.setAttribute("data-dialog-load-error", "");
          err.setAttribute("role", "alert");
          err.hidden = true;
          err.textContent = "Attestation report could not be loaded. Reopen this dialog to try again.";
          const body = document.createElement("div");
          body.className = "cw-dialog-body";
          body.id = "rail-trust-content";
          const footer = document.createElement("footer");
          footer.className = "cw-dialog-actions";
          const closeBtn = document.createElement("button");
          closeBtn.type = "button";
          closeBtn.className = "cw-button cw-button--outline";
          closeBtn.setAttribute("data-dialog-close", "");
          closeBtn.textContent = "Close";
          footer.append(closeBtn);
          dialog.append(header, err, body, footer);
          document.body.append(dialog);
        }
        const title = dialog.querySelector("#rail-trust-title");
        if (title) title.textContent = ctx.name ? `Attestation & trust · ${ctx.name}` : "Attestation & trust";
        const content = dialog.querySelector("#rail-trust-content");
        if (content) {
          const loading = document.createElement("p");
          loading.setAttribute("role", "status");
          loading.textContent = "Loading attestation report…";
          content.replaceChildren(loading);
        }
        dialog.setAttribute("hx-get", `/${encodeURIComponent(ctx.org)}/${encodeURIComponent(ctx.id)}/_fragments/trust-report`);
        window.htmx.process(dialog);
        document.dispatchEvent(new CustomEvent("codewire:open-dialog", { detail: { dialog, opener: ctx.trigger } }));
      } else if (ctx.org && ctx.id) {
        window.location.assign(`/${encodeURIComponent(ctx.org)}/?trust=${encodeURIComponent(ctx.id)}`);
      }
      return;
    }
    if (CONFIRM_COPY[action]) {
      closeMenu({ keepHold: true });
      openConfirm(ctx, action);
    } else {
      closeMenu();
      submitAction(ctx, action);
    }
  };

  const onMenuKeydown = (event) => {
    if (!isPopoverOpen()) return;
    const items = enabledItems();
    const currentIndex = items.indexOf(document.activeElement);
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (items.length) items[(currentIndex + 1 + items.length) % items.length].focus({ preventScroll: true });
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (items.length) items[(currentIndex - 1 + items.length) % items.length].focus({ preventScroll: true });
      return;
    }
    if (event.key === "Home") {
      event.preventDefault();
      if (items.length) items[0].focus({ preventScroll: true });
      return;
    }
    if (event.key === "End") {
      event.preventDefault();
      if (items.length) items[items.length - 1].focus({ preventScroll: true });
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeMenu({ restoreFocus: true });
      return;
    }
    if (event.key === "Tab") {
      closeMenu();
      return;
    }
    if (event.key.length === 1 && !event.metaKey && !event.ctrlKey && !event.altKey) {
      const key = event.key.toLowerCase();
      const match = items.find((item) => item.dataset.railShortcut === key);
      if (match) {
        event.preventDefault();
        runAction(match.dataset.railAction || "");
      }
    }
  };

  document.addEventListener("pointerdown", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const trigger = target?.closest("[data-rail-more]");
    suppressToggleClick = trigger instanceof HTMLButtonElement && activeTrigger === trigger && isPopoverOpen()
      ? trigger
      : null;
  }, true);

  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const trigger = target?.closest("[data-rail-more]");
    if (trigger instanceof HTMLButtonElement) {
      event.preventDefault();
      event.stopPropagation();
      if (suppressToggleClick === trigger) {
        suppressToggleClick = null;
        return;
      }
      suppressToggleClick = null;
      openMenu(trigger, { focus: event.detail === 0 ? "first" : "none" });
      return;
    }
    suppressToggleClick = null;
    if (!supportsPopover() && isPopoverOpen() && target && !popover.contains(target)) {
      closeMenu();
    }
  });

  document.addEventListener("keydown", (event) => {
    const target = event.target instanceof HTMLElement ? event.target : null;
    const trigger = target?.closest("[data-rail-more]");
    if (trigger instanceof HTMLButtonElement) {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        openMenu(trigger, { focus: "first" });
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        openMenu(trigger, { focus: "last" });
      }
    } else if (!supportsPopover() && event.key === "Escape" && isPopoverOpen()) {
      event.preventDefault();
      closeMenu({ restoreFocus: true });
    }
  });

  window.addEventListener("resize", placeMenu);
  document.addEventListener("scroll", placeMenu, true);
  document.addEventListener("htmx:afterSwap", (event) => {
    if (event.target instanceof Element && event.target.matches("[data-sandbox-rail]") && isPopoverOpen()) {
      closeMenu();
    }
  });
})();

// The account home renders its shell first; its checklist and organization
// cards arrive as one fragment. While it loads the region is busy beside a
// status, which says "Still loading…" after 5 seconds. A transient failure
// (no response, a timeout, 5xx or 429) is retried after 1 s and then 3 s,
// saying so; after that, or at once for a definite failure, the status says
// what failed and a Retry button starts again.
(() => {
  "use strict";
  const retryDelays = [1_000, 3_000];
  const states = new WeakMap();
  const regionOf = (event) =>
    event.target instanceof Element && event.target.matches("[data-account-overview]") ? event.target : null;
  const stateOf = (region) => {
    if (!states.has(region)) states.set(region, { attempt: 0, slow: 0 });
    return states.get(region);
  };
  const say = (region, text) => {
    const status = region.querySelector("[data-account-overview-status]");
    if (status) status.textContent = text;
  };
  const show = (region, selector, shown) => {
    const node = region.querySelector(selector);
    if (node) node.hidden = !shown;
  };
  document.addEventListener("htmx:beforeRequest", (event) => {
    const region = regionOf(event);
    if (!region) return;
    const state = stateOf(region);
    region.setAttribute("aria-busy", "true");
    window.clearTimeout(state.slow);
    state.slow = window.setTimeout(() => say(region, "Still loading…"), 5_000);
  });
  document.addEventListener("htmx:afterRequest", (event) => {
    const region = regionOf(event);
    if (!region) return;
    const state = stateOf(region);
    window.clearTimeout(state.slow);
    if (event.detail?.successful) {
      state.attempt = 0;
      region.setAttribute("aria-busy", "false");
    }
  });
  const failed = (event) => {
    const region = regionOf(event);
    if (!region) return;
    const state = stateOf(region);
    const status = event.detail?.xhr?.status ?? 0;
    const transient = event.type !== "htmx:responseError" || status === 0 || status === 429 || status >= 500;
    if (transient && state.attempt < retryDelays.length) {
      state.attempt += 1;
      say(region, `Retrying (${state.attempt} of ${retryDelays.length})…`);
      window.setTimeout(() => region.dispatchEvent(new CustomEvent("account-overview-retry")), retryDelays[state.attempt - 1]);
      return;
    }
    region.setAttribute("aria-busy", "false");
    say(region, "Your organizations could not be loaded.");
    show(region, "[data-account-overview-spinner]", false);
    show(region, "[data-account-overview-skeleton]", false);
    show(region, "[data-account-overview-failed]", true);
  };
  ["htmx:sendError", "htmx:responseError", "htmx:timeout"].forEach((name) => document.addEventListener(name, failed));
  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element) || !event.target.closest("[data-account-overview-retry]")) return;
    const region = event.target.closest("[data-account-overview]");
    if (!region) return;
    stateOf(region).attempt = 0;
    say(region, "Loading your organizations…");
    show(region, "[data-account-overview-spinner]", true);
    show(region, "[data-account-overview-skeleton]", true);
    show(region, "[data-account-overview-failed]", false);
    region.dispatchEvent(new CustomEvent("account-overview-retry"));
  });
})();

// Sidebar sessions per Sandbox (#7039): zero-polling live sessions inside the
// console sidebar, collapsed 58px icon rail, and mobile switcher drawer.
//
// Security & lifecycle invariants:
// - Never fetches sessions for suspended, hibernated, or non-running Sandboxes.
// - Never uses innerHTML; constructs every DOM node via createElement / NS.
// - Never uses setInterval; updates strictly on load/swap and LiveService
//   `codewire:live:session`, `codewire:live:sandbox`, and `codewire:live:resync`.
(() => {
  "use strict";
  const SVG_NS = "http://www.w3.org/2000/svg";
  const COLLAPSE_KEY = "codewire.sidebar-sessions-collapsed.v1";
  const ATTENTION_KEY = "codewire.sidebar-attention-only.v1";
  const SWR_ROOT_PREFIX = "codewire.swr.v1:";
  const SWR_SESSIONS_TTL_MS = 10 * 60 * 1000;
  const SWR_SESSIONS_MAX_BYTES = 128 * 1024;
  const SWR_SEEN_MAX_ENTRIES = 200;
  const APP_ICON_MAP = {
    claude: "claude",
    codex: "codex",
    gemini: "gemini",
    pi: "pi",
    agy: "antigravity",
    antigravity: "antigravity",
    openai: "openai",
    desktop: "monitor",
    terminal: "prompt",
  };
  const ATTENTION_STATES = new Set(["working", "blocked", "error"]);
  const UNREAD_STATES = new Set(["blocked", "error", "done"]);

  const sessionCache = new Map();
  const inFlight = new Set();
  const pendingRefetch = new Map();
  const localSessionEpoch = new Map();
  const seenSessions = new Set();
  const activeSession = { environmentId: null, kind: null, sessionId: null };
  const NEW_SESSION_POPOVER_ID = "rail-new-session-popover";
  const NEW_SESSION_MARGIN = 8;
  const NEW_SESSION_GAP = 4;
  let cacheEpoch = 0;
  let accountIdCache = "";
  let newSessionPopover = null;
  let newSessionAnchor = null;
  let newSessionItem = null;
  let newSessionHeldRail = null;
  let suppressNewSessionToggleClick = null;

  const readCollapsed = () => {
    try {
      const parsed = JSON.parse(window.localStorage.getItem(COLLAPSE_KEY) || "{}");
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  };
  const collapsedMap = readCollapsed();
  const saveCollapsed = () => {
    try { window.localStorage.setItem(COLLAPSE_KEY, JSON.stringify(collapsedMap)); } catch { /* Storage is optional. */ }
  };

  let attentionOnly = (() => {
    try { return window.localStorage.getItem(ATTENTION_KEY) === "true"; } catch { return false; }
  })();
  const saveAttention = () => {
    try { window.localStorage.setItem(ATTENTION_KEY, String(attentionOnly)); } catch { /* Storage is optional. */ }
  };

  const iconsBase = () => {
    const use = document.querySelector(".cw-console-sidebar use[href*='#icon-']");
    const href = use?.getAttribute("href") || "/assets/codewire/icons-v2.svg#icon-sidebar";
    const hash = href.indexOf("#");
    return hash >= 0 ? href.slice(0, hash) : "/assets/codewire/icons-v2.svg";
  };

  const makeIcon = (symbol, extraClass = "") => {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", extraClass ? `cw-icon ${extraClass}` : "cw-icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", `${iconsBase()}#icon-${symbol}`);
    svg.append(use);
    return svg;
  };

  const currentWorkspaceEnv = () =>
    document.querySelector(".cw-workspace:not([hidden]) [data-durable-terminal]")?.dataset.terminalEnvironmentId
    || document.querySelector(".cw-workspace:not([hidden])")?.dataset.sandboxEnvironmentId
    || document.querySelector("[data-durable-terminal]")?.dataset.terminalEnvironmentId
    || "";

  const currentActor = () =>
    (document.querySelector("[data-account-id]")?.getAttribute("data-account-id")
      || document.querySelector("[data-create-draft-actor]")?.getAttribute("data-create-draft-actor")
      || "").trim();

  const liveRailSlug = () => {
    const rail = document.querySelector("[data-sandbox-rail]:not([data-rail-static-sessions='true'])");
    return rail?.closest("[data-rail-slug]")?.dataset.railSlug || "";
  };

  const swrStorages = (actor) => (actor ? [window.sessionStorage, window.localStorage] : [window.sessionStorage]);

  const swrKey = (kind, slug, actor) =>
    actor ? `${SWR_ROOT_PREFIX}actor:${actor}:${kind}:${slug}` : `${SWR_ROOT_PREFIX}${kind}:${slug}`;

  const readSwrJson = (kind, slug, storages = null) => {
    if (!slug) return null;
    const actor = currentActor();
    const key = swrKey(kind, slug, actor);
    for (const storage of storages || swrStorages(actor)) {
      try {
        const raw = storage.getItem(key);
        if (!raw || raw.length > SWR_SESSIONS_MAX_BYTES) continue;
        return JSON.parse(raw);
      } catch { /* Optional SWR cache. */ }
    }
    return null;
  };

  const writeSwrJson = (kind, slug, value, storages = null) => {
    if (!slug) return;
    const actor = currentActor();
    const key = swrKey(kind, slug, actor);
    try {
      const payload = JSON.stringify(value);
      if (payload.length > SWR_SESSIONS_MAX_BYTES) return;
      for (const storage of storages || swrStorages(actor)) {
        try { storage.setItem(key, payload); } catch { /* Storage quota or denial is non-fatal. */ }
      }
    } catch { /* Serialization failure is non-fatal. */ }
  };

  const removeSwrKey = (kind, slug) => {
    if (!slug) return;
    const actor = currentActor();
    const key = swrKey(kind, slug, actor);
    for (const storage of [window.sessionStorage, window.localStorage]) {
      try { storage.removeItem(key); } catch { /* Storage denial is non-fatal. */ }
    }
  };

  const sanitizeCachedSession = (entry) => {
    if (!entry || typeof entry !== "object" || typeof entry.id !== "string" || !entry.id
      || typeof entry.kind !== "string" || !entry.kind
      || typeof entry.title !== "string" || typeof entry.state !== "string") return null;
    const sanitized = {
      id: entry.id,
      kind: entry.kind,
      app: typeof entry.app === "string" ? entry.app : "",
      title: entry.title,
      state: entry.state,
      activity: typeof entry.activity === "string" ? entry.activity : "",
      kindDetail: typeof entry.kindDetail === "string" ? entry.kindDetail : "",
    };
    if (typeof entry.driverId === "string" && entry.driverId) sanitized.driverId = entry.driverId;
    if (typeof entry.launchGeneration === "number" && Number.isFinite(entry.launchGeneration)) {
      sanitized.launchGeneration = entry.launchGeneration;
    }
    return sanitized;
  };

  const saveSessionCache = (slug) => {
    if (!slug) return;
    const liveEnvIds = new Set();
    for (const rail of document.querySelectorAll("[data-sandbox-rail]:not([data-rail-static-sessions='true'])")) {
      if (rail.dataset.railLoading === "true") continue;
      if ((rail.closest("[data-rail-slug]")?.dataset.railSlug || "") !== slug) continue;
      for (const item of rail.querySelectorAll(".cw-rail-item[data-rail-sandbox-id]")) {
        if (item.dataset.railSandboxId) liveEnvIds.add(item.dataset.railSandboxId);
      }
    }
    const sessionsByEnv = {};
    for (const [envId, list] of sessionCache.entries()) {
      if (liveEnvIds.size > 0 && !liveEnvIds.has(envId)) continue;
      if (!Array.isArray(list)) continue;
      sessionsByEnv[envId] = list.map(sanitizeCachedSession).filter(Boolean);
    }
    writeSwrJson("sidebar-sessions", slug, { at: Date.now(), sessionsByEnv });
  };

  const saveSeenSessions = (slug) => {
    if (!slug) return;
    const entries = Array.from(seenSessions).slice(-SWR_SEEN_MAX_ENTRIES);
    writeSwrJson("sidebar-seen", slug, { at: Date.now(), entries });
  };

  const saveRailScroll = (slug, top) => {
    if (!slug || !Number.isFinite(top) || top < 0) return;
    writeSwrJson("sidebar-scroll", slug, { at: Date.now(), top: Math.round(top) }, [window.sessionStorage]);
  };

  const hydrateSessionCache = () => {
    const slug = liveRailSlug();
    if (!slug) return;
    const now = Date.now();
    const cached = readSwrJson("sidebar-sessions", slug);
    if (cached && typeof cached.at === "number" && now - cached.at <= SWR_SESSIONS_TTL_MS && cached.at <= now + 5000
      && cached.sessionsByEnv && typeof cached.sessionsByEnv === "object" && !Array.isArray(cached.sessionsByEnv)) {
      for (const [envId, list] of Object.entries(cached.sessionsByEnv)) {
        if (!envId || sessionCache.has(envId) || !Array.isArray(list)) continue;
        sessionCache.set(envId, list.map(sanitizeCachedSession).filter(Boolean));
      }
    }
    const seen = readSwrJson("sidebar-seen", slug);
    if (seen && typeof seen.at === "number" && now - seen.at <= SWR_SESSIONS_TTL_MS && seen.at <= now + 5000
      && Array.isArray(seen.entries)) {
      for (const entry of seen.entries) {
        if (typeof entry === "string" && entry) seenSessions.add(entry);
      }
    }
  };

  const restoreRailScroll = () => {
    const slug = liveRailSlug();
    if (!slug) return;
    const now = Date.now();
    const saved = readSwrJson("sidebar-scroll", slug, [window.sessionStorage]);
    if (!saved || typeof saved.at !== "number" || now - saved.at > SWR_SESSIONS_TTL_MS || saved.at > now + 5000
      || typeof saved.top !== "number" || !Number.isFinite(saved.top) || saved.top <= 0) return;
    for (const rail of document.querySelectorAll("[data-sandbox-rail]:not([data-rail-static-sessions='true'])")) {
      if ((rail.closest("[data-rail-slug]")?.dataset.railSlug || "") === slug) {
        rail.scrollTop = saved.top;
      }
    }
  };

  const hydrateActiveSessionFromUrl = () => {
    const envId = currentWorkspaceEnv();
    if (!envId) return;
    try {
      const raw = new URLSearchParams(window.location.search).get("open");
      if (!raw) return;
      if (raw === "desktop") {
        activeSession.environmentId = envId;
        activeSession.kind = "desktop";
        activeSession.sessionId = "desktop";
      } else if (raw.startsWith("agent:") && raw.length > 6) {
        activeSession.environmentId = envId;
        activeSession.kind = "agent";
        activeSession.sessionId = raw.slice(6);
      } else if (raw.startsWith("terminal:") && raw.length > 9) {
        activeSession.environmentId = envId;
        activeSession.kind = "terminal";
        activeSession.sessionId = raw.slice(9);
      }
    } catch { /* Ignore malformed query parameters. */ }
  };

  const csrfToken = () =>
    document.querySelector('input[name="_csrf"]')?.value || "";

  const isRunningActive = (item) =>
    item.dataset.railSandboxState === "running"
    && item.dataset.railSandboxSuspended !== "true"
    && item.dataset.railSandboxHibernated !== "true"
    && item.dataset.railSandboxDeleting !== "true";

  const isUnread = (envId, session) => {
    if (!UNREAD_STATES.has(session.state)) return false;
    const key = `${envId}:${session.id}:${session.state}`;
    return !seenSessions.has(key);
  };

  const markRead = (envId, sessionId, { render = true } = {}) => {
    const sessions = sessionCache.get(envId) || [];
    let changed = false;
    for (const s of sessions) {
      if (s.id === sessionId) {
        const key = `${envId}:${s.id}:${s.state}`;
        if (!seenSessions.has(key)) {
          seenSessions.add(key);
          changed = true;
        }
      }
    }
    if (changed) {
      saveSeenSessions(liveRailSlug());
      if (render) renderAllRails();
    }
    return changed;
  };

  const isAttentionItem = (envId, session) =>
    ATTENTION_STATES.has(session.state) || isUnread(envId, session);

  const sessionIconName = (session) => {
    const app = String(session.app || "").toLowerCase();
    if (APP_ICON_MAP[app]) return APP_ICON_MAP[app];
    if (session.kind === "desktop") return "monitor";
    if (session.kind === "agent") return "antigravity";
    return "prompt";
  };

  const sessionHref = (slug, envId, session) => {
    const target = session.kind === "desktop"
      ? "desktop"
      : `${encodeURIComponent(session.kind)}:${encodeURIComponent(session.id)}`;
    return slug ? `/${encodeURIComponent(slug)}/${encodeURIComponent(envId)}/?open=${target}` : `#${encodeURIComponent(session.id)}`;
  };

  const sessionIndicatorKind = (envId, session) => {
    if (session.state === "working") return "working";
    if (session.state === "error") return "error";
    if (session.state === "blocked" || isUnread(envId, session)) return "unread";
    if (session.state === "connected") return "connected";
    return "none";
  };

  const syncSessionIndicator = (ind, kind) => {
    if (ind.dataset.indKind === kind) return;
    ind.dataset.indKind = kind;
    ind.replaceChildren();
    if (kind === "working") {
      const dots = document.createElement("span");
      dots.className = "cw-rail-working-dots";
      dots.append(document.createElement("span"), document.createElement("span"), document.createElement("span"));
      ind.append(dots);
    } else if (kind === "error") {
      const dot = document.createElement("span");
      dot.className = "cw-rail-session-dot";
      dot.dataset.tone = "danger";
      ind.append(dot);
    } else if (kind === "unread") {
      const dot = document.createElement("span");
      dot.className = "cw-rail-session-dot";
      ind.append(dot);
    } else if (kind === "connected") {
      const dot = document.createElement("span");
      dot.className = "cw-rail-session-dot";
      dot.dataset.tone = "success";
      ind.append(dot);
    }
  };

  const sessionDisplayTitle = (session) => {
    const title = typeof session.title === "string" ? session.title.trim() : "";
    if (title) return title;
    if (session.kind === "desktop") return "Desktop";
    if (session.kind === "agent") return "Agent";
    return "Terminal";
  };

  const sessionDisplayLabel = (session) => {
    const activity = session.state === "working" && typeof session.activity === "string"
      ? session.activity.trim()
      : "";
    return activity || sessionDisplayTitle(session);
  };

  const updateSessionElement = (li, slug, envId, session) => {
    if (li.dataset.sessionKind !== session.kind) li.dataset.sessionKind = session.kind;
    if (li.dataset.sessionState !== session.state) li.dataset.sessionState = session.state;
    if (session.driverId) {
      if (li.dataset.driverId !== session.driverId) li.dataset.driverId = session.driverId;
    } else if (li.dataset.driverId !== undefined) {
      delete li.dataset.driverId;
    }
    if (session.launchGeneration != null) {
      const nextGen = String(session.launchGeneration);
      if (li.dataset.launchGeneration !== nextGen) li.dataset.launchGeneration = nextGen;
    } else if (li.dataset.launchGeneration !== undefined) {
      delete li.dataset.launchGeneration;
    }

    const link = li.querySelector(":scope > a[data-rail-session-link]");
    if (link instanceof HTMLAnchorElement) {
      const nextHref = sessionHref(slug, envId, session);
      if (link.getAttribute("href") !== nextHref) link.setAttribute("href", nextHref);
      if (link.dataset.envId !== envId) link.dataset.envId = envId;
      if (link.dataset.sessionKind !== session.kind) link.dataset.sessionKind = session.kind;
      const isCurrent = activeSession.environmentId === envId && activeSession.sessionId === session.id;
      if (isCurrent) {
        if (link.getAttribute("aria-current") !== "page") link.setAttribute("aria-current", "page");
      } else if (link.hasAttribute("aria-current")) {
        link.removeAttribute("aria-current");
      }

      const iconUse = link.querySelector(".cw-rail-session-icon > use");
      const nextIconHref = `${iconsBase()}#icon-${sessionIconName(session)}`;
      if (iconUse && iconUse.getAttribute("href") !== nextIconHref) {
        iconUse.setAttribute("href", nextIconHref);
      }

      const label = link.querySelector(".cw-rail-session-label");
      const nextLabel = sessionDisplayLabel(session);
      if (label && label.textContent !== nextLabel) label.textContent = nextLabel;

      const ind = link.querySelector(".cw-rail-session-ind");
      if (ind instanceof HTMLElement) syncSessionIndicator(ind, sessionIndicatorKind(envId, session));
    }

    const closeBtn = li.querySelector(":scope > button[data-rail-session-close]");
    if (closeBtn instanceof HTMLButtonElement) {
      if (closeBtn.dataset.envId !== envId) closeBtn.dataset.envId = envId;
      if (closeBtn.dataset.sessionKind !== session.kind) closeBtn.dataset.sessionKind = session.kind;
      const nextAria = `Close ${sessionDisplayTitle(session)}`;
      if (closeBtn.getAttribute("aria-label") !== nextAria) closeBtn.setAttribute("aria-label", nextAria);
    }
  };

  const buildSessionElement = (slug, envId, session) => {
    const li = document.createElement("li");
    li.className = "cw-rail-session";
    li.dataset.sessionId = session.id;
    li.dataset.sessionKind = session.kind;
    li.dataset.sessionState = session.state;
    if (session.driverId) li.dataset.driverId = session.driverId;
    if (session.launchGeneration != null) li.dataset.launchGeneration = String(session.launchGeneration);

    const link = document.createElement("a");
    link.className = "cw-rail-session-row";
    link.href = sessionHref(slug, envId, session);
    link.dataset.railSessionLink = "";
    link.dataset.envId = envId;
    link.dataset.sessionId = session.id;
    link.dataset.sessionKind = session.kind;
    if (activeSession.environmentId === envId && activeSession.sessionId === session.id) {
      link.setAttribute("aria-current", "page");
    }

    link.append(makeIcon(sessionIconName(session), "cw-rail-session-icon"));

    const label = document.createElement("span");
    label.className = "cw-rail-session-label";
    label.textContent = sessionDisplayLabel(session);
    link.append(label);

    const ind = document.createElement("span");
    ind.className = "cw-rail-session-ind";
    ind.setAttribute("aria-hidden", "true");
    syncSessionIndicator(ind, sessionIndicatorKind(envId, session));
    link.append(ind);

    const closeBtn = document.createElement("button");
    closeBtn.className = "cw-rail-session-close";
    closeBtn.type = "button";
    closeBtn.dataset.railSessionClose = "";
    closeBtn.dataset.envId = envId;
    closeBtn.dataset.sessionId = session.id;
    closeBtn.dataset.sessionKind = session.kind;
    closeBtn.setAttribute("aria-label", `Close ${sessionDisplayTitle(session)}`);
    closeBtn.append(makeIcon("close"));

    li.append(link, closeBtn);
    return li;
  };

  const renderCollapsedRail = () => {
    const sourceItems = document.querySelectorAll(".cw-sidebar-slot [data-sandbox-rail] .cw-rail-item");
    const activeEnv = currentWorkspaceEnv();
    for (const container of document.querySelectorAll("[data-sidebar-collapsed-rail]")) {
      const existingById = new Map();
      for (const child of container.querySelectorAll(":scope > .cw-collapsed-sandbox-btn[data-rail-sandbox-id]")) {
        existingById.set(child.dataset.railSandboxId, child);
      }
      const nextBtns = [];
      for (const item of sourceItems) {
        const envId = item.dataset.railSandboxId || "";
        const name = item.dataset.railSandboxName || "";
        const rowLink = item.querySelector(".cw-rail-row");
        if (!envId || !name || !rowLink) continue;
        const sessions = sessionCache.get(envId) || [];
        const hasError = sessions.some((s) => s.state === "error");
        const hasUnread = sessions.some((s) => isUnread(envId, s));
        const hasWorking = sessions.some((s) => s.state === "working");
        const badgeTone = hasError ? "danger" : hasUnread ? "info" : hasWorking ? "success" : "";
        const href = rowLink.getAttribute("href") || "#";
        const initial = name.trim().slice(0, 1).toUpperCase() || "S";

        let btn = existingById.get(envId);
        if (!btn) {
          btn = document.createElement("a");
          btn.className = "cw-collapsed-sandbox-btn";
          btn.dataset.railSandboxId = envId;
          btn.append(document.createTextNode(initial));
        }
        if (btn.getAttribute("href") !== href) btn.setAttribute("href", href);
        if (btn.title !== name) btn.title = name;
        if (btn.getAttribute("aria-label") !== name) btn.setAttribute("aria-label", name);
        if (activeEnv === envId) {
          if (btn.getAttribute("aria-current") !== "page") btn.setAttribute("aria-current", "page");
        } else if (btn.hasAttribute("aria-current")) {
          btn.removeAttribute("aria-current");
        }
        if (btn.firstChild?.nodeType === Node.TEXT_NODE) {
          if (btn.firstChild.nodeValue !== initial) btn.firstChild.nodeValue = initial;
        } else {
          btn.prepend(document.createTextNode(initial));
        }
        let badge = btn.querySelector(":scope > .cw-collapsed-sandbox-badge");
        if (badgeTone) {
          if (!badge) {
            badge = document.createElement("span");
            badge.className = "cw-collapsed-sandbox-badge";
            badge.setAttribute("aria-hidden", "true");
            btn.append(badge);
          }
          if (badgeTone === "danger" || badgeTone === "success") {
            if (badge.dataset.tone !== badgeTone) badge.dataset.tone = badgeTone;
          } else if (badge.dataset.tone !== undefined) {
            delete badge.dataset.tone;
          }
        } else if (badge) {
          badge.remove();
        }
        nextBtns.push(btn);
      }
      const keep = new Set(nextBtns);
      let cursor = container.firstElementChild;
      for (const btn of nextBtns) {
        if (btn === cursor) cursor = cursor.nextElementSibling;
        else container.insertBefore(btn, cursor);
      }
      for (const existing of existingById.values()) {
        if (!keep.has(existing)) existing.remove();
      }
    }
  };

  const renderItem = (rail, item) => {
    const slug = rail.closest("[data-rail-slug]")?.dataset.railSlug || "";
    const envId = item.dataset.railSandboxId || "";
    const listEl = item.querySelector("[data-rail-sessions]");
    const countEl = item.querySelector("[data-rail-session-count]");
    const unreadEl = item.querySelector("[data-rail-rollup-unread]");
    const toggleBtn = item.querySelector("[data-rail-toggle]");
    if (!envId || !listEl) return { hasUnread: false, visible: true };

    const allSessions = sessionCache.get(envId) || [];
    const filtered = attentionOnly
      ? allSessions.filter((s) => isAttentionItem(envId, s))
      : allSessions;
    const expanded = collapsedMap[envId] === undefined
      ? item.dataset.railExpanded !== "false"
      : !collapsedMap[envId];
    item.dataset.railExpanded = String(expanded);

    const hasAny = allSessions.length > 0;
    const hasError = allSessions.some((s) => s.state === "error");
    const hasUnread = allSessions.some((s) => isUnread(envId, s));

    if (toggleBtn) {
      toggleBtn.hidden = !hasAny;
      toggleBtn.setAttribute("aria-expanded", String(expanded));
    }
    if (countEl) {
      countEl.hidden = !hasAny;
      countEl.textContent = hasAny ? String(allSessions.length) : "";
    }
    if (unreadEl) {
      unreadEl.hidden = !(!expanded && (hasUnread || hasError));
      if (hasError) unreadEl.dataset.tone = "danger";
      else delete unreadEl.dataset.tone;
    }

    if (expanded && filtered.length > 0) {
      const existingById = new Map();
      for (const child of listEl.querySelectorAll(":scope > .cw-rail-session[data-session-id]")) {
        existingById.set(child.dataset.sessionId, child);
      }
      const nextNodes = filtered.map((session) => {
        const current = existingById.get(session.id);
        if (current) {
          updateSessionElement(current, slug, envId, session);
          return current;
        }
        return buildSessionElement(slug, envId, session);
      });
      const keep = new Set(nextNodes);
      let cursor = listEl.firstElementChild;
      for (const node of nextNodes) {
        if (node === cursor) cursor = cursor.nextElementSibling;
        else listEl.insertBefore(node, cursor);
      }
      for (const existing of existingById.values()) {
        if (!keep.has(existing)) existing.remove();
      }
      listEl.hidden = false;
    } else {
      if (listEl.childNodes.length) listEl.replaceChildren();
      listEl.hidden = true;
    }

    if (attentionOnly) {
      const keep = filtered.length > 0;
      item.dataset.attentionHidden = String(!keep);
      if (!keep) item.hidden = true;
      else if (item.dataset.railStatusHidden !== "true") item.hidden = false;
      return { hasUnread: hasUnread || hasError, visible: keep };
    }
    if (item.dataset.attentionHidden === "true") {
      delete item.dataset.attentionHidden;
      item.hidden = false;
    }
    return { hasUnread: hasUnread || hasError, visible: !item.hidden };
  };

  const renderAllRails = () => {
    let anyUnread = false;
    for (const rail of document.querySelectorAll("[data-sandbox-rail]")) {
      const items = rail.querySelectorAll(".cw-rail-item[data-rail-sandbox-id]");
      let visibleCount = 0;
      for (const item of items) {
        const result = renderItem(rail, item);
        if (result.hasUnread) anyUnread = true;
        if (result.visible) visibleCount += 1;
      }
      let empty = rail.querySelector("[data-rail-attention-empty]");
      if (attentionOnly && items.length > 0 && visibleCount === 0) {
        if (!empty) {
          empty = document.createElement("p");
          empty.className = "cw-rail-status";
          empty.dataset.railAttentionEmpty = "";
          empty.textContent = "Nothing needs attention.";
          rail.append(empty);
        }
        empty.hidden = false;
      } else if (empty) {
        empty.hidden = true;
      }
    }
    for (const btn of document.querySelectorAll("[data-rail-attention]")) {
      btn.setAttribute("aria-pressed", String(attentionOnly));
      const dot = btn.querySelector("[data-rail-attention-dot]");
      if (dot) dot.hidden = !anyUnread;
    }
    for (const toggle of document.querySelectorAll("[data-sidebar-toggle]")) {
      toggle.dataset.hasUnread = String(anyUnread);
    }
    renderCollapsedRail();
  };

  const mergeServerSessions = (envId, serverSessions, startedEpoch) => {
    const existing = sessionCache.get(envId) || [];
    const byId = new Map(existing.map((s) => [s.id, s]));
    const seenIds = new Set();
    const merged = serverSessions.map((server) => {
      seenIds.add(server.id);
      const prev = byId.get(server.id);
      if (!prev) return server;
      const key = `${envId}:${server.id}`;
      const localEpoch = localSessionEpoch.get(key) || 0;
      if (localEpoch > startedEpoch) {
        return {
          ...server,
          state: prev.state,
          activity: prev.state === "working" ? (prev.activity || server.activity || "") : "",
        };
      }
      if (server.state === "working" && !server.activity && prev.state === "working" && prev.activity) {
        return { ...server, activity: prev.activity };
      }
      return server;
    });
    for (const prev of existing) {
      if (seenIds.has(prev.id)) continue;
      const key = `${envId}:${prev.id}`;
      if ((localSessionEpoch.get(key) || 0) > startedEpoch) {
        merged.unshift(prev);
      }
    }
    return merged;
  };

  const fetchSandboxSessions = async (slug, envId) => {
    if (!slug || !envId) return;
    if (inFlight.has(envId)) {
      pendingRefetch.set(envId, slug);
      return;
    }
    inFlight.add(envId);
    const startedEpoch = cacheEpoch;
    try {
      const res = await window.fetch(`/${encodeURIComponent(slug)}/${encodeURIComponent(envId)}/_fragments/sidebar-sessions`, {
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (!res.ok) {
        if (res.status === 401 || res.status === 403) {
          removeSwrKey("sidebar-sessions", slug);
          removeSwrKey("sidebar-seen", slug);
        }
        return;
      }
      const data = await res.json();
      if (data && typeof data.accountId === "string") accountIdCache = data.accountId;
      if (data && Array.isArray(data.sessions)) {
        sessionCache.set(envId, mergeServerSessions(envId, data.sessions, startedEpoch));
        saveSessionCache(slug);
        renderAllRails();
      }
    } catch {
      /* Sidebar session list is best-effort; never interrupt navigation. */
    } finally {
      inFlight.delete(envId);
      const queuedSlug = pendingRefetch.get(envId);
      if (queuedSlug) {
        pendingRefetch.delete(envId);
        void fetchSandboxSessions(queuedSlug, envId);
      }
    }
  };

  const syncVisibleRails = (targetEnvId = null) => {
    const seen = new Set();
    const rails = Array.from(document.querySelectorAll("[data-sandbox-rail]")).filter(
      (rail) => rail.dataset.railLoading !== "true" && rail.dataset.railStaticSessions !== "true",
    );
    const visibleRails = rails.filter((rail) => rail.getClientRects().length > 0);
    // When the desktop sidebar is collapsed to the icon rail or the mobile
    // drawer is closed, no expanded rail has layout rects yet, but collapsed
    // badges and the mobile menu trigger still need live unread state.
    const activeRails = visibleRails.length > 0 ? visibleRails : rails;
    for (const rail of activeRails) {
      const slug = rail.closest("[data-rail-slug]")?.dataset.railSlug || "";
      if (!slug) continue;
      for (const item of rail.querySelectorAll(".cw-rail-item[data-rail-sandbox-id]")) {
        const envId = item.dataset.railSandboxId || "";
        if (!envId || (targetEnvId && envId !== targetEnvId) || seen.has(envId)) continue;
        seen.add(envId);
        // Never wake suspended, hibernated, or stopped Sandboxes.
        if (!isRunningActive(item)) {
          if (sessionCache.has(envId)) {
            sessionCache.set(envId, []);
            saveSessionCache(slug);
          }
          continue;
        }
        void fetchSandboxSessions(slug, envId);
      }
    }
    renderAllRails();
  };

  // Seed static design fixtures that declare JSON session payloads on
  // `[data-rail-sessions-seed]` without requiring a live backend.
  const seedStaticFixtures = () => {
    let seeded = false;
    for (const item of document.querySelectorAll(".cw-rail-item[data-rail-sessions-seed]")) {
      const envId = item.dataset.railSandboxId || "";
      if (!envId || sessionCache.has(envId)) continue;
      try {
        const parsed = JSON.parse(item.dataset.railSessionsSeed || "[]");
        if (Array.isArray(parsed)) {
          sessionCache.set(envId, parsed);
          seeded = true;
        }
      } catch { /* Ignore invalid fixture seed. */ }
    }
    if (seeded) renderAllRails();
  };

  const supportsPopover = () =>
    typeof HTMLElement !== "undefined" && typeof HTMLElement.prototype.showPopover === "function";

  const isNewSessionPopoverOpen = () => {
    if (!newSessionPopover) return false;
    return supportsPopover()
      ? newSessionPopover.matches(":popover-open")
      : newSessionPopover.dataset.popoverOpen === "true";
  };

  const holdNewSessionRail = (rail) => {
    if (newSessionHeldRail && newSessionHeldRail !== rail) delete newSessionHeldRail.dataset.railHold;
    newSessionHeldRail = rail instanceof HTMLElement ? rail : null;
    if (newSessionHeldRail) newSessionHeldRail.dataset.railHold = "true";
  };

  const releaseNewSessionRail = () => {
    if (!newSessionHeldRail) return;
    if (document.querySelector("[data-rail-menu-popover]:popover-open, [data-rail-menu-popover][data-popover-open='true']")) {
      newSessionHeldRail = null;
      return;
    }
    delete newSessionHeldRail.dataset.railHold;
    newSessionHeldRail = null;
    document.body.dispatchEvent(new CustomEvent("codewire:rail-menu-closed"));
  };

  const cleanupNewSessionPopover = () => {
    if (newSessionAnchor) {
      newSessionAnchor.setAttribute("aria-expanded", "false");
      newSessionAnchor.removeAttribute("aria-controls");
    }
    if (newSessionItem && !newSessionItem.querySelector("[aria-expanded='true']")) {
      newSessionItem.removeAttribute("data-menu-open");
    }
    newSessionAnchor = null;
    newSessionItem = null;
    releaseNewSessionRail();
  };

  const closeNewSessionPopover = ({ restoreFocus = false } = {}) => {
    const opener = newSessionAnchor;
    if (newSessionPopover && isNewSessionPopoverOpen()) {
      if (supportsPopover()) newSessionPopover.hidePopover();
      else newSessionPopover.removeAttribute("data-popover-open");
    }
    cleanupNewSessionPopover();
    if (restoreFocus && opener instanceof HTMLElement && opener.isConnected) {
      opener.focus({ preventScroll: true });
    }
  };

  const newSessionMenuItems = () => {
    if (!newSessionPopover) return [];
    return Array.from(newSessionPopover.querySelectorAll("[role='menuitem']")).filter(
      (node) => node instanceof HTMLButtonElement && !node.disabled && node.getAttribute("aria-disabled") !== "true",
    );
  };

  const placeNewSessionPopover = () => {
    if (!newSessionPopover || !newSessionAnchor || !isNewSessionPopoverOpen()) return;
    const rail = newSessionAnchor.closest("[data-sandbox-rail]");
    const triggerRect = newSessionAnchor.getBoundingClientRect();
    if (triggerRect.width === 0 && triggerRect.height === 0) {
      closeNewSessionPopover();
      return;
    }
    if (rail) {
      const railRect = rail.getBoundingClientRect();
      if (triggerRect.bottom < railRect.top || triggerRect.top > railRect.bottom) {
        closeNewSessionPopover();
        return;
      }
    }
    const menuRect = newSessionPopover.getBoundingClientRect();
    const width = menuRect.width || 192;
    const height = menuRect.height || 120;
    const spaceRight = window.innerWidth - triggerRect.left - NEW_SESSION_MARGIN;
    const spaceLeft = triggerRect.right - NEW_SESSION_MARGIN;
    const flipLeft = spaceRight < width && spaceLeft > spaceRight;
    const maxLeft = Math.max(NEW_SESSION_MARGIN, window.innerWidth - width - NEW_SESSION_MARGIN);
    const left = Math.min(Math.max(NEW_SESSION_MARGIN, flipLeft ? triggerRect.right - width : triggerRect.left), maxLeft);
    const spaceBelow = window.innerHeight - triggerRect.bottom - NEW_SESSION_GAP - NEW_SESSION_MARGIN;
    const spaceAbove = triggerRect.top - NEW_SESSION_GAP - NEW_SESSION_MARGIN;
    const flipUp = spaceBelow < height && spaceAbove > spaceBelow;
    const top = flipUp
      ? Math.max(NEW_SESSION_MARGIN, triggerRect.top - height - NEW_SESSION_GAP)
      : Math.max(NEW_SESSION_MARGIN, Math.min(window.innerHeight - height - NEW_SESSION_MARGIN, triggerRect.bottom + NEW_SESSION_GAP));
    newSessionPopover.dataset.placement = flipUp ? "top" : "bottom";
    newSessionPopover.dataset.align = flipLeft ? "end" : "start";
    newSessionPopover.style.left = `${Math.round(left)}px`;
    newSessionPopover.style.top = `${Math.round(top)}px`;
  };

  const onNewSessionKeydown = (event) => {
    if (!isNewSessionPopoverOpen()) return;
    const items = newSessionMenuItems();
    const currentIndex = items.indexOf(document.activeElement);
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (items.length) items[(currentIndex + 1 + items.length) % items.length].focus({ preventScroll: true });
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (items.length) items[(currentIndex - 1 + items.length) % items.length].focus({ preventScroll: true });
      return;
    }
    if (event.key === "Home") {
      event.preventDefault();
      if (items.length) items[0].focus({ preventScroll: true });
      return;
    }
    if (event.key === "End") {
      event.preventDefault();
      if (items.length) items[items.length - 1].focus({ preventScroll: true });
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeNewSessionPopover({ restoreFocus: true });
      return;
    }
    if (event.key === "Tab") {
      closeNewSessionPopover();
    }
  };

  const ensureNewSessionPopover = () => {
    if (newSessionPopover && newSessionPopover.isConnected) return newSessionPopover;
    const pop = document.createElement("div");
    pop.id = NEW_SESSION_POPOVER_ID;
    pop.className = "cw-menu-panel cw-menu-panel--popover cw-rail-popover";
    pop.setAttribute("role", "menu");
    pop.setAttribute("tabindex", "-1");
    pop.setAttribute("aria-label", "New session");
    pop.dataset.railNewSessionPopover = "";
    if (supportsPopover()) pop.setAttribute("popover", "auto");
    const choices = [
      { kind: "agent", label: "New Agent", icon: "chat" },
      { kind: "terminal", label: "New Terminal", icon: "prompt" },
      { kind: "desktop", label: "Open Desktop", icon: "monitor" },
    ];
    for (const choice of choices) {
      const btn = document.createElement("button");
      btn.className = "cw-menu-item";
      btn.type = "button";
      btn.setAttribute("role", "menuitem");
      btn.tabIndex = -1;
      btn.dataset.railLaunchKind = choice.kind;
      const span = document.createElement("span");
      span.textContent = choice.label;
      btn.append(makeIcon(choice.icon), span);
      pop.append(btn);
    }
    pop.addEventListener("toggle", (event) => {
      if (event.newState === "closed") cleanupNewSessionPopover();
    });
    pop.addEventListener("keydown", onNewSessionKeydown);
    document.body.append(pop);
    newSessionPopover = pop;
    return pop;
  };

  const openNewSessionPopover = (trigger, { focus = "none" } = {}) => {
    const item = trigger.closest(".cw-rail-item");
    const slug = trigger.closest("[data-rail-slug]")?.dataset.railSlug || "";
    const envId = item?.dataset.railSandboxId || "";
    if (!envId || !(item instanceof HTMLElement)) return;
    const wasSame = newSessionAnchor === trigger && isNewSessionPopoverOpen();
    if (wasSame) {
      closeNewSessionPopover({ restoreFocus: focus !== "none" });
      return;
    }
    if (isNewSessionPopoverOpen()) closeNewSessionPopover();

    const pop = ensureNewSessionPopover();
    pop.dataset.slug = slug;
    pop.dataset.envId = envId;
    newSessionAnchor = trigger;
    newSessionItem = item;
    holdNewSessionRail(item.closest("[data-sandbox-rail]"));
    item.setAttribute("data-menu-open", "true");
    trigger.setAttribute("aria-expanded", "true");
    trigger.setAttribute("aria-controls", NEW_SESSION_POPOVER_ID);

    if (supportsPopover()) pop.showPopover();
    else pop.dataset.popoverOpen = "true";
    placeNewSessionPopover();

    const items = newSessionMenuItems();
    if (focus === "first" && items.length) items[0].focus({ preventScroll: true });
    else if (focus === "last" && items.length) items[items.length - 1].focus({ preventScroll: true });
    else pop.focus({ preventScroll: true });
  };

  const stopSidebarSession = async (btn) => {
    const slug = btn.closest("[data-rail-slug]")?.dataset.railSlug || "";
    const envId = btn.dataset.envId || "";
    const sessionId = btn.dataset.sessionId || "";
    const kind = btn.dataset.sessionKind || "";
    const csrf = csrfToken();
    const list = sessionCache.get(envId) || [];
    const session = list.find((s) => s.id === sessionId);

    // In static fixtures (no live backend), remove optimistically.
    if (btn.closest("[data-rail-static-sessions='true']")) {
      sessionCache.set(envId, list.filter((s) => s.id !== sessionId));
      renderAllRails();
      return;
    }
    if (!slug || !envId || !csrf || !accountIdCache) return;
    btn.disabled = true;
    try {
      if (kind === "terminal") {
        await window.fetch(`/${encodeURIComponent(slug)}/${encodeURIComponent(envId)}/_actions/terminal-sessions/stop`, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
          body: new URLSearchParams({ _csrf: csrf, account_id: accountIdCache, session_id: sessionId }),
        });
      } else if (kind === "agent" && session?.driverId) {
        await window.fetch(`/${encodeURIComponent(slug)}/${encodeURIComponent(envId)}/_actions/agents/control`, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            _csrf: csrf,
            account_id: accountIdCache,
            request_id: typeof crypto !== "undefined" && crypto.randomUUID ? crypto.randomUUID() : `stop-${Date.now()}`,
            action: "stop",
            session_id: sessionId,
            driver_id: session.driverId,
            launch_generation: session.launchGeneration || 1,
            text: "",
          }),
        });
      } else if (kind === "desktop") {
        await window.fetch(`/${encodeURIComponent(slug)}/${encodeURIComponent(envId)}/_actions/desktop/stop`, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
          body: new URLSearchParams({ _csrf: csrf, account_id: accountIdCache }),
        });
      }
      await fetchSandboxSessions(slug, envId);
    } catch {
      /* Next live update reconciles state. */
    } finally {
      btn.disabled = false;
    }
  };

  document.addEventListener("pointerdown", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const trigger = target?.closest("[data-rail-new-session]");
    suppressNewSessionToggleClick = trigger instanceof HTMLButtonElement
      && newSessionAnchor === trigger
      && isNewSessionPopoverOpen()
      ? trigger
      : null;
  }, true);

  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;

    const attentionBtn = target.closest("[data-rail-attention]");
    if (attentionBtn instanceof HTMLButtonElement) {
      attentionOnly = !attentionOnly;
      saveAttention();
      renderAllRails();
      return;
    }

    const toggleBtn = target.closest("[data-rail-toggle]");
    if (toggleBtn instanceof HTMLButtonElement) {
      event.preventDefault();
      event.stopPropagation();
      const item = toggleBtn.closest(".cw-rail-item");
      const envId = item?.dataset.railSandboxId || "";
      if (!envId) return;
      const expanded = item.dataset.railExpanded !== "false";
      collapsedMap[envId] = expanded;
      saveCollapsed();
      renderAllRails();
      return;
    }

    const newBtn = target.closest("[data-rail-new-session]");
    if (newBtn instanceof HTMLButtonElement) {
      event.preventDefault();
      event.stopPropagation();
      if (suppressNewSessionToggleClick === newBtn) {
        suppressNewSessionToggleClick = null;
        return;
      }
      suppressNewSessionToggleClick = null;
      openNewSessionPopover(newBtn, { focus: event.detail === 0 ? "first" : "none" });
      return;
    }
    suppressNewSessionToggleClick = null;
    if (!supportsPopover() && isNewSessionPopoverOpen() && !newSessionPopover.contains(target)) {
      closeNewSessionPopover();
    }

    const launchChoice = target.closest("[data-rail-launch-kind]");
    if (launchChoice instanceof HTMLButtonElement && newSessionPopover) {
      const kind = launchChoice.dataset.railLaunchKind || "";
      const slug = newSessionPopover.dataset.slug || "";
      const envId = newSessionPopover.dataset.envId || "";
      closeNewSessionPopover();
      if (!envId || !kind) return;
      if (currentWorkspaceEnv() === envId) {
        document.dispatchEvent(new CustomEvent("codewire:workspace:focus-session", {
          detail: { environmentId: envId, newKind: kind },
        }));
      } else if (slug) {
        const launchHref = `/${encodeURIComponent(slug)}/${encodeURIComponent(envId)}/?open=new-${encodeURIComponent(kind)}`;
        if (globalThis.CodewireWorkspaceStack?.canHandleUrl?.(launchHref)) {
          void globalThis.CodewireWorkspaceStack.navigate(launchHref, {
            environmentId: envId,
            openSpec: `new-${kind}`,
          });
        } else {
          window.location.assign(launchHref);
        }
      }
      return;
    }

    const closeBtn = target.closest("[data-rail-session-close]");
    if (closeBtn instanceof HTMLButtonElement) {
      event.preventDefault();
      event.stopPropagation();
      void stopSidebarSession(closeBtn);
      return;
    }

    const sandboxLink = target.closest(".cw-rail-row, .cw-collapsed-sandbox-btn");
    if (
      sandboxLink instanceof HTMLAnchorElement
      && event.button === 0
      && !event.metaKey
      && !event.ctrlKey
      && !event.shiftKey
      && !event.altKey
    ) {
      const envId = sandboxLink.dataset.railSandboxId
        || sandboxLink.closest(".cw-rail-item")?.dataset.railSandboxId
        || "";
      if (envId && currentWorkspaceEnv() === envId) {
        event.preventDefault();
        document.dispatchEvent(new CustomEvent("codewire:workspace:focus-sandbox", {
          detail: { environmentId: envId },
        }));
        if (app?.getAttribute("data-mobile-open") === "true") {
          app.setAttribute("data-mobile-open", "false");
        }
        return;
      }
      if (envId && globalThis.CodewireWorkspaceStack?.canHandleUrl?.(sandboxLink.href)) {
        event.preventDefault();
        const rail = sandboxLink.closest("[data-sandbox-rail]");
        const slug = rail?.closest("[data-rail-slug]")?.dataset.railSlug || "";
        if (rail instanceof HTMLElement && rail.dataset.railStaticSessions !== "true" && slug) {
          saveRailScroll(slug, rail.scrollTop);
        }
        if (app?.getAttribute("data-mobile-open") === "true") {
          app.setAttribute("data-mobile-open", "false");
        }
        void globalThis.CodewireWorkspaceStack.navigate(sandboxLink.href, {
          environmentId: envId,
        });
        return;
      }
    }

    const sessionLink = target.closest("[data-rail-session-link]");
    if (sessionLink instanceof HTMLAnchorElement) {
      const unmodifiedPrimary = event.button === 0
        && !event.metaKey
        && !event.ctrlKey
        && !event.shiftKey
        && !event.altKey;
      const envId = sessionLink.dataset.envId || "";
      const sessionId = sessionLink.dataset.sessionId || "";
      const kind = sessionLink.dataset.sessionKind || "";
      const rail = sessionLink.closest("[data-sandbox-rail]");
      const slug = rail?.closest("[data-rail-slug]")?.dataset.railSlug || "";
      if (rail instanceof HTMLElement && rail.dataset.railStaticSessions !== "true" && slug) {
        saveRailScroll(slug, rail.scrollTop);
      }
      const readChanged = envId && sessionId ? markRead(envId, sessionId, { render: false }) : false;
      if (unmodifiedPrimary && envId && currentWorkspaceEnv() === envId) {
        event.preventDefault();
        const activeChanged = activeSession.environmentId !== envId
          || activeSession.kind !== kind
          || activeSession.sessionId !== sessionId;
        activeSession.environmentId = envId;
        activeSession.kind = kind;
        activeSession.sessionId = sessionId;
        if (activeChanged || readChanged) renderAllRails();
        document.dispatchEvent(new CustomEvent("codewire:workspace:focus-session", {
          detail: { environmentId: envId, kind, sessionId },
        }));
        if (app?.getAttribute("data-mobile-open") === "true") {
          app.setAttribute("data-mobile-open", "false");
        }
      } else if (unmodifiedPrimary && envId && globalThis.CodewireWorkspaceStack?.canHandleUrl?.(sessionLink.href)) {
        event.preventDefault();
        activeSession.environmentId = envId;
        activeSession.kind = kind;
        activeSession.sessionId = sessionId;
        renderAllRails();
        if (app?.getAttribute("data-mobile-open") === "true") {
          app.setAttribute("data-mobile-open", "false");
        }
        const openSpec = kind === "desktop" ? "desktop" : (kind && sessionId ? `${kind}:${sessionId}` : null);
        void globalThis.CodewireWorkspaceStack.navigate(sessionLink.href, {
          environmentId: envId,
          openSpec,
          sessionDetail: { environmentId: envId, kind, sessionId },
        });
      } else if (readChanged) {
        renderAllRails();
      }
    }
  });

  document.addEventListener("codewire:workspace:active-session", (event) => {
    const detail = event.detail;
    if (!detail?.environmentId) return;
    const currentEnv = currentWorkspaceEnv();
    if (currentEnv && detail.environmentId !== currentEnv) return;
    const nextEnv = detail.environmentId;
    const nextKind = detail.kind || null;
    const nextId = detail.sessionId || null;
    const activeChanged = activeSession.environmentId !== nextEnv
      || activeSession.kind !== nextKind
      || activeSession.sessionId !== nextId;
    activeSession.environmentId = nextEnv;
    activeSession.kind = nextKind;
    activeSession.sessionId = nextId;
    const readChanged = nextId ? markRead(nextEnv, nextId, { render: false }) : false;
    if (activeChanged || readChanged) renderAllRails();
  });

  document.addEventListener("codewire:workspace:switched", (event) => {
    const detail = event.detail;
    if (!detail?.environmentId) return;
    const envId = String(detail.environmentId);
    for (const rail of document.querySelectorAll("[data-sandbox-rail]")) {
      for (const item of rail.querySelectorAll(".cw-rail-item[data-rail-sandbox-id]")) {
        const row = item.querySelector(".cw-rail-row");
        if (!(row instanceof HTMLAnchorElement)) continue;
        if (item.dataset.railSandboxId === envId) row.setAttribute("aria-current", "page");
        else if (row.getAttribute("aria-current") === "page") row.removeAttribute("aria-current");
      }
    }
    if (detail.sessionDetail && detail.sessionDetail.environmentId === envId) {
      activeSession.environmentId = envId;
      activeSession.kind = detail.sessionDetail.kind || null;
      activeSession.sessionId = detail.sessionDetail.sessionId || null;
      if (activeSession.sessionId) markRead(envId, activeSession.sessionId, { render: false });
    } else if (activeSession.environmentId !== envId) {
      activeSession.environmentId = envId;
      activeSession.kind = null;
      activeSession.sessionId = null;
    }
    renderAllRails();
  });

  document.addEventListener("codewire:workspace:session-state", (event) => {
    const detail = event.detail;
    if (!detail?.environmentId || !detail?.sessionId || !detail?.state) return;
    const envId = String(detail.environmentId);
    const sessionId = String(detail.sessionId);
    const nextState = String(detail.state);
    const existing = sessionCache.get(envId) || [];
    const idx = existing.findIndex((s) => s.id === sessionId);
    const next = existing.slice();
    if (idx >= 0) {
      const prev = next[idx];
      const nextActivity = nextState === "working"
        ? (typeof detail.activity === "string" ? detail.activity : (prev.activity || ""))
        : "";
      localSessionEpoch.set(`${envId}:${sessionId}`, ++cacheEpoch);
      if (prev.state === nextState && (prev.activity || "") === nextActivity) return;
      next[idx] = {
        ...prev,
        state: nextState,
        activity: nextActivity,
      };
    } else {
      localSessionEpoch.set(`${envId}:${sessionId}`, ++cacheEpoch);
      next.unshift({
        id: sessionId,
        kind: String(detail.kind || "agent"),
        app: String(detail.app || "agy"),
        title: String(detail.title || "Agent"),
        state: nextState,
        activity: nextState === "working" && typeof detail.activity === "string" ? detail.activity : "",
        kindDetail: "",
        driverId: detail.driverId ? String(detail.driverId) : undefined,
        launchGeneration: detail.launchGeneration != null ? Number(detail.launchGeneration) : undefined,
      });
    }
    sessionCache.set(envId, next);
    saveSessionCache(liveRailSlug());
    renderAllRails();
  });

  document.body.addEventListener("codewire:live:session", (event) => {
    const envId = event.detail?.environment || null;
    syncVisibleRails(envId);
  });
  document.body.addEventListener("codewire:live:sandbox", (event) => {
    const envId = event.detail?.environment || null;
    syncVisibleRails(envId);
  });
  document.body.addEventListener("codewire:live:resync", () => {
    syncVisibleRails();
  });
  document.addEventListener("keydown", (event) => {
    const target = event.target instanceof HTMLElement ? event.target : null;
    const trigger = target?.closest("[data-rail-new-session]");
    if (trigger instanceof HTMLButtonElement) {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        openNewSessionPopover(trigger, { focus: "first" });
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        openNewSessionPopover(trigger, { focus: "last" });
      }
    } else if (!supportsPopover() && event.key === "Escape" && isNewSessionPopoverOpen()) {
      event.preventDefault();
      closeNewSessionPopover({ restoreFocus: true });
    }
  });

  window.addEventListener("resize", placeNewSessionPopover);
  document.addEventListener("scroll", (event) => {
    placeNewSessionPopover();
    const target = event.target;
    if (target instanceof HTMLElement && target.matches("[data-sandbox-rail]:not([data-rail-static-sessions='true'])")) {
      const slug = target.closest("[data-rail-slug]")?.dataset.railSlug || "";
      if (slug) saveRailScroll(slug, target.scrollTop);
    }
  }, true);

  document.addEventListener("htmx:afterSwap", (event) => {
    if (event.target instanceof Element && event.target.matches("[data-sandbox-rail]")) {
      if (isNewSessionPopoverOpen()) closeNewSessionPopover();
      seedStaticFixtures();
      hydrateSessionCache();
      syncVisibleRails();
    }
  });
  // Refresh mobile drawer sessions when opened on phones.
  if (app && typeof MutationObserver === "function") {
    new MutationObserver(() => {
      if (app.getAttribute("data-mobile-open") === "true") syncVisibleRails();
    }).observe(app, { attributes: true, attributeFilter: ["data-mobile-open"] });
  }

  const init = () => {
    seedStaticFixtures();
    hydrateSessionCache();
    hydrateActiveSessionFromUrl();
    syncVisibleRails();
    restoreRailScroll();
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();

// Repository codewire.yaml auto-detection and quiet inline import across
// Create Sandbox, Create Preset, and Create Automation.
(() => {
  "use strict";

  const snapshots = new WeakMap();
  const lastChecked = new WeakMap();
  const timers = new WeakMap();

  const setSelectValue = (select, value) => {
    if (!(select instanceof HTMLSelectElement) || value == null || value === "") return;
    const str = String(value);
    const existing = Array.from(select.options).find((opt) => opt.value === str);
    if (existing) {
      select.value = str;
    } else {
      const option = document.createElement("option");
      option.value = str;
      option.textContent = str;
      select.appendChild(option);
      select.value = str;
    }
    select.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const getFieldValue = (form, name) => {
    const field = form.querySelector(`[name="${name}"]`);
    if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement || field instanceof HTMLSelectElement) {
      return field.value;
    }
    return null;
  };

  const setFieldValue = (form, name, value) => {
    const field = form.querySelector(`[name="${name}"]`);
    if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) {
      field.value = value == null ? "" : String(value);
      field.dispatchEvent(new Event("input", { bubbles: true }));
    } else if (field instanceof HTMLSelectElement) {
      setSelectValue(field, value);
    }
  };

  const formatEnvMap = (env) => {
    if (!env || typeof env !== "object") return "";
    return Object.entries(env)
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  };

  const formatRepoLines = (payload) => {
    const lines = [];
    const seen = new Set();
    if (payload.repository) {
      const primaryUrl = `https://github.com/${payload.repository}.git`;
      const branch = payload.branch || "";
      seen.add(primaryUrl.toLowerCase());
      lines.push(branch ? `${primaryUrl} ${branch}` : primaryUrl);
    }
    if (Array.isArray(payload.repositories)) {
      for (const repo of payload.repositories) {
        if (!repo?.url) continue;
        const key = String(repo.url).toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        const parts = [repo.url];
        if (repo.branch) parts.push(repo.branch);
        if (repo.mount_path) parts.push(repo.mount_path);
        lines.push(parts.join(" "));
      }
    }
    return lines.join("\n");
  };

  const formatSkillsLines = (skills) => {
    if (!Array.isArray(skills) || skills.length === 0) return "";
    const lines = [];
    for (const skill of skills) {
      if (!skill?.path) continue;
      const agents = Array.isArray(skill.agents) && skill.agents.length > 0 ? ` ${skill.agents.join(",")}` : "";
      lines.push(`${skill.path}${agents}`);
    }
    return lines.join("\n");
  };

  const captureSnapshot = (form, names) => {
    const state = {};
    for (const name of names) {
      state[name] = getFieldValue(form, name);
    }
    snapshots.set(form, state);
  };

  const restoreSnapshot = (form) => {
    const state = snapshots.get(form);
    if (!state) return;
    for (const [name, value] of Object.entries(state)) {
      if (value !== null) setFieldValue(form, name, value);
    }
    snapshots.delete(form);
  };

  const applySandboxPayload = (form, payload) => {
    captureSnapshot(form, ["image", "cpu", "memory", "disk", "install_command", "startup_script", "environment_vars", "repository_skills"]);
    if (payload.image) setFieldValue(form, "image", payload.image);
    if (payload.cpu_millicores != null) setFieldValue(form, "cpu", payload.cpu_millicores);
    if (payload.memory_mib != null) setFieldValue(form, "memory", payload.memory_mib);
    if (payload.disk_gib != null) setFieldValue(form, "disk", payload.disk_gib);
    if (payload.install_command) setFieldValue(form, "install_command", payload.install_command);
    if (payload.startup_script) setFieldValue(form, "startup_script", payload.startup_script);
    const envText = formatEnvMap(payload.environment);
    if (envText) setFieldValue(form, "environment_vars", envText);
    const skillsText = formatSkillsLines(payload.skills);
    if (skillsText) setFieldValue(form, "repository_skills", skillsText);

    const addRepoBtn = form.querySelector("[data-add-repository]");
    if (Array.isArray(payload.repositories) && payload.repositories.length > 0) {
      const existingUrls = new Set(
        Array.from(form.querySelectorAll('[name^="repo_url_"]'))
          .map((input) => input.value.trim().toLowerCase())
          .filter(Boolean)
      );
      for (const repo of payload.repositories) {
        if (!repo?.url || existingUrls.has(repo.url.trim().toLowerCase())) continue;
        if (addRepoBtn instanceof HTMLButtonElement) addRepoBtn.click();
        const rows = form.querySelectorAll("[data-repository-row]");
        const lastRow = rows[rows.length - 1];
        if (lastRow) {
          const urlInput = lastRow.querySelector('[name^="repo_url_"]');
          const branchInput = lastRow.querySelector('[name^="repo_branch_"]');
          const mountInput = lastRow.querySelector('[name^="repo_mount_"]');
          if (urlInput instanceof HTMLInputElement) urlInput.value = repo.url;
          if (branchInput instanceof HTMLInputElement && repo.branch) branchInput.value = repo.branch;
          if (mountInput instanceof HTMLInputElement && repo.mount_path) mountInput.value = repo.mount_path;
          existingUrls.add(repo.url.trim().toLowerCase());
        }
      }
    }

    const addPortBtn = form.querySelector("[data-add-app-port]");
    if (Array.isArray(payload.app_ports) && payload.app_ports.length > 0 && addPortBtn instanceof HTMLButtonElement) {
      const existingPorts = new Set(
        Array.from(form.querySelectorAll('[name^="app_port_"]'))
          .map((input) => input.value.trim())
          .filter(Boolean)
      );
      for (const port of payload.app_ports) {
        const portStr = String(port.port || "");
        if (!portStr || existingPorts.has(portStr)) continue;
        addPortBtn.click();
        const rows = form.querySelectorAll("[data-app-port-row]");
        const lastRow = rows[rows.length - 1];
        if (lastRow) {
          const numInput = lastRow.querySelector('[name^="app_port_"]');
          const labelInput = lastRow.querySelector('[name^="app_label_"]');
          const accessSelect = lastRow.querySelector('[name^="app_access_"]');
          if (numInput instanceof HTMLInputElement) numInput.value = portStr;
          if (labelInput instanceof HTMLInputElement && port.label) labelInput.value = port.label;
          if (accessSelect instanceof HTMLSelectElement && port.access) accessSelect.value = port.access;
          existingPorts.add(portStr);
        }
      }
    }

    const runtimeDetails = form.querySelector("[data-create-runtime]");
    if (runtimeDetails instanceof HTMLDetailsElement) runtimeDetails.open = true;
  };

  const applyPresetOrAutomationPayload = (form, payload, isAutomation) => {
    captureSnapshot(form, ["image", "cpu", "memory", "disk", "install_command", "startup_script", "repositories", "environment_vars", "repository_skills"]);
    if (payload.image) setFieldValue(form, "image", payload.image);
    if (payload.cpu_millicores != null) setFieldValue(form, "cpu", payload.cpu_millicores);
    if (payload.memory_mib != null) setFieldValue(form, "memory", payload.memory_mib);
    if (payload.disk_gib != null) setFieldValue(form, "disk", payload.disk_gib);
    if (payload.install_command) setFieldValue(form, "install_command", payload.install_command);
    if (payload.startup_script) setFieldValue(form, "startup_script", payload.startup_script);
    const repoText = formatRepoLines(payload);
    if (repoText) setFieldValue(form, "repositories", repoText);
    const envText = formatEnvMap(payload.environment);
    if (envText) setFieldValue(form, "environment_vars", envText);
    const skillsText = formatSkillsLines(payload.skills);
    if (skillsText) setFieldValue(form, "repository_skills", skillsText);
    if (isAutomation) {
      const details = form.querySelector("[data-automation-sandbox-config]");
      if (details instanceof HTMLDetailsElement) details.open = true;
    }
  };

  const looksLikeGithubRepo = (value) => {
    const trimmed = value.trim();
    return /^https:\/\/github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+(\.git)?$/i.test(trimmed)
      || /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(trimmed);
  };

  const resolveRepoAndBranch = (container, form) => {
    const repoField = container.querySelector("[data-codewire-yaml-repo]");
    if (repoField instanceof HTMLInputElement || repoField instanceof HTMLTextAreaElement) {
      const firstLine = repoField.value.split(/\r?\n/).map((l) => l.trim()).find((l) => l && !l.startsWith("#")) || "";
      const parts = firstLine.split(/\s+/);
      return { repositoryUrl: parts[0] || "", branch: parts[1] || "" };
    }
    const rows = Array.from(form.querySelectorAll("[data-repository-row]"));
    for (const row of rows) {
      const urlField = row.querySelector('[name^="repo_url_"]');
      if (urlField instanceof HTMLInputElement && urlField.value.trim()) {
        const branchField = row.querySelector('[name^="repo_branch_"]');
        return {
          repositoryUrl: urlField.value.trim(),
          branch: branchField instanceof HTMLInputElement ? branchField.value.trim() : "",
        };
      }
    }
    return { repositoryUrl: "", branch: "" };
  };

  const checkProjectYaml = async (container) => {
    const form = container.closest("form");
    const slot = container.querySelector("[data-codewire-yaml-slot]");
    const url = container.dataset.codewireYamlUrl || "";
    const target = container.dataset.codewireYamlTarget || "sandbox";
    if (!(form instanceof HTMLFormElement) || !(slot instanceof HTMLElement) || !url) return;
    const { repositoryUrl, branch } = resolveRepoAndBranch(container, form);
    if (!looksLikeGithubRepo(repositoryUrl)) {
      lastChecked.delete(container);
      slot.replaceChildren();
      return;
    }
    const key = `${repositoryUrl}|${branch}`;
    if (lastChecked.get(container) === key) return;
    lastChecked.set(container, key);

    const csrfField = form.querySelector('input[name="_csrf"]');
    const csrf = csrfField instanceof HTMLInputElement ? csrfField.value : "";
    try {
      const body = new URLSearchParams();
      body.set("_csrf", csrf);
      body.set("repository_url", repositoryUrl);
      body.set("branch", branch);
      body.set("target", target);
      const response = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
          "HX-Request": "true",
        },
        body: body.toString(),
      });
      if (lastChecked.get(container) !== key) return;
      const parsed = new DOMParser().parseFromString(await response.text(), "text/html");
      const preview = parsed.body.querySelector("[data-codewire-yaml-preview]");
      if (preview && !preview.hasAttribute("hidden")) {
        slot.replaceChildren(document.importNode(preview, true));
      } else {
        slot.replaceChildren();
      }
    } catch {
      // Quietly omit when unavailable; user can still fill fields manually.
    }
  };

  const scheduleCheck = (container) => {
    const existing = timers.get(container);
    if (existing) clearTimeout(existing);
    timers.set(container, setTimeout(() => { void checkProjectYaml(container); }, 250));
  };

  const findContainerFor = (element) => {
    const direct = element.closest("[data-codewire-yaml-container]");
    if (direct instanceof HTMLElement) return direct;
    const form = element.closest("form");
    const nested = form?.querySelector("[data-codewire-yaml-container]");
    return nested instanceof HTMLElement ? nested : null;
  };

  document.addEventListener("input", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;
    if (target.matches('[name^="repo_url_"], [name^="repo_branch_"], [data-codewire-yaml-repo]')) {
      const container = findContainerFor(target);
      if (container) scheduleCheck(container);
    }
  });

  document.addEventListener("change", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;
    if (target.matches('[name^="repo_url_"], [name^="repo_branch_"], [data-codewire-yaml-repo]')) {
      const container = findContainerFor(target);
      if (container) scheduleCheck(container);
    }
  });

  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;

    // Picking a GitHub repo from the browser adds a repo row; schedule a quiet check.
    if (target.closest("[data-github-repository]")) {
      const container = findContainerFor(target);
      if (container) scheduleCheck(container);
      return;
    }

    const applyBtn = target.closest("[data-codewire-yaml-apply]");
    if (applyBtn instanceof HTMLButtonElement) {
      const form = applyBtn.closest("form");
      const banner = applyBtn.closest("[data-codewire-yaml-preview]");
      const raw = applyBtn.dataset.codewireYamlPayload || "";
      const skipped = applyBtn.dataset.codewireYamlSkipped || "";
      const kind = applyBtn.dataset.codewireYamlTarget || "sandbox";
      if (!(form instanceof HTMLFormElement) || !(banner instanceof HTMLElement) || !raw) return;
      try {
        const payload = JSON.parse(raw);
        if (kind === "preset") applyPresetOrAutomationPayload(form, payload, false);
        else if (kind === "automation") applyPresetOrAutomationPayload(form, payload, true);
        else applySandboxPayload(form, payload);

        const copy = document.createElement("div");
        copy.className = "cw-yaml-banner-copy";
        const title = document.createElement("span");
        title.className = "cw-yaml-banner-title";
        title.textContent = "Imported settings from codewire.yaml. Review below before saving.";
        copy.appendChild(title);
        if (skipped) {
          const meta = document.createElement("span");
          meta.className = "cw-yaml-banner-meta";
          meta.textContent = `Skipped local-only keys: ${skipped}`;
          copy.appendChild(meta);
        }
        const actions = document.createElement("div");
        actions.className = "cw-yaml-banner-actions";
        const undo = document.createElement("button");
        undo.className = "cw-button cw-button--ghost cw-button--small";
        undo.type = "button";
        undo.textContent = "Undo";
        undo.setAttribute("data-codewire-yaml-undo", "");
        actions.appendChild(undo);
        banner.replaceChildren(copy, actions);
      } catch {
        // Malformed payload is ignored safely.
      }
      return;
    }

    const undoBtn = target.closest("[data-codewire-yaml-undo]");
    if (undoBtn instanceof HTMLButtonElement) {
      const form = undoBtn.closest("form");
      const container = findContainerFor(undoBtn);
      if (form instanceof HTMLFormElement) restoreSnapshot(form);
      if (container) {
        lastChecked.delete(container);
        void checkProjectYaml(container);
      }
    }
  });
})();

// Settings modal: Anthropic-style centered dialog with unified top bar, icon rail,
// secondary screens (no modal-inside-modal), and global Super/Cmd/Ctrl+Shift+, shortcut.
(() => {
  const app = document.querySelector("[data-dashboard-app]");
  if (!app) return;

  const MODAL_SHEETS = [
    "/assets/codewire/routes/settings-v1.css",
    "/assets/codewire/routes/organizations-v1.css",
    "/assets/codewire/routes/hosts-v1.css",
    "/assets/codewire/routes/billing-admin-v1.css",
  ];
  const FIXTURE_MODAL_SHEETS = [
    "../../routes/settings.css",
    "../../routes/organizations.css",
    "../../routes/hosts.css",
    "../../routes/billing-admin.css",
    "../../routes/network-policies.css",
    "../../routes/tailscale.css",
  ];
  const FULL_NAV_ACTION_RE = /\/_actions\/(sign-out|delete-account|sign-in-methods\/connect|github\/(authorize|install)|(gmail|slack|notion)\/start|portal|switch-plan|accept)(\/|$|\?)/;
  const SETTINGS_URL_RE = /^\/(settings(\/.*)?|admin(\/.*)?|[^/]+\/(members|billing|api-keys|presets|secrets|network-policies|hosts|tailscale|cache|opentelemetry)(\/.*)?)$/;
  const FIXTURE_SETTINGS_URL_RE = /\/reference\/fixtures\/(settings-[a-z0-9-]+\.html|organization-(members|billing|api-keys|presets|secrets|network-policies|tailscale|cache|opentelemetry(-upgrade)?)\.html|application-secrets\.html|network-policies\.html|hosts(-[a-z0-9-]+)?\.html|tailscale-connections\.html|admin-[a-z0-9-]+\.html)$/;
  const DEFAULT_ICON_SPRITE = "/assets/codewire/icons-v2.svg";
  const SVG_NS = "http://www.w3.org/2000/svg";

  const resolveIconSprite = () => {
    const existing = document.querySelector('svg.cw-icon use[href*="#icon-"]');
    const base = (existing?.getAttribute("href") || "").split("#")[0];
    if (base) return base;
    return window.location.pathname.includes("/reference/fixtures/")
      ? "../../assets/icons.svg"
      : DEFAULT_ICON_SPRITE;
  };

  let modal = null;
  let railSlot = null;
  let paneSlot = null;
  let liveRegion = null;
  let openerEl = null;
  let activeController = null;
  let loadSeq = 0;
  let currentUrl = "";
  let returnUrl = "";
  let pushedHistory = false;
  let directSettingsEntry = false;
  let secondaryStack = [];
  let rootPaneNodes = null;
  let rootPageTitle = "Settings";

  const isSettingsRoute = (href) => {
    try {
      const url = new URL(href, window.location.href);
      if (url.origin !== window.location.origin) return false;
      return SETTINGS_URL_RE.test(url.pathname) || FIXTURE_SETTINGS_URL_RE.test(url.pathname);
    } catch {
      return false;
    }
  };

  const iconForPath = (pathname) => {
    if (pathname.startsWith("/admin/accounts") || pathname.includes("admin-accounts")) return "icon-users";
    if (pathname.startsWith("/admin/organizations") || pathname.includes("admin-organization")) return "icon-building";
    if (pathname.startsWith("/admin/rate-limits") || pathname.includes("admin-rate-limits")) return "icon-sliders";
    if (pathname.startsWith("/admin/billing") || pathname.includes("admin-billing")) return "icon-briefcase";
    if (pathname.startsWith("/admin/pricing") || pathname.includes("admin-pricing")) return "icon-layers";
    if (pathname.startsWith("/admin/audit") || pathname.includes("admin-audit")) return "icon-history";
    if (pathname.startsWith("/admin/feedback") || pathname.includes("admin-feedback")) return "icon-chat";
    if (pathname.startsWith("/admin") || /\/admin-[a-z0-9-]+\.html$/.test(pathname)) return "icon-shield";
    if (pathname === "/settings/" || pathname.startsWith("/settings/delete-account") || /settings-(account|delete-account)/.test(pathname)) return "icon-user";
    if (pathname.startsWith("/settings/credentials") || pathname.includes("settings-credentials")) return "icon-key";
    if (pathname.startsWith("/settings/api-keys") || pathname.includes("/api-keys/") || pathname.includes("api-keys.html")) return "icon-code";
    if (pathname.startsWith("/settings/invitations") || pathname.includes("settings-invitations")) return "icon-chat";
    if (pathname.includes("/members/") || pathname.includes("organization-members")) return "icon-users";
    if (pathname.includes("/billing/") || pathname.includes("organization-billing")) return "icon-briefcase";
    if (pathname.includes("/presets/") || pathname.includes("organization-presets")) return "icon-sliders";
    if (pathname.includes("/secrets/") || pathname.includes("secrets.html") || pathname.includes("application-secrets")) return "icon-lock";
    if (pathname.includes("/hosts/") || pathname.includes("hosts.html")) return "icon-monitor";
    if (pathname.includes("/network-policies/") || pathname.includes("network-policies.html")) return "icon-network";
    if (pathname.includes("/hosts/") || /\/hosts(-[a-z0-9-]+)?\.html$/.test(pathname)) return "icon-monitor";
    if (pathname.includes("/tailscale/") || pathname.includes("tailscale-connections")) return "icon-tailscale";
    if (pathname.includes("/cache/") || pathname.includes("organization-cache")) return "icon-layers";
    if (pathname.includes("/opentelemetry/") || pathname.includes("organization-opentelemetry")) return "icon-plug";
    if (pathname === "/admin/" || pathname.includes("admin-overview")) return "icon-grid";
    if (pathname.startsWith("/admin/accounts") || pathname.includes("admin-accounts")) return "icon-user";
    if (pathname.startsWith("/admin/organizations") || pathname.includes("admin-organizations")) return "icon-building";
    if (pathname.startsWith("/admin/rate-limits") || pathname.includes("admin-rate-limits")) return "icon-sliders";
    if (pathname.startsWith("/admin/billing") || pathname.includes("admin-billing")) return "icon-briefcase";
    if (pathname.startsWith("/admin/pricing") || pathname.includes("admin-pricing")) return "icon-layers";
    if (pathname.startsWith("/admin/audit") || pathname.includes("admin-audit")) return "icon-history";
    if (pathname.startsWith("/admin/feedback") || pathname.includes("admin-feedback")) return "icon-chat";
    return "icon-settings";
  };

  const createIcon = (symbolId) => {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "cw-icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", `${resolveIconSprite()}#${symbolId}`);
    svg.appendChild(use);
    return svg;
  };

  const ensureStylesheets = (extraHrefs = []) => {
    if (!["http:", "https:"].includes(window.location.protocol)) return;
    const loaded = new Set(Array.from(document.querySelectorAll('link[rel="stylesheet"]')).map((l) => {
      try { return new URL(l.getAttribute("href") || "", window.location.href).href; } catch { return ""; }
    }));
    const baseSheets = window.location.pathname.includes("/reference/fixtures/") ? FIXTURE_MODAL_SHEETS : MODAL_SHEETS;
    [...baseSheets, ...extraHrefs].forEach((href) => {
      let resolved = "";
      try {
        const u = new URL(href, window.location.href);
        if (u.origin !== window.location.origin) return;
        resolved = u.href;
      } catch {
        return;
      }
      if (!resolved || loaded.has(resolved)) return;
      loaded.add(resolved);
      const link = document.createElement("link");
      link.rel = "stylesheet";
      link.href = resolved;
      document.head.appendChild(link);
    });
  };

  const ensureModal = () => {
    if (modal instanceof HTMLDialogElement) return modal;
    modal = document.createElement("dialog");
    modal.className = "cw-dialog cw-settings-modal";
    modal.setAttribute("data-dialog", "");
    modal.setAttribute("data-settings-modal", "");
    modal.setAttribute("aria-labelledby", "settings-modal-title");

    const header = document.createElement("header");
    header.className = "cw-settings-modal-header";
    const title = document.createElement("h2");
    title.id = "settings-modal-title";
    title.textContent = "Settings";
    const closeBtn = document.createElement("button");
    closeBtn.className = "cw-icon-button cw-dialog-close";
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close settings");
    closeBtn.setAttribute("title", "Close (Esc)");
    closeBtn.setAttribute("data-settings-modal-close", "");
    closeBtn.appendChild(createIcon("icon-close"));
    header.append(title, closeBtn);

    const body = document.createElement("div");
    body.className = "cw-settings-modal-body";

    railSlot = document.createElement("aside");
    railSlot.className = "cw-context-nav";

    paneSlot = document.createElement("div");
    paneSlot.className = "cw-settings-modal-pane";
    paneSlot.setAttribute("data-settings-modal-pane", "");
    paneSlot.tabIndex = -1;

    liveRegion = document.createElement("p");
    liveRegion.className = "cw-sr-only";
    liveRegion.setAttribute("aria-live", "polite");

    body.append(railSlot, paneSlot);
    modal.append(header, body, liveRegion);
    app.appendChild(modal);

    let backdropPress = false;
    const outside = (event) => {
      const b = modal.getBoundingClientRect();
      return event.target === modal && (event.clientX < b.left || event.clientX > b.right || event.clientY < b.top || event.clientY > b.bottom);
    };
    modal.addEventListener("pointerdown", (event) => { backdropPress = outside(event); });
    modal.addEventListener("click", (event) => {
      if (backdropPress && outside(event)) closeModal();
      backdropPress = false;
    });
    const closeOpenMenuInModal = () => {
      const openMenu = modal.querySelector("details.cw-menu[open], details.cw-account-menu[open]");
      if (!openMenu) return false;
      openMenu.removeAttribute("open");
      openMenu.querySelector(":scope > summary")?.focus({ preventScroll: true });
      return true;
    };
    modal.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      if (closeOpenMenuInModal()) {
        event.preventDefault();
        event.stopPropagation();
      }
    });
    modal.addEventListener("cancel", (event) => {
      event.preventDefault();
      if (closeOpenMenuInModal()) return;
      closeModal();
    });
    modal.addEventListener("close", () => {
      if (activeController) { activeController.abort(); activeController = null; }
      secondaryStack = [];
      rootPaneNodes = null;
      if (openerEl instanceof HTMLElement && openerEl.isConnected) {
        openerEl.focus({ preventScroll: true });
      }
      openerEl = null;
    });
    return modal;
  };

  const announce = (text) => {
    if (liveRegion) liveRegion.textContent = text;
  };

  const renderLoading = () => {
    if (!paneSlot) return;
    paneSlot.setAttribute("aria-busy", "true");
    paneSlot.replaceChildren();
    const wrap = document.createElement("div");
    wrap.className = "cw-settings-modal-loading";
    const spin = document.createElement("span");
    spin.className = "cw-spinner";
    spin.setAttribute("aria-hidden", "true");
    const label = document.createElement("span");
    label.textContent = "Loading settings…";
    wrap.append(spin, label);
    paneSlot.appendChild(wrap);
  };

  const buildRailFromDoc = (doc) => {
    const sourceNav = doc.querySelector(".cw-context-nav-links");
    if (!sourceNav || !railSlot) return;
    const nav = sourceNav.cloneNode(true);
    // Remove links explicitly excluded from the modal rail (workspace-only links).
    // Hosts (under Organization) and Admin remain inside Settings.
    nav.querySelectorAll("[data-settings-modal-exclude]").forEach((el) => el.remove());
    // Keep only Settings routes in the modal rail; never rely on a path-exclusion regex that can strip /settings/.
    nav.querySelectorAll("a.cw-nav-link").forEach((link) => {
      const href = link.getAttribute("href") || "";
      if (!isSettingsRoute(href)) {
        link.closest("li")?.remove();
        return;
      }
      let pathname = href;
      try { pathname = new URL(href, window.location.href).pathname; } catch {}
      if (!link.querySelector(".cw-icon")) {
        const label = document.createElement("span");
        label.textContent = link.textContent.trim();
        link.replaceChildren(createIcon(iconForPath(pathname)), label);
      }
    });
    if (window.location.pathname.includes("/reference/fixtures/")) {
      if (!nav.querySelector("#settings-organization-title")) {
        const orgTitle = document.createElement("h3");
        orgTitle.id = "settings-organization-title";
        orgTitle.className = "cw-section-label";
        orgTitle.textContent = "Organization · Personal";
        const orgList = document.createElement("ul");
        orgList.setAttribute("aria-labelledby", "settings-organization-title");
        [
          ["application-secrets.html", "Secrets"],
          ["network-policies.html", "Network policies"],
          ["hosts.html", "Hosts"],
          ["tailscale-connections.html", "Tailscale"],
          ["organization-cache.html", "Cache"],
          ["organization-opentelemetry.html", "OpenTelemetry"],
          ["organization-members.html", "Members"],
          ["organization-billing.html", "Billing"],
        ].forEach(([href, text]) => {
          const li = document.createElement("li");
          const a = document.createElement("a");
          a.className = "cw-nav-link";
          a.href = href;
          const span = document.createElement("span");
          span.textContent = text;
          a.append(createIcon(iconForPath(href)), span);
          li.appendChild(a);
          orgList.appendChild(li);
        });
        nav.append(orgTitle, orgList);
      }
      if (!nav.querySelector("#settings-admin-title")) {
        const adminTitle = document.createElement("h3");
        adminTitle.id = "settings-admin-title";
        adminTitle.className = "cw-section-label";
        adminTitle.textContent = "Admin";
        const adminList = document.createElement("ul");
        adminList.setAttribute("aria-labelledby", "settings-admin-title");
        [
          ["admin-overview.html", "Overview"],
          ["admin-accounts.html", "Accounts"],
        ].forEach(([href, text]) => {
          const li = document.createElement("li");
          const a = document.createElement("a");
          a.className = "cw-nav-link";
          a.href = href;
          const span = document.createElement("span");
          span.textContent = text;
          a.append(createIcon(iconForPath(href)), span);
          li.appendChild(a);
          adminList.appendChild(li);
        });
        nav.append(adminTitle, adminList);
      }
    }
    railSlot.replaceChildren(nav);
  };

  const renderRootPane = (mainNode, pageTitle) => {
    if (!paneSlot) return;
    secondaryStack = [];
    rootPageTitle = pageTitle || "Settings";
    rootPaneNodes = mainNode;
    paneSlot.removeAttribute("aria-busy");
    paneSlot.replaceChildren(mainNode);
    paneSlot.scrollTop = 0;
    if (window.htmx?.process) window.htmx.process(paneSlot);
    document.dispatchEvent(new Event("htmx:afterSettle"));
    announce(`Showing ${rootPageTitle}`);
  };

  const renderSecondaryFromDialog = (dialogId) => {
    if (!paneSlot || !rootPaneNodes) return false;
    // Stripe Payment Element requires Billing CSP; navigate directly to Billing page.
    if (dialogId === "add-card-dialog") {
      const billingUrl = currentUrl.includes("/billing/") ? `${currentUrl.split("?")[0]}?dialog=add-card` : "/settings/";
      window.location.assign(billingUrl);
      return true;
    }
    const sourceDialog = rootPaneNodes.querySelector(`dialog#${CSS.escape(dialogId)}`)
      || paneSlot.querySelector(`dialog#${CSS.escape(dialogId)}`);
    if (!(sourceDialog instanceof HTMLDialogElement)) return false;

    const screenTitle = sourceDialog.querySelector(".cw-dialog-header h2")?.textContent?.trim() || "Details";

    const screen = document.createElement("div");
    screen.className = "cw-context-main cw-settings-content cw-credentials-page";
    screen.setAttribute("data-settings-secondary-screen", dialogId);

    const back = document.createElement("button");
    back.className = "cw-back-link";
    back.type = "button";
    back.setAttribute("data-settings-secondary-back", "");
    back.appendChild(createIcon("icon-chevron-left"));
    const backSpan = document.createElement("span");
    backSpan.textContent = "Back";
    back.appendChild(backSpan);
    screen.appendChild(back);

    const head = document.createElement("header");
    head.className = "cw-page-header cw-page-header--stacked";
    const row = document.createElement("div");
    row.className = "cw-page-header-row";
    const h1 = document.createElement("h1");
    h1.className = "cw-page-title";
    h1.textContent = screenTitle;
    row.appendChild(h1);
    head.appendChild(row);
    screen.appendChild(head);

    const convertDialogActionChild = (child) => {
      const clone = child.cloneNode(true);
      if (clone.querySelector?.("[data-dialog-close]") || clone.matches?.("[data-dialog-close]")) {
        const cancelBtn = document.createElement("button");
        cancelBtn.className = "cw-button cw-button--outline";
        cancelBtn.type = "button";
        cancelBtn.textContent = "Cancel";
        cancelBtn.setAttribute("data-settings-secondary-back", "");
        return cancelBtn;
      }
      return clone;
    };

    const convertDialogActions = (actionsSrc) => {
      const actions = document.createElement("div");
      actions.className = "cw-settings-modal-secondary-actions";
      Array.from(actionsSrc.children).forEach((child) => {
        actions.appendChild(convertDialogActionChild(child));
      });
      return actions;
    };

    const appendDialogContent = (sourceContainer, targetContainer) => {
      Array.from(sourceContainer.children).forEach((child) => {
        if (child.matches(".cw-dialog-header")) return;
        if (child instanceof HTMLFormElement) {
          const formClone = child.cloneNode(false);
          formClone.classList.remove("cw-dialog-body");
          delete formClone.dataset.tsCreateWired;
          if (formClone.classList.contains("cw-dialog-actions")) {
            formClone.classList.remove("cw-dialog-actions");
            formClone.classList.add("cw-settings-modal-secondary-actions");
            Array.from(child.children).forEach((actionChild) => {
              formClone.appendChild(convertDialogActionChild(actionChild));
            });
          } else {
            appendDialogContent(child, formClone);
          }
          targetContainer.appendChild(formClone);
        } else if (child.matches(".cw-dialog-body")) {
          const bodyClone = child.cloneNode(true);
          while (bodyClone.firstChild) targetContainer.appendChild(bodyClone.firstChild);
        } else if (child.matches(".cw-dialog-actions")) {
          targetContainer.appendChild(convertDialogActions(child));
        } else {
          targetContainer.appendChild(child.cloneNode(true));
        }
      });
    };

    appendDialogContent(sourceDialog, screen);

    // Avoid id collisions with any hidden form on the page behind the modal so
    // external submit buttons (`form="..."`) always submit the modal's form.
    screen.querySelectorAll("form[id]").forEach((form) => {
      const oldId = form.id;
      if (!oldId || !document.getElementById(oldId)) return;
      const scopedId = `cw-settings-modal-${oldId}`;
      form.id = scopedId;
      screen.querySelectorAll(`[form="${CSS.escape(oldId)}"]`).forEach((ctrl) => {
        ctrl.setAttribute("form", scopedId);
      });
    });

    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    secondaryStack.push({ id: dialogId, title: screenTitle, node: screen, opener });
    paneSlot.replaceChildren(screen);
    screen.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
    paneSlot.scrollTop = 0;
    const autoFocusTarget = screen.querySelector("[autofocus]");
    if (autoFocusTarget instanceof HTMLElement) autoFocusTarget.focus({ preventScroll: true });
    else paneSlot.focus({ preventScroll: true });
    announce(screenTitle);
    return true;
  };

  const popSecondaryScreen = () => {
    if (!paneSlot || !rootPaneNodes || !secondaryStack.length) return;
    const popped = secondaryStack.pop();
    if (secondaryStack.length) {
      const top = secondaryStack[secondaryStack.length - 1];
      paneSlot.replaceChildren(top.node);
      paneSlot.scrollTop = 0;
      announce(top.title);
    } else {
      paneSlot.replaceChildren(rootPaneNodes);
      paneSlot.scrollTop = 0;
      announce(`Showing ${rootPageTitle}`);
    }
    if (popped?.opener instanceof HTMLElement && popped.opener.isConnected) {
      popped.opener.focus({ preventScroll: true });
    } else {
      paneSlot.focus({ preventScroll: true });
    }
  };

  const loadSettingsUrl = async (href, { historyMode = "replace", formData = null } = {}) => {
    const targetUrl = new URL(href, window.location.href);
    if (targetUrl.origin !== window.location.origin) {
      window.location.assign(targetUrl.href);
      return;
    }
    ensureStylesheets();
    const dlg = ensureModal();
    if (!dlg.open) {
      returnUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      pushedHistory = false;
      dlg.showModal();
    }

    if (activeController) activeController.abort();
    activeController = new AbortController();
    const seq = ++loadSeq;
    renderLoading();

    try {
      const init = {
        method: formData ? "POST" : "GET",
        credentials: "same-origin",
        headers: { "X-Codewire-Settings-Modal": "1", Accept: "text/html" },
        signal: activeController.signal,
      };
      if (formData) init.body = new URLSearchParams(formData);
      const response = await fetch(targetUrl.href, init);
      if (seq !== loadSeq || !dlg.open) return;

      const finalUrl = new URL(response.url || targetUrl.href, window.location.href);
      if (finalUrl.origin !== window.location.origin || !isSettingsRoute(finalUrl.href)) {
        window.location.assign(finalUrl.href);
        return;
      }

      const html = await response.text();
      if (seq !== loadSeq || !dlg.open) return;

      const parsed = new DOMParser().parseFromString(html, "text/html");
      const docSheets = Array.from(parsed.querySelectorAll('link[rel="stylesheet"]'))
        .map((l) => l.getAttribute("href") || "")
        .filter(Boolean)
        .map((h) => { try { return new URL(h, finalUrl.href).href; } catch { return ""; } })
        .filter(Boolean);
      if (docSheets.length) ensureStylesheets(docSheets);
      const mainNode = parsed.querySelector(".cw-context-main, .cw-settings-content");
      if (!mainNode) {
        window.location.assign(finalUrl.href);
        return;
      }

      currentUrl = `${finalUrl.pathname}${finalUrl.search}${finalUrl.hash}`;
      buildRailFromDoc(parsed);
      const pageTitle = mainNode.querySelector(".cw-page-title")?.textContent?.trim() || "Settings";
      renderRootPane(document.adoptNode(mainNode), pageTitle);

      // If the server returned an auto-open error dialog (e.g. validation error), render it as a secondary screen.
      const autoOpen = paneSlot.querySelector("dialog[data-dialog-auto-open]");
      if (autoOpen instanceof HTMLDialogElement && autoOpen.id) {
        renderSecondaryFromDialog(autoOpen.id);
      }

      if (historyMode === "push" && !pushedHistory) {
        window.history.pushState({ codewireSettingsModal: true, returnUrl }, "", currentUrl);
        pushedHistory = true;
      } else if (historyMode !== "none") {
        window.history.replaceState({ codewireSettingsModal: true, returnUrl }, "", currentUrl);
      }
    } catch (error) {
      if (error?.name === "AbortError") return;
      window.location.assign(targetUrl.href);
    }
  };

  const closeModal = ({ fromPopstate = false } = {}) => {
    if (!(modal instanceof HTMLDialogElement) || !modal.open) return;
    if (directSettingsEntry) {
      directSettingsEntry = false;
      pushedHistory = false;
      modal.close();
      if (returnUrl) window.location.assign(returnUrl);
      return;
    }
    if (!fromPopstate && pushedHistory && window.history.state?.codewireSettingsModal) {
      pushedHistory = false;
      window.history.back();
      return;
    }
    pushedHistory = false;
    modal.close();
  };

  const resolveDirectFallbackUrl = () => {
    if (window.location.pathname.includes("/reference/fixtures/")) {
      return new URL("sandboxes.html", window.location.href).href;
    }
    const slugEl = document.querySelector("[data-rail-slug]");
    const slug = slugEl?.getAttribute("data-rail-slug")?.trim();
    if (slug) return `/${slug}/`;
    const allSandboxes = document.querySelector('a[aria-label="View all sandboxes"]');
    if (allSandboxes instanceof HTMLAnchorElement && allSandboxes.href && !allSandboxes.getAttribute("href")?.startsWith("#")) {
      return allSandboxes.href;
    }
    return "/dashboard/";
  };

  const promoteDirectSettingsPage = () => {
    if (!isSettingsRoute(window.location.href)) return;
    const contextPage = app.querySelector(".cw-context-page");
    const mainNode = contextPage?.querySelector(".cw-context-main, .cw-settings-content");
    if (!(contextPage instanceof HTMLElement) || !(mainNode instanceof HTMLElement)) return;
    // Standalone fixture previews stay inspectable as-is for fixture-isolation tests
    // unless ?modal=1 is passed; all production Settings routes always open in the modal.
    const isFixture = window.location.pathname.includes("/reference/fixtures/");
    if (isFixture && !new URLSearchParams(window.location.search).has("modal")) {
      return;
    }

    ensureStylesheets();
    const dlg = ensureModal();
    directSettingsEntry = true;
    pushedHistory = false;
    currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    returnUrl = resolveDirectFallbackUrl();

    buildRailFromDoc(document);
    const pageTitle = mainNode.querySelector(".cw-page-title")?.textContent?.trim() || "Settings";
    dlg.showModal();
    renderRootPane(mainNode, pageTitle);
    // Remove the emptied SSR shell so its cloned rail headings never duplicate IDs in the DOM.
    contextPage.remove();

    const autoOpen = paneSlot.querySelector("dialog[data-dialog-auto-open]");
    if (autoOpen instanceof HTMLDialogElement && autoOpen.id) {
      renderSecondaryFromDialog(autoOpen.id);
    }
  };

  const defaultSettingsUrl = () => {
    const trigger = document.querySelector("a[data-settings-modal-trigger]");
    if (trigger instanceof HTMLAnchorElement && isSettingsRoute(trigger.href)) {
      return trigger.href;
    }
    return "/settings/";
  };

  // Global shortcut: Super/Cmd/Ctrl + Shift + , works everywhere (including inside xterm.js).
  // Cmd/Ctrl + , also works when focus is outside xterm.js and editable fields.
  window.addEventListener("keydown", (event) => {
    const isComma = event.code === "Comma" || event.key === "," || event.key === "<";
    if (!isComma || !(event.metaKey || event.ctrlKey) || event.altKey) return;
    if (event.shiftKey) {
      event.preventDefault();
      event.stopPropagation();
      if (modal?.open) closeModal();
      else {
        openerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        void loadSettingsUrl(defaultSettingsUrl(), { historyMode: "push" });
      }
      return;
    }
    const target = event.target instanceof Element ? event.target : null;
    if (target?.closest("input, textarea, select, [contenteditable='true'], .xterm")) return;
    event.preventDefault();
    if (modal?.open) closeModal();
    else {
      openerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      void loadSettingsUrl(defaultSettingsUrl(), { historyMode: "push" });
    }
  }, true);

  window.addEventListener("popstate", () => {
    if (modal?.open && !window.history.state?.codewireSettingsModal) {
      closeModal({ fromPopstate: true });
    }
  });

  // Intercept clicks in capture phase so triggers inside the modal open secondary screens
  // instead of nested <dialog>s, and Settings triggers on console pages open the modal.
  document.addEventListener("click", (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;

    if (modal?.open && modal.contains(target)) {
      if (target.closest("[data-settings-modal-close]")) {
        event.preventDefault();
        event.stopImmediatePropagation();
        closeModal();
        return;
      }
      if (target.closest("[data-settings-secondary-back]")) {
        event.preventDefault();
        event.stopImmediatePropagation();
        popSecondaryScreen();
        return;
      }
      const dialogBtn = target.closest("[data-dialog-open]");
      if (dialogBtn instanceof HTMLElement && dialogBtn.dataset.dialogOpen) {
        if (renderSecondaryFromDialog(dialogBtn.dataset.dialogOpen)) {
          event.preventDefault();
          event.stopImmediatePropagation();
          return;
        }
      }
      const link = target.closest("a[href]");
      if (link instanceof HTMLAnchorElement && !link.target && !link.hasAttribute("download")) {
        if (isSettingsRoute(link.href)) {
          event.preventDefault();
          event.stopImmediatePropagation();
          void loadSettingsUrl(link.href, { historyMode: "replace" });
          return;
        }
      }
      return;
    }

    const trigger = target.closest("a[href]");
    if (
      trigger instanceof HTMLAnchorElement
      && !trigger.target
      && !trigger.hasAttribute("download")
      && !trigger.closest('[data-admin-table="client"]')
      && isSettingsRoute(trigger.href)
    ) {
      const quickSearch = trigger.closest("dialog[data-quick-search]");
      if (quickSearch instanceof HTMLDialogElement && quickSearch.open) quickSearch.close();
      const openMenu = trigger.closest("details.cw-menu[open]");
      if (openMenu) openMenu.removeAttribute("open");
      openerEl = trigger;
      event.preventDefault();
      event.stopImmediatePropagation();
      void loadSettingsUrl(trigger.href, { historyMode: "push" });
    }
  }, true);

  // Submit in-modal POST forms via fetch so the workspace behind the modal stays intact.
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !modal?.open || !modal.contains(form)) return;
    const action = form.getAttribute("action") || currentUrl;
    const method = (form.getAttribute("method") || "get").toLowerCase();
    if (method === "get") {
      if (isSettingsRoute(action)) {
        event.preventDefault();
        const url = new URL(action, window.location.origin);
        const params = new URLSearchParams(new FormData(form));
        url.search = params.toString();
        void loadSettingsUrl(url.href, { historyMode: "replace" });
      }
      return;
    }
    if (FULL_NAV_ACTION_RE.test(action) || !isSettingsRoute(action)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    void loadSettingsUrl(action, { historyMode: "replace", formData: new FormData(form) });
  }, true);

  promoteDirectSettingsPage();
})();

// Sidebar Mesh Network scope filter: filters Sandboxes in the rail by data-rail-mesh.
(() => {
  "use strict";
  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const btn = target?.closest("[data-rail-mesh-filter]");
    if (!(btn instanceof HTMLButtonElement)) return;
    const scope = (btn.dataset.railMeshFilter || "").trim();
    const dropdown = btn.closest("[data-rail-mesh-dropdown]");
    const sidebar = btn.closest(".cw-console-sidebar") || document;
    if (dropdown) {
      dropdown.querySelectorAll("[data-rail-mesh-filter]").forEach((el) => {
        if (el === btn) el.setAttribute("aria-current", "true");
        else el.removeAttribute("aria-current");
      });
      const label = dropdown.querySelector("[data-rail-mesh-label]");
      if (label) label.textContent = scope || "All networks";
      dropdown.removeAttribute("open");
    }
    sidebar.querySelectorAll(".cw-rail-item").forEach((item) => {
      const mesh = (item.getAttribute("data-rail-mesh") || "").trim();
      if (!scope || mesh === scope) item.removeAttribute("data-mesh-hidden");
      else item.setAttribute("data-mesh-hidden", "true");
    });
  });
})();

// Fixture Create Machine overlay: clicking + Create on any console fixture opens the
// real Create Machine modal right over the workspace instead of leaving the page.
(() => {
  if (!window.location.pathname.includes("/reference/fixtures/")) return;
  const app = document.querySelector("[data-dashboard-app]");
  if (!app) return;

  const ensureSheet = (href) => {
    const resolved = new URL(href, window.location.href).href;
    const loaded = Array.from(document.querySelectorAll('link[rel="stylesheet"]')).some((l) => {
      try { return new URL(l.getAttribute("href") || "", window.location.href).href === resolved; } catch { return false; }
    });
    if (loaded) return;
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = resolved;
    document.head.appendChild(link);
  };

  const ensureScript = (src) => new Promise((resolve) => {
    const resolved = new URL(src, window.location.href).href;
    const existing = Array.from(document.querySelectorAll("script[src]")).find((s) => {
      try { return new URL(s.getAttribute("src") || "", window.location.href).href === resolved; } catch { return false; }
    });
    if (existing) { resolve(); return; }
    const script = document.createElement("script");
    script.src = resolved;
    script.onload = () => resolve();
    script.onerror = () => resolve();
    document.head.appendChild(script);
  });

  let loading = false;
  document.addEventListener("click", async (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const target = event.target instanceof Element ? event.target : null;
    const trigger = target?.closest('a[href*="create-sandbox-repository-picker.html"]');
    if (!(trigger instanceof HTMLAnchorElement)) return;
    if (window.location.pathname.endsWith("create-sandbox-repository-picker.html")) return;
    if (document.querySelector('[data-drawer]:not([data-fixture-create-overlay="true"])')) return;

    event.preventDefault();
    event.stopImmediatePropagation();

    const existing = document.querySelector('[data-drawer][data-fixture-create-overlay="true"]');
    if (existing instanceof HTMLElement) {
      document.dispatchEvent(new CustomEvent("codewire:drawer-replaced", { bubbles: true }));
      const nameInput = existing.querySelector("#environment-name");
      if (nameInput instanceof HTMLElement) window.requestAnimationFrame(() => nameInput.focus({ preventScroll: true }));
      return;
    }
    if (loading) return;
    loading = true;
    try {
      ensureSheet("../../routes/environments.css");
      ensureSheet("../../routes/tailscale.css");
      await ensureScript("../../bash-editor.js");
      await ensureScript("../../environments.js");
      await ensureScript("../../tailscale.js");
      await ensureScript("../../sandbox-settings.js");

      const targetUrl = new URL(trigger.href, window.location.href);
      const res = await fetch(targetUrl.href, { credentials: "same-origin" });
      if (!res.ok) { window.location.assign(targetUrl.href); return; }
      const html = await res.text();
      const parsed = new DOMParser().parseFromString(html, "text/html");
      const drawer = parsed.querySelector("[data-drawer]");
      if (!(drawer instanceof HTMLElement)) { window.location.assign(targetUrl.href); return; }

      const adopted = document.adoptNode(drawer);
      adopted.dataset.fixtureCreateOverlay = "true";
      adopted.setAttribute("data-create-url", targetUrl.pathname);
      adopted.setAttribute("data-close-url", window.location.pathname);
      adopted.hidden = false;
      adopted.dataset.open = "true";
      adopted.setAttribute("aria-hidden", "false");
      adopted.querySelectorAll("[data-drawer-close]").forEach((el) => {
        if (el instanceof HTMLAnchorElement) el.setAttribute("href", "#");
      });

      const closeOverlay = () => {
        document.dispatchEvent(new CustomEvent("codewire:fixture-drawer-close", { bubbles: true }));
        if (trigger.isConnected) trigger.focus({ preventScroll: true });
      };
      adopted.addEventListener("click", (ev) => {
        const el = ev.target instanceof Element ? ev.target : null;
        if (el?.closest("[data-drawer-close]")) {
          ev.preventDefault();
          ev.stopImmediatePropagation();
          closeOverlay();
        }
      }, true);
      adopted.addEventListener("keydown", (ev) => {
        if (ev.key !== "Escape") return;
        const form = adopted.querySelector("[data-environment-form]");
        if (form?.dataset.sandboxDetailActive || adopted.querySelector(":popover-open")) return;
        ev.preventDefault();
        ev.stopImmediatePropagation();
        closeOverlay();
      });

      parsed.querySelectorAll("template").forEach((tpl) => {
        if (tpl.id && document.getElementById(tpl.id)) return;
        const dataAttr = Array.from(tpl.attributes).find((a) => a.name.startsWith("data-"));
        if (!tpl.id && dataAttr && document.querySelector(`template[${dataAttr.name}]`)) return;
        document.body.appendChild(document.adoptNode(tpl));
      });

      app.appendChild(adopted);
      document.body.setAttribute("data-drawer-open", "");
      document.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true }));
      document.dispatchEvent(new CustomEvent("codewire:drawer-replaced", { bubbles: true }));
      const nameInput = adopted.querySelector("#environment-name");
      if (nameInput instanceof HTMLElement) window.requestAnimationFrame(() => nameInput.focus({ preventScroll: true }));
    } catch {
      window.location.assign(trigger.href);
    } finally {
      loading = false;
    }
  }, true);
})();

// Auto-open #add-card-dialog when navigated to /{org}/billing/?dialog=add-card.
(() => {
  const openRequestedDialog = () => {
    const params = new URLSearchParams(window.location.search);
    if (params.get("dialog") !== "add-card") return;
    const dialog = document.getElementById("add-card-dialog");
    if (!(dialog instanceof HTMLDialogElement)) return;
    if (!dialog.open) {
      dialog.showModal();
      dialog.dispatchEvent(new CustomEvent("codewire:dialog-open", { bubbles: true }));
    }
    params.delete("dialog");
    const next = params.toString();
    const cleanUrl = `${window.location.pathname}${next ? `?${next}` : ""}${window.location.hash}`;
    window.history.replaceState(null, "", cleanUrl);
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", openRequestedDialog);
  } else {
    openRequestedDialog();
  }
})();
