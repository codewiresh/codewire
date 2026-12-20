// The Billing page's card form (#4750): Stripe's Payment Element, in the
// Add card dialog and, with no card yet, under Add credit. The card number
// stays inside Stripe's frame. The form mounts without a SetupIntent; on
// save, this script asks the dashboard for one, sending the choices made
// beside the form, which billing keeps in the SetupIntent. It confirms the
// card with Stripe (which opens the bank's check over the page when the bank
// asks) and tells the dashboard which SetupIntent is done, nothing more; the
// dashboard then says where to go, normally back to Billing with what
// happened. Without script there is no card form; Add credit with a saved
// card still posts.
(() => {
  // Back from a bank's check that needed a full redirect, Stripe's
  // SetupIntent and its secret are in the URL. It is cleaned before anything
  // else runs, so it stays out of history and no later request carries it;
  // the page's Referer carries only its origin.
  const returned = new URLSearchParams(window.location.search);
  const cardReturn = returned.get("card_return") === "1" && returned.has("redirect_status");
  if (cardReturn) {
    const cleaned = new URL(window.location.href);
    ["card_return", "redirect_status", "setup_intent", "setup_intent_client_secret", "plan"].forEach((k) => {
      cleaned.searchParams.delete(k);
    });
    window.history.replaceState(null, "", `${cleaned.pathname}${cleaned.search}`);
  }

  // Client-side Umami billing funnel completion events (in the browser session,
  // complementing server-side `stripe-invoice-paid` revenue attribution).
  const trackBillingEvent = (name, data) => {
    const fire = () => {
      if (window.umami && typeof window.umami.track === "function") {
        window.umami.track(name, data);
      }
    };
    if (window.umami && typeof window.umami.track === "function") {
      fire();
    } else {
      window.addEventListener("load", fire, { once: true });
    }
  };
  const billingMessage = returned.get("message") || "";
  if (billingMessage === "credit-added") {
    trackBillingEvent("billing-credit-added", { source: "saved-card" });
  } else if (billingMessage === "card-credit-added") {
    trackBillingEvent("billing-card-saved", { source: "add-credit" });
    trackBillingEvent("billing-credit-added", { source: "new-card" });
  } else if (billingMessage === "card-saved") {
    trackBillingEvent("billing-card-saved", { source: "add-card" });
  } else if (billingMessage === "plan-switched") {
    trackBillingEvent("billing-plan-switched");
  }

  const getSetup = () => {
    const el = document.querySelector("[data-card-setup]");
    return el instanceof HTMLElement ? el : null;
  };
  const csrf = () => getSetup()?.querySelector('[name="_csrf"]')?.value || "";
  const t = (key, fallback) => (typeof window.cwT === "function" ? window.cwT(key) : fallback);
  const UNAVAILABLE = t("paymentUnavailable", "The billing service is temporarily unavailable. Try again in a moment.");
  const TIMEOUT = t("paymentTimeout", "Payment is taking longer than expected. Refresh the page to check your balance before trying again.");
  const OFF = "Adding a card isn't available right now. Try again later.";

  // Same-origin form posts that answer JSON; any other answer is a failure.
  const post = async (url, fields, timeoutMs = 30000) => {
    const controller = new AbortController();
    let timedOut = false;
    const timer = window.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    let response;
    try {
      response = await fetch(url, {
        method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
        signal: controller.signal,
        headers: { Accept: "application/json" },
        body: new URLSearchParams({ _csrf: csrf(), ...fields }),
      });
    } catch {
      throw new Error(timedOut ? TIMEOUT : UNAVAILABLE);
    } finally {
      window.clearTimeout(timer);
    }
    const json = (response.headers.get("content-type") || "").startsWith("application/json");
    const answer = json ? await response.json().catch(() => ({})) : {};
    if (!response.ok || typeof answer.error === "string") throw new Error(answer.error || UNAVAILABLE);
    return answer;
  };

  // Where a finished setup may send the page: Billing on this origin, or
  // Stripe's invoice page when the bank wants a purchase approved.
  const safeLocation = (location) => {
    if (typeof location !== "string") return null;
    try {
      const url = new URL(location, window.location.origin);
      if (url.origin === window.location.origin) return url.href;
      if (url.protocol === "https:" && url.hostname === "invoice.stripe.com") return url.href;
    } catch {
      return null;
    }
    return null;
  };

  // Stripe's form takes its colours and type from the console's tokens.
  const appearance = () => {
    const style = getComputedStyle(document.body);
    const token = (name) => style.getPropertyValue(name).trim();
    const dark = document.documentElement.dataset.theme === "dark" ||
      (document.documentElement.dataset.theme !== "light" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    return {
      theme: dark ? "night" : "stripe",
      variables: {
        colorPrimary: token("--accent"), colorText: token("--fg-primary"), colorBackground: token("--bg-field"),
        colorDanger: token("--destructive"), fontFamily: token("--font-sans"), borderRadius: token("--radius-md"),
      },
    };
  };

  // One card form: its parts, its Stripe objects once mounted, and a
  // confirmed SetupIntent whose finish is still owed.
  const forms = new WeakMap();
  const formOf = (region) => {
    if (!forms.has(region)) {
      const owner = region.closest("form[data-add-credit]");
      forms.set(region, {
        region, owner,
        element: region.querySelector("[data-card-element]"),
        error: region.querySelector("[data-card-error]"),
        declined: region.querySelector("[data-card-declined]"),
        status: region.querySelector("[data-card-status]"),
        creditStatus: owner ? owner.querySelector("[data-add-credit-status]") : null,
        creditStatusText: owner ? owner.querySelector("[data-add-credit-status-text]") : null,
        topUp: region.querySelector("[data-card-top-up]"),
        amount: region.querySelector("[data-card-top-up-amount]"),
        submit: owner ? owner.querySelector("[data-add-credit-submit]") : region.querySelector("[data-card-submit]"),
        cancel: region.querySelector("[data-card-cancel]"),
        skip: region.querySelector(".cw-onboarding-modal-skip"),
        stripe: null, elements: null, mounting: null, confirmed: "",
        saving: false, idleLabel: "",
      });
    }
    return forms.get(region);
  };

  const say = (form, text) => {
    if (form.owner && form.creditStatus) {
      form.creditStatus.hidden = !text;
      if (form.creditStatusText) form.creditStatusText.textContent = text || "";
      else form.creditStatus.textContent = text || "";
      if (form.status) {
        form.status.hidden = true;
        form.status.textContent = "";
      }
      return;
    }
    if (!form.status) return;
    form.status.hidden = !text;
    form.status.textContent = text || "";
  };
  const fail = (form, text) => {
    if (!form.error) return;
    form.error.hidden = !text;
    form.error.textContent = text || "";
  };
  const setSubmitLabel = (button, text, spinning) => {
    if (!button) return;
    if (spinning) {
      const spinner = document.createElement("span");
      spinner.className = "cw-spinner";
      spinner.setAttribute("aria-hidden", "true");
      const label = document.createElement("span");
      label.textContent = text;
      button.replaceChildren(spinner, label);
    } else {
      button.textContent = text;
    }
  };
  const busy = (form, on, label) => {
    form.region.setAttribute("aria-busy", on ? "true" : "false");
    if (form.owner) {
      if (on) {
        form.owner.dataset.submitting = "true";
        form.owner.setAttribute("aria-busy", "true");
      } else {
        delete form.owner.dataset.submitting;
        form.owner.removeAttribute("aria-busy");
      }
      form.owner.querySelectorAll('input[name="choice"], [data-add-credit-other]').forEach((control) => {
        if (control instanceof HTMLInputElement) control.disabled = on;
      });
    }
    if (form.submit) {
      if (on) {
        if (!form.idleLabel) form.idleLabel = form.submit.textContent || "";
        if (form.owner) form.submit.setAttribute("aria-disabled", "true");
        else form.submit.disabled = true;
        form.submit.setAttribute("aria-busy", "true");
        if (label) setSubmitLabel(form.submit, label, true);
      } else {
        if (form.owner) form.submit.removeAttribute("aria-disabled");
        else form.submit.disabled = false;
        form.submit.removeAttribute("aria-busy");
        if (!form.done && form.idleLabel) {
          setSubmitLabel(form.submit, form.idleLabel, false);
          form.idleLabel = "";
          syncDialog(form);
        }
      }
    }
    if (form.cancel) form.cancel.disabled = on;
    if (form.skip) form.skip.disabled = on;
  };

  // The dialog's button names the charge saving makes: with no credit left
  // and top-up on, saving charges the top-up at once (owner, 2026-11-14).
  const syncDialog = (form) => {
    if (!form.topUp || !form.amount || form.done || form.saving) return;
    form.amount.disabled = !form.topUp.checked;
    const euros = `$${form.amount.value}`;
    form.region.querySelectorAll("[data-card-top-up-euros]").forEach((node) => { node.textContent = euros; });
    if (form.owner || !form.submit) return;
    form.submit.textContent = form.submit.hasAttribute("data-card-pays") && form.topUp.checked
      ? `Save card and pay ${euros}` : "Save card";
  };

  // Stripe.js loads only once a card form opens, so a visit to Billing
  // fetches nothing from Stripe.
  let stripeLoading = null;
  const loadStripe = () => {
    stripeLoading ||= new Promise((resolve, reject) => {
      if (typeof window.Stripe === "function") return resolve();
      const script = document.createElement("script");
      script.src = getSetup()?.dataset.cardStripe || "";
      script.addEventListener("load", () => (typeof window.Stripe === "function" ? resolve() : reject()));
      script.addEventListener("error", () => reject());
      document.head.append(script);
    }).catch(() => {
      stripeLoading = null;
      throw new Error("The card form couldn't load. Check your connection and try again.");
    });
    return stripeLoading;
  };

  // Stripe's form mounts with no SetupIntent: one is made only when the
  // card is saved, so opening a form spends none of billing's card-setup
  // caps (#4874).
  const mount = (form) => {
    form.mounting ||= (async () => {
      if (!form.saving) say(form, "Loading the card form…");
      await loadStripe();
      const setup = getSetup();
      if (!setup?.dataset.cardKey) throw new Error(OFF);
      form.stripe = window.Stripe(setup.dataset.cardKey);
      form.elements = form.stripe.elements({
        mode: "setup", currency: "usd", paymentMethodTypes: ["card"], appearance: appearance(),
      });
      // Cards only, as v4 shows them: no Link sign-up and no wallets.
      const payment = form.elements.create("payment", { wallets: { applePay: "never", googlePay: "never", link: "never" } });
      // Whether a card is typed in, which is what holds a live refresh
      // (#4981); emptied again, a held refresh runs.
      payment.on("change", (event) => {
        form.typed = !event.empty;
        if (event.empty) settle();
      });
      payment.mount(form.element);
      if (!form.saving) say(form, "");
    })().catch((error) => {
      form.mounting = null;
      if (!form.saving) say(form, "");
      fail(form, error.message);
      throw error;
    });
    return form.mounting;
  };

  // What saving chooses beside the card: the top-up setting, and with no
  // card yet the credit Add credit is buying. Billing reads them back only
  // from the SetupIntent, never from the finish.
  const choices = (form) => {
    const hidden = (name) => form.region.querySelector(`input[type="hidden"][name="${name}"]`)?.value || "";
    const fields = { top_up_amount: form.amount ? form.amount.value : hidden("top_up_amount") };
    if (form.topUp ? form.topUp.checked : hidden("top_up") === "true") fields.top_up = "true";
    if (form.owner) {
      const other = form.owner.querySelector("[data-add-credit-other]")?.value.trim() || "";
      const chip = form.owner.querySelector('input[name="choice"]:checked')?.value || "";
      Object.assign(fields, { credit: "1", credit_choice: other ? "custom" : chip, credit_amount: other });
    }
    return fields;
  };

  // Where Stripe sends the page back when the bank's check needs a full
  // redirect: Billing, onboarding Step 2, or plan-gated Create Sandbox
  // (preserving any selected plan, snapshot, or creation_draft).
  const returnUrl = (form) => {
    const url = new URL(window.location.href);
    url.hash = "";
    url.searchParams.set("card_return", "1");
    const plan = form?.region?.querySelector("[data-card-plan-input]")?.value || "";
    if (plan === "pro" || plan === "max" || plan === "ultra" || plan === "payg") {
      url.searchParams.set("plan", plan);
    }
    return url.href;
  };

  const save = async (form) => {
    if (form.saving) return;
    form.saving = true;
    fail(form, "");
    const isCreditPurchase = Boolean(form.owner);
    busy(form, true, isCreditPurchase ? t("paymentButtonSubmitting", "Submitting…") : "Saving card…");
    say(form, isCreditPurchase ? t("paymentSubmitting", "Submitting payment…") : "Saving your card…");
    let navigating = false;
    const dialog = form.region.closest("dialog");
    const wasModal = Boolean(dialog?.open && dialog.matches(":modal"));
    let backdrop = null;
    const restoreModal = () => {
      if (backdrop) {
        backdrop.remove();
        backdrop = null;
      }
      if (dialog) delete dialog.dataset.cardConfirming;
      if (wasModal && dialog?.open && !dialog.matches(":modal")) {
        dialog.close();
        dialog.showModal();
      }
    };
    try {
      await mount(form);
      if (!form.confirmed) {
        // The card's own checks first, at the field, before any SetupIntent.
        const submitted = await form.elements.submit();
        if (submitted.error) {
          say(form, "");
          fail(form, `${submitted.error.message || "The card wasn't accepted."} Nothing was saved or charged.`);
          return;
        }
        say(form, isCreditPurchase ? t("paymentSubmitting", "Submitting payment…") : "Saving your card with Stripe…");
        const setup = getSetup();
        if (!setup?.dataset.cardBegin) throw new Error(OFF);
        const begun = await post(setup.dataset.cardBegin, choices(form));
        if (typeof begun.client_secret !== "string") throw new Error(UNAVAILABLE);
        // A modal dialog sits in the browser's top layer, above anything
        // Stripe adds to the page, so the bank's check would open behind it.
        // Hand off to a fixed mid-layer (z-index 80/81) so the stack stays
        // stably page -> backdrop -> card dialog -> Stripe 3DS without jumping.
        if (wasModal) {
          backdrop = document.createElement("div");
          backdrop.className = "cw-dialog-backdrop";
          backdrop.setAttribute("aria-hidden", "true");
          dialog.before(backdrop);
          dialog.dataset.cardConfirming = "true";
          dialog.close();
          dialog.show();
        }
        setSubmitLabel(form.submit, isCreditPurchase ? t("paymentButtonWaiting", "Waiting…") : "Verifying card…", true);
        say(form, isCreditPurchase
          ? t("paymentWaiting", "Waiting for payment confirmation…")
          : "Verifying your card — complete any bank check if prompted…");
        const { error, setupIntent } = await form.stripe.confirmSetup({
          elements: form.elements, clientSecret: begun.client_secret, redirect: "if_required",
          confirmParams: { return_url: returnUrl(form) },
        });
        if (error) {
          restoreModal();
          say(form, "");
          fail(form, error.code === "setup_intent_authentication_failure"
            ? "Your bank didn't confirm the card. Nothing was saved."
            : `${error.message || "The card wasn't accepted."} Nothing was saved or charged.`);
          return;
        }
        form.confirmed = setupIntent.id;
      }
      setSubmitLabel(form.submit, isCreditPurchase ? t("paymentButtonUpdating", "Updating…") : "Finishing…", true);
      say(form, isCreditPurchase ? t("paymentWaiting", "Waiting for payment confirmation…") : "Finishing…");
      const finishStageTimer = isCreditPurchase
        ? window.setTimeout(() => {
            if (form.saving) say(form, t("paymentUpdatingBalance", "Updating your balance…"));
          }, 1500)
        : 0;
      const planInput = form.region.querySelector("[data-card-plan-input]");
      const setup = getSetup();
      if (!setup?.dataset.cardFinish) throw new Error(OFF);
      const finishFields = { setup_intent: form.confirmed };
      if (planInput && planInput.value) finishFields.plan = planInput.value;
      if (setup.dataset.cardReturnTo) finishFields.return_to = setup.dataset.cardReturnTo;
      let answer;
      try {
        answer = await post(setup.dataset.cardFinish, finishFields);
      } finally {
        if (finishStageTimer) window.clearTimeout(finishStageTimer);
      }
      const next = safeLocation(answer.location);
      if (!next) throw new Error(UNAVAILABLE);
      if (isCreditPurchase) {
        const external = new URL(next).origin !== window.location.origin;
        say(form, external
          ? t("paymentRedirecting", "Redirecting to confirm payment…")
          : t("paymentUpdatingBalance", "Updating your balance…"));
      }
      if (typeof answer.declined === "string" && answer.declined && form.submit && !form.owner) {
        // The card is saved but its charge was declined (#6502): the dialog
        // stays open to say so, and Done goes on to Billing.
        restoreModal();
        say(form, "");
        if (form.declined) {
          form.declined.textContent = answer.declined;
          form.declined.hidden = false;
        } else {
          fail(form, answer.declined);
        }
        form.confirmed = "";
        form.done = next;
        form.idleLabel = "";
        if (form.cancel) form.cancel.hidden = true;
        form.submit.removeAttribute("data-card-pays");
        form.submit.textContent = "Done";
        return;
      }
      if (planInput && window.umami && typeof window.umami.track === "function") {
        window.umami.track("onboarding-plan-card-saved", {
          plan: planInput.value || "payg",
          waiting: getSetup()?.dataset.cardWaiting === "true",
        });
      }
      navigating = true;
      window.location.assign(next);
    } catch (error) {
      restoreModal();
      say(form, "");
      // A confirmed card is saved with Stripe; only the finish is retried.
      fail(form, form.confirmed ? `${error.message} Your card is saved with Stripe; try again to finish.` : error.message);
    } finally {
      if (!navigating) {
        form.saving = false;
        busy(form, false);
      }
    }
  };

  // The stack re-fetches itself on codewire:live:credit (#4762). A swap would
  // throw away a card being typed, a confirmed card not yet finished, or an
  // open dialog, so the refresh waits until none is in use, and runs once
  // then. An opened form with nothing typed in holds nothing (#4981), so one
  // left open doesn't keep the balance stale until a reload.
  let refreshOwed = false;
  const inUse = () => document.querySelector("dialog[open]") !== null ||
    document.querySelector('form[data-add-credit][data-submitting="true"]') !== null ||
    [...document.querySelectorAll("[data-card-form]")].some((region) => {
      const form = forms.get(region);
      if (!form) return false;
      // A confirmed or saving card waits for its finish wherever its form is;
      // the form under Add credit is in use while a card is typed in, the
      // dialog's while it's open.
      return Boolean(form.saving) || Boolean(form.confirmed) || (!region.closest("dialog") && Boolean(form.typed) && !region.hidden);
    });
  const refresh = () => document.body.dispatchEvent(new CustomEvent("codewire:live:credit"));
  document.addEventListener("htmx:beforeRequest", (event) => {
    if (event.detail?.elt?.id !== "billing-stack" || !inUse()) return;
    event.preventDefault();
    refreshOwed = true;
  });
  const settle = () => {
    if (refreshOwed && !inUse()) {
      refreshOwed = false;
      refresh();
    }
  };
  document.addEventListener("close", settle, true);
  // A page restored from the back-forward cache may be stale.
  window.addEventListener("pageshow", (event) => { if (event.persisted) refresh(); });

  // A card's menu closes when one of its items opens a dialog.
  document.addEventListener("click", (event) => {
    const item = event.target instanceof Element ? event.target.closest(".cw-menu [data-dialog-open]") : null;
    item?.closest("details.cw-menu")?.removeAttribute("open");

    // Clicking anywhere on an onboarding plan card activates its plan button.
    const planCard = event.target instanceof Element ? event.target.closest(".cw-onboarding-plan") : null;
    if (planCard && !event.target.closest("button, a, input, form")) {
      const action = planCard.querySelector(".cw-onboarding-plan-action button");
      if (action instanceof HTMLButtonElement) action.click();
    }

    // Dynamic plan metadata for unified onboarding/create/billing card modal (Pro / Max / PAYG).
    const trigger = event.target instanceof Element ? event.target.closest("[data-card-plan]") : null;
    if (trigger instanceof HTMLElement) {
      const targetId = trigger.getAttribute("data-dialog-open");
      const dialog = targetId ? document.getElementById(targetId) : null;
      if (dialog) {
        const parentDialog = trigger.closest("dialog");
        if (parentDialog && parentDialog !== dialog && parentDialog.open) {
          parentDialog.close();
        }
        const planInput = dialog.querySelector("[data-card-plan-input]");
        const titleEl = dialog.querySelector("[data-card-dialog-title]");
        const subtitleEl = dialog.querySelector("[data-card-dialog-subtitle]");
        const topUpRow = dialog.querySelector("[data-card-top-up-row]");
        if (planInput instanceof HTMLInputElement) planInput.value = trigger.dataset.cardPlan || "payg";
        if (titleEl && trigger.dataset.cardTitle) titleEl.textContent = trigger.dataset.cardTitle;
        if (subtitleEl && trigger.dataset.cardSubtitle) subtitleEl.textContent = trigger.dataset.cardSubtitle;
        if (topUpRow instanceof HTMLElement) {
          topUpRow.hidden = trigger.dataset.cardShowTopUp === "false";
        }
        const dialogForm = dialog.querySelector("form[data-card-dialog]");
        if (dialogForm) bindDialogForm(dialogForm);
      }
    }
  });

  // The Add card dialog mounts Stripe's form when it opens; bind both SSR and
  // fragment-injected dialogs at most once.
  const boundDialogs = new WeakSet();
  const bindDialogForm = (dialogForm) => {
    if (boundDialogs.has(dialogForm)) return;
    boundDialogs.add(dialogForm);
    const form = formOf(dialogForm);
    syncDialog(form);
    const dialog = dialogForm.closest("dialog");
    if (dialog) {
      new MutationObserver(() => { if (dialog.open) mount(form).catch(() => {}); })
        .observe(dialog, { attributes: true, attributeFilter: ["open"] });
    }
    dialogForm.addEventListener("change", () => syncDialog(form));
    dialogForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (form.done) window.location.assign(form.done);
      else save(form);
    });
  };
  document.querySelectorAll("form[data-card-dialog]").forEach(bindDialogForm);

  // Finishing the returned SetupIntent: billing applies only the choices it
  // stored at Begin, and only once.
  if (cardReturn) {
    const setup = getSetup();
    const intent = returned.get("setup_intent") || "";
    const plan = returned.get("plan") || "";
    const returnBanner = document.querySelector("[data-card-return-status]");
    const returnBannerText = document.querySelector("[data-card-return-status-text]");
    const showReturnStatus = (text) => {
      if (!(returnBanner instanceof HTMLElement)) return;
      returnBanner.hidden = !text;
      if (returnBannerText) returnBannerText.textContent = text || "";
      else returnBanner.textContent = text || "";
    };
    if (setup?.dataset.cardFinish && returned.get("redirect_status") === "succeeded" && /^seti_[A-Za-z0-9]{1,64}$/.test(intent)) {
      showReturnStatus(t("paymentWaiting", "Waiting for payment confirmation…"));
      const stageTimer = window.setTimeout(() => {
        showReturnStatus(t("paymentUpdatingBalance", "Updating your balance…"));
      }, 1500);
      const finishFields = { setup_intent: intent };
      if (plan === "pro" || plan === "max" || plan === "ultra" || plan === "payg") finishFields.plan = plan;
      if (setup.dataset.cardReturnTo) finishFields.return_to = setup.dataset.cardReturnTo;
      post(setup.dataset.cardFinish, finishFields)
        .then((answer) => {
          window.clearTimeout(stageTimer);
          const next = safeLocation(answer.location);
          showReturnStatus(t("paymentUpdatingBalance", "Updating your balance…"));
          window.location.assign(next || `${window.location.pathname}?error=unavailable`);
        })
        .catch(() => {
          window.clearTimeout(stageTimer);
          window.location.assign(`${window.location.pathname}?error=card-unfinished`);
        });
    } else if (setup) {
      window.location.assign(`${window.location.pathname}?error=card-not-confirmed`);
    }
  }

  // With no card yet, Pay first opens Stripe's form under Add credit; the
  // next Pay saves the card and buys the credit with it.
  document.addEventListener("submit", (event) => {
    const owner = event.target;
    if (!(owner instanceof HTMLFormElement) || !owner.matches("form[data-add-credit-new-card]")) return;
    event.preventDefault();
    const region = document.getElementById(owner.dataset.addCreditNewCard);
    if (!region) return;
    const form = formOf(region);
    if (region.hidden) {
      region.hidden = false;
      mount(form).catch(() => {});
      return;
    }
    save(form);
  });
})();
