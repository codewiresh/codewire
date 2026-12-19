// The pricing page: the phone menu, copy buttons and the sandbox price calculator. theme.js runs the theme switch.
(() => {
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const root = document.documentElement;
  root.classList.add('js');   // the buttons that need this script show only with it: see html:not(.js) in public.css

  /* ---------- monumental footer wordmark ---------- */
  const footMark = $('.footer-wordmark');
  if (footMark) {
    if (reduce) {
      footMark.classList.add('in');
    } else {
      new IntersectionObserver((es) => {
        const entry = es[0];
        if (entry.isIntersecting) footMark.classList.add('in');
        else if (entry.boundingClientRect.top > innerHeight) footMark.classList.remove('in');
      }, { threshold: 0.1 }).observe(footMark);
    }
  }

  /* ---------- menu (phones) ---------- */
  const menu = $('#menu'), menuBtn = $('#menuBtn');
  if (menu && menuBtn && !menuBtn.dataset.cwBound) {
    menuBtn.dataset.cwBound = '1';
    const closeMenu = () => { menu.classList.remove('open'); menuBtn.setAttribute('aria-expanded', 'false'); };
    menuBtn.addEventListener('click', () => { const open = !menu.classList.contains('open'); menu.classList.toggle('open', open); menuBtn.setAttribute('aria-expanded', String(open)); });
    $$('#menu a').forEach((a) => a.addEventListener('click', closeMenu));
  }

  /* ---------- copy: the install command, and the prompt for an agent ---------- */
  const toast = $('#toast'), say = (t) => { toast.textContent = t; toast.classList.add('on'); clearTimeout(say.t); say.t = setTimeout(() => toast.classList.remove('on'), 1400); };
  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return; } catch (_) {}
    const focus = document.activeElement;
    const field = document.createElement('textarea');
    field.value = text;
    field.readOnly = true;
    field.hidden = false;
    field.className = 'cw-copy-fallback';
    document.body.append(field);
    field.select();
    let copied = false;
    try { copied = document.execCommand('copy'); }
    finally { field.remove(); focus?.focus({ preventScroll: true }); }
    if (!copied) throw new Error('Copy failed');
  }
  $$('.cw-site-copy, [data-copy-text]').forEach((button) => {
    if (button.dataset.cwBound) return;
    button.dataset.cwBound = '1';
    button.addEventListener('click', async () => {
    const isPrompt = button.hasAttribute('data-copy-text');
    const payload = button.dataset.copyTarget ? document.getElementById(button.dataset.copyTarget) : button.previousElementSibling;
    const text = isPrompt ? button.dataset.copyText : payload.textContent;
    const label = button.querySelector('[data-copy-label]');
    const idle = button.dataset.copyIdle || (label ? label.textContent : isPrompt ? button.textContent : button.getAttribute('aria-label'));
    const idleAria = button.dataset.copyAria || button.getAttribute('aria-label') || idle;
    button.dataset.copyIdle = idle;
    button.dataset.copyAria = idleAria;
    clearTimeout(button.t);
    try {
      await copyText(text.trim());
      button.classList.add('done');
      button.setAttribute('aria-label', 'Copied');
      if (label) label.textContent = 'Copied';
      else if (isPrompt) button.textContent = 'Copied';
      say('Copied to clipboard');
    } catch (_) {
      button.classList.remove('done');
      button.setAttribute('aria-label', 'Copy failed. Try again');
      if (label) label.textContent = 'Try copying again';
      else if (isPrompt) button.textContent = 'Try copying again';
      say('Could not copy. Please try again.');
    }
    button.t = setTimeout(() => {
      button.classList.remove('done');
      button.setAttribute('aria-label', idleAria);
      if (label) label.textContent = idle;
      else if (isPrompt) button.textContent = idle;
    }, 1600);
    });
  });

  /* ---------- the calculator: price a sandbox per second, hour, day, week or month ---------- */
  const form = $('[data-pricing-estimator]');
  if (!form) return;
  const NAMES = ['cpu', 'memory', 'disk'];
  // hours in each period; a month is 730 hours
  const HOURS = { second: 1 / 3600, hour: 1, day: 24, week: 168, month: 730 };
  const rates = Object.fromEntries(NAMES.map((n) => [n, Number(form.dataset['rate' + n[0].toUpperCase() + n.slice(1)])]));
  const tierCpuRates = {
    gvisor: Number(form.dataset.rateCpuGvisor ?? rates.cpu),
    standard: Number(form.dataset.rateCpuStandard ?? rates.cpu),
    reserved: Number(form.dataset.rateCpuReserved ?? rates.cpu),
    confidential: Number(form.dataset.rateCpuConfidential ?? rates.cpu),
  };
  const tierCpuRateText = {
    gvisor: form.dataset.rateCpuGvisor ?? form.dataset.rateCpu,
    standard: form.dataset.rateCpuStandard ?? form.dataset.rateCpu,
    reserved: form.dataset.rateCpuReserved ?? form.dataset.rateCpu,
    confidential: form.dataset.rateCpuConfidential ?? form.dataset.rateCpu,
  };
  const inputs = Object.fromEntries(NAMES.map((n) => [n, $(`[data-pricing-input="${n}"]`, form)]));
  // A slider with data-pricing-steps moves over those sizes only; its value is the step's index.
  const steps = (n) => (inputs[n].dataset.pricingSteps || '').split(' ').filter(Boolean).map(Number);
  const read = (n) => (steps(n).length ? steps(n)[Number(inputs[n].value)] : Number(inputs[n].value));
  const write = (n, value) => { inputs[n].value = steps(n).length ? String(steps(n).indexOf(value)) : String(value); };
  const presets = $$('[data-preset-cpu]', form), periods = $$('[data-period]', form), tiers = $$('[data-tier]', form), multipliers = $$('[data-multiplier]', form);
  const shape = $('[data-pricing-shape]', form), periodLabel = $('[data-pricing-period-label]', form), cpuRateCell = $('[data-pricing-rate="cpu"]', form);
  const listTotalEl = $('[data-pricing-list]', form), hoursEl = $('[data-pricing-hours]', form);
  let period = 'hour';
  let tier = 'standard';
  let multiplier = multipliers.length ? Number((multipliers.find((b) => b.getAttribute('aria-pressed') === 'true') || multipliers[0]).dataset.multiplier) || 1 : 1;
  // the controls need this script; without it the page shows the hourly price of the default size
  $$('[data-pricing-controls]', form).forEach((el) => { el.hidden = false; });

  // two decimals from one dollar up; below that, four significant digits
  const euros = (v) => {
    if (v >= 1) return '$' + v.toFixed(2);
    return '$' + v.toFixed(Math.min(12, 3 - Math.floor(Math.log10(v)))).replace(/0+$/, '');
  };
  const press = (buttons, active) => buttons.forEach((b) => b.setAttribute('aria-pressed', String(b === active)));
  const render = () => {
    rates.cpu = tierCpuRates[tier] ?? rates.cpu;
    if (cpuRateCell && tierCpuRateText[tier] !== undefined) {
      cpuRateCell.textContent = `$${tierCpuRateText[tier]} per vCPU-hour`;
    }
    const size = Object.fromEntries(NAMES.map((n) => [n, read(n)]));
    let total = 0;
    let hourlyList = 0;
    NAMES.forEach((n) => {
      const hrCost = size[n] * rates[n];
      hourlyList += hrCost;
      const cost = hrCost * HOURS[period];
      total += cost;
      $(`[data-pricing-cost="${n}"]`, form).textContent = euros(cost / multiplier);
      const shown = size[n] + (n === 'cpu' ? ' vCPU' : ' GB');
      $(`[data-pricing-value="${n}"]`, form).textContent = shown;
      inputs[n].setAttribute('aria-valuetext', shown);
    });
    const effective = total / multiplier;
    $('[data-pricing-cost="total"]', form).textContent = euros(effective);
    if (listTotalEl) {
      listTotalEl.textContent = euros(total);
      listTotalEl.hidden = multiplier <= 1;
    }
    if (hoursEl) {
      if (multiplier > 1 && hourlyList > 0) {
        const proHrs = Math.floor(100 / hourlyList).toLocaleString();
        const maxHrs = Math.floor(250 / hourlyList).toLocaleString();
        hoursEl.textContent = `Effective cash cost on 2.5× plans · Pro ($40) includes ~${proHrs} hrs/mo, Max ($100) ~${maxHrs} hrs/mo.`;
        hoursEl.hidden = false;
      } else {
        hoursEl.textContent = 'List pay-as-you-go rate · Switch to 2.5× plans for 60% lower effective cost.';
        hoursEl.hidden = false;
      }
    }
    shape.textContent = `${size.cpu} vCPU · ${size.memory} GB memory · ${size.disk} GB disk`;
    periodLabel.textContent = 'per ' + period;
    press(presets, presets.find((b) => Number(b.dataset.presetCpu) === size.cpu && Number(b.dataset.presetMemory) === size.memory) || null);
  };
  presets.forEach((b) => b.addEventListener('click', () => { write('cpu', Number(b.dataset.presetCpu)); write('memory', Number(b.dataset.presetMemory)); render(); }));
  tiers.forEach((b) => b.addEventListener('click', () => { tier = b.dataset.tier; press(tiers, b); render(); }));
  multipliers.forEach((b) => b.addEventListener('click', () => { multiplier = Number(b.dataset.multiplier) || 1; press(multipliers, b); render(); }));
  periods.forEach((b) => b.addEventListener('click', () => { period = b.dataset.period; press(periods, b); render(); }));
  NAMES.forEach((n) => inputs[n].addEventListener('input', render));
  render();
})();
