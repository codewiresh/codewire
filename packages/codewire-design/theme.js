// The theme mode (system, light or dark) and user-selectable palette (default: slate-cream).
// Loaded synchronously in <head> without defer, so both data-theme and data-palette apply before
// the first paint with zero flash. The stylesheets read data-theme and data-palette on <html>.
(() => {
  const MODE_KEY = 'codewire-theme';
  const PALETTE_KEY = 'codewire-palette';
  const DEFAULT_PALETTE = 'slate-cream';
  const NEXT = { system: 'light', light: 'dark', dark: 'system' };
  const MODE_NAMES_BY_LANG = {
    en: { system: 'System', light: 'Light', dark: 'Dark' },
    ja: { system: 'システム', light: 'ライト', dark: 'ダーク' },
    'zh-CN': { system: '系统', light: '浅色', dark: '深色' },
  };
  const modeNames = () => {
    const lang = (document.documentElement.lang || 'en').trim();
    if (lang in MODE_NAMES_BY_LANG) return MODE_NAMES_BY_LANG[lang];
    const primary = lang.split('-')[0].toLowerCase();
    if (primary === 'ja') return MODE_NAMES_BY_LANG.ja;
    if (primary === 'zh') return MODE_NAMES_BY_LANG['zh-CN'];
    return MODE_NAMES_BY_LANG.en;
  };
  const PALETTES = {
    'slate-cream': 'Slate Cream',
    'enterprise-cream': 'Enterprise Cream',
    'enterprise-teal': 'Enterprise Teal',
    'codewire-classic': 'Codewire Classic',
    'crisp-slate': 'Crisp Slate',
    'midnight-indigo': 'Midnight Indigo',
    'forest-sage': 'Forest & Sage',
    'blush-rose': 'Blush Rose',
    'neon-pulse': 'Neon Pulse',
    'acid-signal': 'Acid Signal',
    'redline': 'Redline',
  };
  const root = document.documentElement;
  let choice = 'system';
  let palette = DEFAULT_PALETTE;
  try {
    const savedMode = localStorage.getItem(MODE_KEY);
    if (savedMode in NEXT) choice = savedMode;
    const savedPalette = localStorage.getItem(PALETTE_KEY);
    if (savedPalette && savedPalette in PALETTES) palette = savedPalette;
  } catch (e) {}

  const apply = () => {
    if (choice === 'system') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', choice);
    if (palette === DEFAULT_PALETTE) root.removeAttribute('data-palette');
    else root.setAttribute('data-palette', palette);
  };
  apply();

  const emit = () => document.dispatchEvent(
    new CustomEvent('codewire:themechange', { detail: { choice, palette } })
  );

  // Sync every theme control: compact sidebar/site switches ([data-theme-switch]),
  // Settings mode pills ([data-theme-mode]), Settings palette cards ([data-palette-choice]),
  // and the Settings live summary ([data-appearance-status]).
  const sync = () => {
    const names = modeNames();
    document.querySelectorAll('[data-theme-switch]').forEach((button) => {
      button.dataset.themeCurrent = choice;
      const value = button.querySelector('[data-theme-value]');
      const label = button.querySelector('[data-theme-label]');
      if (value) value.textContent = names[choice];
      else if (label) label.textContent = 'Theme: ' + names[choice];
      else button.setAttribute('aria-label', 'Theme: ' + names[choice] + '. Switch theme');
    });
    document.querySelectorAll('[data-theme-mode]').forEach((button) => {
      button.setAttribute('aria-pressed', String(button.getAttribute('data-theme-mode') === choice));
    });
    document.querySelectorAll('[data-palette-choice]').forEach((button) => {
      button.setAttribute('aria-pressed', String(button.getAttribute('data-palette-choice') === palette));
    });
    document.querySelectorAll('[data-appearance-status]').forEach((node) => {
      node.textContent = PALETTES[palette] + ' · ' + names[choice];
    });
  };

  document.addEventListener('click', (event) => {
    if (!(event.target instanceof Element)) return;
    const switcher = event.target.closest('[data-theme-switch]');
    if (switcher) {
      choice = NEXT[choice];
      try { localStorage.setItem(MODE_KEY, choice); } catch (e) {}
      apply();
      sync();
      emit();
      return;
    }
    const modeBtn = event.target.closest('[data-theme-mode]');
    if (modeBtn) {
      const nextMode = modeBtn.getAttribute('data-theme-mode');
      if (!nextMode || !(nextMode in NEXT)) return;
      choice = nextMode;
      try { localStorage.setItem(MODE_KEY, choice); } catch (e) {}
      apply();
      sync();
      emit();
      return;
    }
    const paletteBtn = event.target.closest('[data-palette-choice]');
    if (paletteBtn) {
      const nextPalette = paletteBtn.getAttribute('data-palette-choice');
      if (!nextPalette || !(nextPalette in PALETTES)) return;
      palette = nextPalette;
      try { localStorage.setItem(PALETTE_KEY, palette); } catch (e) {}
      apply();
      sync();
      emit();
    }
  });

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', sync);
  else sync();
  // htmx can replace the sidebar or settings fragment; re-sync controls after settle
  document.addEventListener('htmx:afterSettle', sync);

  // Capture first-party Google Ads click IDs (gclid/gbraid/wbraid) into a
  // first-party cookie so server-side purchase conversions can be attributed
  // without loading any third-party script.
  try {
    const params = new URLSearchParams(location.search);
    for (const kind of ['gclid', 'gbraid', 'wbraid']) {
      const id = (params.get(kind) || '').trim();
      if (/^[A-Za-z0-9._-]{1,256}$/.test(id)) {
        const secure = location.protocol === 'https:' ? '; Secure' : '';
        document.cookie = `cw_ad_click=${kind}:${id}; Path=/; Max-Age=7776000; SameSite=Lax${secure}`;
        break;
      }
    }
  } catch (e) {}
})();
