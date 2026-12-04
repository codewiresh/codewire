// Public booking dialog: hosts Cal.com's embed route in a chromeless native <dialog>
// without loading third-party scripts into Codewire's origin. Preloads offscreen while
// idle (keeping the closed dialog inert and hidden at its final width so showModal()
// promotes it without reloading), answers Cal.com's __iframeReady handshake, forwards
// ui.color-scheme so the iframe stays transparent in both themes, and tracks
// __dimensionChanged for its rendered height.
(() => {
  const dialog = document.getElementById('demo-dialog');
  if (!(dialog instanceof HTMLDialogElement)) return;
  const frame = dialog.querySelector('[data-demo-frame]');
  const bar = dialog.querySelector('.cw-demo-bar');
  if (!(frame instanceof HTMLIFrameElement)) return;
  const baseSrc = frame.dataset.demoSrc;
  if (!baseSrc) return;

  const CAL_ORIGINS = new Set(['https://app.cal.com', 'https://cal.com']);
  const root = document.documentElement;
  const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');
  const currentTheme = () => {
    const explicit = root.getAttribute('data-theme');
    if (explicit === 'dark' || explicit === 'light') return explicit;
    return darkQuery.matches ? 'dark' : 'light';
  };

  let opener = null;
  let pendingUrl = '';
  let calOrigin = new URL(baseSrc).origin;
  let iframeReady = false;
  let revealFallbackTimer = 0;

  const clearRevealFallback = () => {
    if (revealFallbackTimer) {
      clearTimeout(revealFallbackTimer);
      revealFallbackTimer = 0;
    }
  };

  const showFrame = () => {
    clearRevealFallback();
    if (frame.dataset.demoReady === 'true') return;
    requestAnimationFrame(() => {
      frame.dataset.demoReady = 'true';
    });
  };

  const buildUrl = () => {
    const theme = currentTheme();
    const url = new URL(baseSrc);
    url.searchParams.set('theme', theme);
    url.searchParams.set('ui.color-scheme', theme);
    return url.toString();
  };

  const postToCal = (method, arg) => {
    if (!frame.contentWindow) return;
    frame.contentWindow.postMessage({ originator: 'CAL', method, arg }, calOrigin);
  };

  const applyCalUi = () => {
    postToCal('ui', {
      hideEventTypeDetails: false,
      layout: 'month_view',
      theme: currentTheme(),
    });
  };

  const acknowledgeReady = (origin) => {
    if (origin && CAL_ORIGINS.has(origin)) calOrigin = origin;
    iframeReady = true;
    postToCal('parentKnowsIframeReady', {});
    applyCalUi();
    // Wait briefly for __dimensionChanged so the first painted frame already has its
    // settled height, then reveal unconditionally.
    clearRevealFallback();
    revealFallbackTimer = setTimeout(showFrame, 450);
  };

  window.addEventListener('message', (event) => {
    if (event.source !== frame.contentWindow || !CAL_ORIGINS.has(event.origin)) return;
    const data = event.data;
    if (!data || typeof data !== 'object' || data.originator !== 'CAL') return;
    if (
      data.type === '__iframeReady' ||
      data.type === 'linkReady' ||
      data.type === '__windowLoadComplete'
    ) {
      acknowledgeReady(event.origin);
      return;
    }
    if (data.type === '__closeIframe') {
      dialog.close();
      return;
    }
    if (data.type === '__dimensionChanged' && data.data && typeof data.data === 'object') {
      const height = Number.parseFloat(String(data.data.iframeHeight));
      if (Number.isFinite(height) && height > 200) {
        // Small vertical slack avoids 1px subpixel clipping when Cal rounds dimensions.
        dialog.style.setProperty('--demo-frame-h', Math.ceil(height) + 8 + 'px');
      }
      if (iframeReady) showFrame();
    }
  });

  const syncFrame = () => {
    const nextUrl = buildUrl();
    if (frame.dataset.demoLoaded === nextUrl && frame.getAttribute('src') === nextUrl) {
      if (iframeReady) {
        applyCalUi();
        showFrame();
      }
      return;
    }
    if (pendingUrl === nextUrl && frame.getAttribute('src') === nextUrl) {
      return;
    }
    clearRevealFallback();
    iframeReady = false;
    pendingUrl = nextUrl;
    delete frame.dataset.demoReady;
    delete frame.dataset.demoLoaded;
    dialog.style.removeProperty('--demo-frame-h');
    frame.src = nextUrl;
  };

  const startPreload = () => {
    if (dialog.open || dialog.dataset.demoPreload === 'true') return;
    dialog.inert = true;
    dialog.setAttribute('aria-hidden', 'true');
    dialog.dataset.demoPreload = 'true';
    syncFrame();
  };

  const scheduleIdlePreload = () => {
    const connection = navigator.connection;
    if (connection && connection.saveData) return;
    const run = () => {
      if (typeof window.requestIdleCallback === 'function') {
        window.requestIdleCallback(startPreload, { timeout: 2500 });
      } else {
        setTimeout(startPreload, 400);
      }
    };
    if (document.readyState === 'complete') {
      run();
    } else {
      window.addEventListener('load', run, { once: true });
    }
  };

  frame.addEventListener('load', () => {
    if (!pendingUrl || frame.getAttribute('src') !== pendingUrl) return;
    frame.dataset.demoLoaded = pendingUrl;
    acknowledgeReady(calOrigin);
  });

  const openDialog = (trigger) => {
    opener = trigger;
    dialog.dataset.demoPreload = 'true';
    dialog.inert = false;
    dialog.removeAttribute('aria-hidden');
    if (!dialog.open) dialog.showModal();
    syncFrame();
  };

  document.querySelectorAll('[data-demo-trigger]').forEach((trigger) => {
    trigger.setAttribute('aria-haspopup', 'dialog');
    trigger.setAttribute('aria-controls', dialog.id);
    trigger.addEventListener('pointerenter', startPreload, { once: true, passive: true });
    trigger.addEventListener('focusin', startPreload, { once: true, passive: true });
    trigger.addEventListener('click', (event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
        return;
      }
      event.preventDefault();
      openDialog(trigger);
    });
  });

  dialog.querySelectorAll('[data-demo-close]').forEach((button) => {
    button.addEventListener('click', () => dialog.close());
  });

  dialog.addEventListener('click', (event) => {
    if (event.target === dialog || event.target === bar) dialog.close();
  });

  dialog.addEventListener('close', () => {
    if (!dialog.open && dialog.dataset.demoPreload === 'true') {
      dialog.inert = true;
      dialog.setAttribute('aria-hidden', 'true');
    }
    const target = opener;
    opener = null;
    if (target instanceof HTMLElement && target.offsetParent !== null) {
      target.focus();
      return;
    }
    const menuBtn = document.getElementById('menuBtn');
    if (menuBtn instanceof HTMLElement && menuBtn.offsetParent !== null) {
      menuBtn.focus();
    }
  });

  document.addEventListener('codewire:themechange', () => {
    if (!dialog.open && dialog.dataset.demoPreload !== 'true') return;
    syncFrame();
  });

  scheduleIdlePreload();
})();
