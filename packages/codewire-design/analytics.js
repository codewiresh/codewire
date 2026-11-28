// Every page's analytics hook (infra#2677). Umami's tracker, loaded right after this with
// data-before-send="codewireAnalyticsBeforeSend", calls it with every event before sending it.
// A referrer from this host or a subdomain of it, on any scheme or port, is dropped, so no Codewire
// path reaches Umami from a previous page, such as a sign-in link or invitation that carried a token
// in its path. The tracker's data-exclude-search has already removed any query.
// A page inside the account names only its kind: the server marks the hook's script with the page's
// route pattern, such as /:slug/:environment_id/, and every event carries that and a fixed title in
// place of the page's own address and title, which hold organization and Sandbox names and IDs.
// Signed-out public pages stay 100% cookie-free and anonymous. On signed-in pages, the server marks
// the hook's script with the account's immutable user identifier (data-analytics-user-id), and this
// hook calls umami.identify(userId) with no data object so signed-in product analytics are associated
// with the account.
(() => {
  const query = (selector) =>
    typeof document === 'undefined' || typeof document.querySelector !== 'function'
      ? null
      : document.querySelector(selector);

  const route = () => {
    const script = query('script[data-analytics-route]');
    return script ? script.dataset.analyticsRoute : null;
  };

  const userId = () => {
    const script = query('script[data-analytics-user-id]');
    const id = script ? script.dataset.analyticsUserId : null;
    return id && id.length > 0 ? id : null;
  };

  let identifiedId = null;

  const identify = () => {
    const id = userId();
    if (!id) return;
    if (typeof window === 'undefined' || !window.umami || typeof window.umami.identify !== 'function') return;
    if (identifiedId === id) return;
    identifiedId = id;
    window.umami.identify(id);
  };

  window.codewireAnalyticsBeforeSend = (type, payload) => {
    if (!payload) return payload;
    const id = userId();
    if (id) {
      if (!payload.id) payload.id = id;
    } else {
      if (type === 'identify') return false;
      if ('id' in payload) delete payload.id;
    }
    const pattern = route();
    if (pattern) {
      payload.url = location.origin + pattern;
      payload.title = 'Codewire';
    }
    if (payload.referrer) {
      let host = null;
      try { host = new URL(payload.referrer, location.href).hostname; } catch (e) {}
      const own = location.hostname;
      if (host === null || host === own || host.endsWith('.' + own)) payload.referrer = '';
    }
    return payload;
  };

  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    if (document.readyState === 'complete') {
      identify();
    } else {
      document.addEventListener('DOMContentLoaded', identify, { once: true });
      if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
        window.addEventListener('load', identify, { once: true });
      }
    }
  }
})();
