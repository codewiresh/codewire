// The before-send hook drops every same-origin referrer, rewrites non-public routes to route
// patterns with a fixed title, keeps signed-out pages anonymous and cookie-free, and calls
// umami.identify(userId) with no data object on signed-in pages (infra#2677).
import { beforeAll, expect, test } from 'bun:test';

let hook;

beforeAll(async () => {
  globalThis.window = globalThis;
  globalThis.location = new URL('https://codewire.sh/pricing');
  await import('./analytics.js');
  hook = window.codewireAnalyticsBeforeSend;
});

const sent = (referrer) => hook('event', { url: '/pricing', referrer, title: 'Pricing' });

test('a same-origin referrer with a token in its path is dropped', () => {
  const marker = 'path-marker-from-an-emailed-link';
  const payload = sent(`https://codewire.sh/login/link/${marker}`);
  expect(payload.referrer).toBe('');
  expect(JSON.stringify(payload)).not.toContain(marker);
});

test('a relative or unparseable referrer is dropped', () => {
  expect(sent('/reset-password/abc').referrer).toBe('');
  expect(sent('http://[bad').referrer).toBe('');
});

test('another site is kept, and the rest of the event is unchanged', () => {
  const payload = sent('https://example.org/a/post');
  expect(payload).toEqual({ url: '/pricing', referrer: 'https://example.org/a/post', title: 'Pricing' });
});

test('the same host on another scheme or port is still dropped', () => {
  expect(sent('http://codewire.sh/accept-invite/abc').referrer).toBe('');
  expect(sent('https://codewire.sh:8443/x').referrer).toBe('');
});

test('a subdomain is dropped too, and a look-alike host is not one', () => {
  expect(sent('https://preview-3000.example.codewire.sh/t/abc').referrer).toBe('');
  expect(sent('https://notcodewire.sh/x').referrer).toBe('https://notcodewire.sh/x');
});

test('an event without a referrer passes through', () => {
  expect(hook('event', { url: '/' })).toEqual({ url: '/' });
});

// A page inside the account (the server marked the hook's script with its route pattern) sends only
// that pattern and a fixed title, never its own address or title.
const onPage = (route, send, userId = null) => {
  globalThis.document = {
    querySelector: (selector) => {
      if (selector === 'script[data-analytics-route]' && route) return { dataset: { analyticsRoute: route } };
      if (selector === 'script[data-analytics-user-id]' && userId) return { dataset: { analyticsUserId: userId } };
      return null;
    },
  };
  try { return send(); } finally { delete globalThis.document; }
};

test('a page inside the account sends its route pattern and a fixed title', () => {
  const payload = onPage('/:slug/:environment_id/', () =>
    hook('event', { url: 'https://codewire.sh/acme-corp/sandbox-0123/', title: 'payments-api · Acme Corp', referrer: '' }));
  expect(payload.url).toBe('https://codewire.sh/:slug/:environment_id/');
  expect(payload.title).toBe('Codewire');
  expect(JSON.stringify(payload)).not.toContain('acme');
  expect(JSON.stringify(payload)).not.toContain('payments-api');
});

test('a public page, with no route on its script, keeps its address and title', () => {
  const payload = onPage(null, () => hook('event', { url: 'https://codewire.sh/pricing', title: 'Pricing' }));
  expect(payload).toEqual({ url: 'https://codewire.sh/pricing', title: 'Pricing' });
});

let instanceId = 0;
async function loadAnalytics({
  url = 'https://codewire.sh/pricing',
  route = null,
  userId = null,
  readyState = 'interactive',
} = {}) {
  const docListeners = new Map();
  const winListeners = new Map();
  const identifyCalls = [];
  const cookieWrites = [];

  const mockDocument = {
    readyState,
    get cookie() {
      return '';
    },
    set cookie(header) {
      cookieWrites.push(header);
    },
    querySelector: (selector) => {
      if (selector === 'script[data-analytics-route]' && route) return { dataset: { analyticsRoute: route } };
      if (selector === 'script[data-analytics-user-id]' && userId) return { dataset: { analyticsUserId: userId } };
      return null;
    },
    addEventListener: (type, fn) => {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatch: (type, event = {}) => {
      for (const fn of docListeners.get(type) ?? []) fn(event);
    },
  };

  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevLocation = globalThis.location;

  const mockWindow = {
    umami: {
      identify: (...args) => identifyCalls.push(args),
    },
    addEventListener: (type, fn) => {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
  };

  globalThis.window = mockWindow;
  globalThis.document = mockDocument;
  globalThis.location = new URL(url);
  try {
    await import(`./analytics.js?instance=${++instanceId}`);
    return {
      cookieWrites,
      identifyCalls,
      beforeSend: mockWindow.codewireAnalyticsBeforeSend,
      fireDomReady: () => {
        mockDocument.readyState = 'interactive';
        mockDocument.dispatch('DOMContentLoaded');
      },
      restore: () => {
        globalThis.window = prevWindow;
        globalThis.document = prevDocument;
        globalThis.location = prevLocation;
      },
    };
  } catch (err) {
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
    globalThis.location = prevLocation;
    throw err;
  }
}

test('a signed-out public page writes no cookies, never calls umami.identify, and strips any stray id', async () => {
  const env = await loadAnalytics({ url: 'https://codewire.sh/pricing' });
  try {
    env.fireDomReady();
    expect(env.cookieWrites).toEqual([]);
    expect(env.identifyCalls).toEqual([]);
    expect(env.beforeSend('event', { url: 'https://codewire.sh/pricing', title: 'Pricing', id: 'stray' })).toEqual({
      url: 'https://codewire.sh/pricing',
      title: 'Pricing',
    });
    expect(env.beforeSend('identify', { url: 'https://codewire.sh/pricing', id: 'stray' })).toBe(false);
  } finally {
    env.restore();
  }
});

test('a signed-in page calls umami.identify with the account user id and no data object, while keeping route patterns and fixed titles', async () => {
  const env = await loadAnalytics({
    url: 'https://codewire.sh/acme-corp/sandbox-0123/',
    route: '/:slug/:environment_id/',
    userId: 'account-analytics-123',
  });
  try {
    env.fireDomReady();
    expect(env.cookieWrites).toEqual([]);
    expect(env.identifyCalls).toEqual([['account-analytics-123']]);
    expect(env.identifyCalls[0].length).toBe(1);

    const identifyPayload = env.beforeSend('identify', {
      url: 'https://codewire.sh/acme-corp/sandbox-0123/',
      title: 'payments-api · Acme Corp',
      referrer: 'https://codewire.sh/acme-corp/',
      id: 'account-analytics-123',
    });
    expect(identifyPayload).toEqual({
      url: 'https://codewire.sh/:slug/:environment_id/',
      title: 'Codewire',
      referrer: '',
      id: 'account-analytics-123',
    });
    expect(JSON.stringify(identifyPayload)).not.toContain('acme');
    expect(JSON.stringify(identifyPayload)).not.toContain('payments-api');

    // Even if an event fires before identify() ran, beforeSend attaches the user id.
    const eventPayload = env.beforeSend('event', {
      url: 'https://codewire.sh/acme-corp/sandbox-0123/',
      title: 'payments-api · Acme Corp',
    });
    expect(eventPayload.id).toBe('account-analytics-123');
    expect(eventPayload.url).toBe('https://codewire.sh/:slug/:environment_id/');
    expect(eventPayload.title).toBe('Codewire');
  } finally {
    env.restore();
  }
});

test('book-a-demo and copy-install-prompt clicks post to /_analytics/ad-conversion only when cw_ad_click cookie is set and deduplicate per session', async () => {
  const fetchCalls = [];
  const storage = new Map();
  let currentCookie = '';
  const docListeners = new Map();

  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevLocation = globalThis.location;
  const prevFetch = globalThis.fetch;
  const prevSessionStorage = globalThis.sessionStorage;

  globalThis.window = {
    addEventListener: () => {},
  };
  globalThis.location = new URL('https://codewire.sh/');
  globalThis.document = {
    readyState: 'complete',
    get cookie() {
      return currentCookie;
    },
    querySelector: () => null,
    addEventListener: (type, fn) => {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
  };
  globalThis.fetch = async (url, init) => {
    fetchCalls.push({ url, init });
    return { ok: true };
  };
  globalThis.sessionStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
  };

  try {
    await import(`./analytics.js?adconv=${++instanceId}`);
    const click = (umamiEvent) => {
      const el = {
        closest: (sel) => (sel === '[data-umami-event]' ? el : null),
        getAttribute: (name) => (name === 'data-umami-event' ? umamiEvent : null),
      };
      for (const fn of docListeners.get('click') ?? []) fn({ target: el });
    };

    // Without cw_ad_click cookie, clicking sends nothing.
    click('cta-book-demo');
    click('cta-copy-install-prompt');
    expect(fetchCalls.length).toBe(0);

    // With cw_ad_click cookie, each conversion event posts once per session.
    currentCookie = 'cw_ad_click=gclid:CjwKCAiA_test_click';
    click('cta-book-demo');
    click('cta-book-demo');
    click('cta-copy-install-prompt');
    click('cta-signup'); // unrelated event should not post
    expect(fetchCalls.length).toBe(2);
    expect(fetchCalls[0].url).toBe('/_analytics/ad-conversion');
    expect(JSON.parse(fetchCalls[0].init.body)).toEqual({ event: 'book_demo' });
    expect(JSON.parse(fetchCalls[1].init.body)).toEqual({ event: 'copy_install_prompt' });
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
    globalThis.location = prevLocation;
    globalThis.fetch = prevFetch;
    globalThis.sessionStorage = prevSessionStorage;
  }
});
