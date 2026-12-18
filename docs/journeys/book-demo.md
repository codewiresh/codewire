# Public-site demo booking

Spec: `packages/codewire-design/README.md`, "Demo booking". Public marketing
pages offer a "Book a demo" action in the header navigation (and mobile menu),
beside "Talk to engineering" in the Production & Custom Infrastructure section
(`#infrastructure`) on `/`, in the hero (`#top`), Managed Kubernetes Cluster
section (`#managed-cluster`), and closing CTA on `/clusters`, beside "Email us"
on the Pricing page's Custom card, and beside "Get started" in the closing CTA
on `/` and `/pricing`. Clicking a trigger opens Cal.com's
embed in a chromeless native `<dialog>` backed by first-party `demo-modal.js`
and `frame-src https://app.cal.com https://cal.com` on public pages only,
without adding third-party scripts or relaxing `script-src`/`style-src`.

## demo-01: open, preload and theme the booking modal

- **Entry points:** header navigation and mobile `#menu` on `/`, `/pricing`,
  `/clusters`, `/privacy`, `/terms` and signed-out `/updates`; Production &
  Custom Infrastructure (`#infrastructure`) on `/`; hero (`#top`), Managed
  Kubernetes Cluster (`#managed-cluster`), and closing CTA on `/clusters`;
  Custom card on `/pricing`; closing CTA on `/` and `/pricing`.
- **States to exercise:** idle preload after `window.load` and instant open;
  fast click before preload completes; close via `×`, `Escape` and backdrop
  click, then reopen; light and dark themes (including toggling theme while
  preloaded or open); narrow/mobile viewport where vertical scrolling happens
  in `.cw-demo-body`; modified click (`Ctrl`/`Cmd`+click) or JavaScript
  disabled falling back to `https://cal.com/noel-jackson-m0boi4/codewire-demo`.
- **Driving it:** run `cargo build -p codewire-dashboard-web --bin codewire-dashboard-web`
  and serve `crates/codewire-dashboard-web` locally (or open the delivered Dev
  or Production public site). Visit `/`, `/pricing` and `/privacy`, wait a
  moment after page load, and click **Book a demo** in each placement in both
  light and dark themes. Inspect the `Content-Security-Policy` response header
  on `/` and on an authenticated dashboard page.
- **Proof:**
  - The Cal.com calendar opens cleanly in the native `<dialog>` with no white
    background slab, no internal iframe scrollbars flashing during open, and
    matching light/dark chrome.
  - Waiting a couple seconds after load lets the dialog appear immediately on
    click without reloading the iframe.
  - On `/`, `#infrastructure` shows both **Book a demo** and **Talk to
    engineering** (`mailto:hello@codewire.sh`); on `/pricing`, Custom shows both
    **Book a demo** and **Email us**; and the closing CTA on `/` and `/pricing`
    shows both **Get started** and **Book a demo**.
  - `/privacy` lists `Cal.com` in the processor table (7 rows).
  - Public responses carry `script-src 'self'; style-src 'self'; frame-src https://app.cal.com https://cal.com`,
    while authenticated dashboard responses omit `cal.com`.
- **Gotchas:** Cal.com's `/embed` route renders hidden until the parent answers
  `__iframeReady` with `parentKnowsIframeReady` and `ui`; Chromium paints an
  opaque white canvas behind a transparent cross-origin iframe unless
  `ui.color-scheme` matches the host theme; design-fixture CI runs in a
  loopback-only network namespace (`scripts/ci/verify/run-design-fixtures.sh`),
  so automated fixture specs verify layout, contrast, overflow, keyboard focus
  and privacy table count rather than live Cal.com responses.
- **Observed:**
  - Local Rust SSR preview (`http://127.0.0.1:5173/`, branch `feat/book-demo-button-design`,
    2026-12-04): owner walked **Book a demo** modal open/close, scrollbar-free
    animation, idle preload instant open, and live visual review; headless
    Chromium verified preload-to-`showModal()` reuse with zero iframe reload,
    identical `1100×620` frame dimensions and zero horizontal overflow against
    `packages/codewire-design/routes/public.css` and
    `packages/codewire-design/demo-modal.js`.
  - Dev: not yet observed.
  - Production: not yet observed.
