# Public-site buttons and segmented controls

The public site shares the dashboard's pill treatment for text action buttons.
Independent/Mesh, isolation and pricing selections have a rounded
track and rounded selected segment. The public-site styles and design fixtures
share the same implementation.

## Acceptance journey

Run the design fixture server with `make design-system` and open the homepage
and pricing fixtures at desktop and mobile widths, in light and dark themes.

| Step | Expected behavior | Observation |
| --- | --- | --- |
| Inspect the navigation and closing Request cloud access links on the homepage | Both have fully rounded ends; labels, focus outlines and links remain usable | Local Chromium review and fixture focus/contrast checks passed at desktop/mobile widths in both themes, 2026-11-17 |
| Switch Independent to Mesh and back | The track and both selections have fully rounded ends; the selected fill is inset from the track; one `aria-pressed` value is true, and the diagram caption follows it | Observed in the local Rust application at both widths and themes, 2026-11-17 |
| Change the isolation selection | It uses the same rounded track and selection treatment without hiding its focus outline | Hypervisor/Confidential selection switched in the local application; fixture focus checks passed, 2026-11-17 |
| Change pricing sizes and billing periods | The selected pills remain clear; all presets fit on mobile; the displayed cost changes with the selection | Observed 8 vCPU preset and month selection updating the cost at 390px in the local application; both-width/theme fixture checks passed, 2026-11-17 |
| Tab through action buttons and segmented controls | Focus remains visible, Enter or Space activates buttons, and selection remains readable in both themes | Existing fixture keyboard-focus walk passed at both widths and themes, 2026-11-17. Enter/Space activation was not separately exercised |
| Inspect the Production & Custom Infrastructure section (`#infrastructure`) on the homepage | Lead tile renders headline, workload-lifespan copy, and rounded **Book a demo** + **Talk to engineering** pill links above four equal-height spec cards (4-across at 1440px, 2×2 at ≤64rem, 1-column at ≤560px) with zero horizontal overflow and readable contrast/focus in light and dark themes | Local Rust SSR (`codewire-dashboard-web`, `en`/`ja`/`zh-CN`) and Chromium fixture checks passed at 1440px and 390px in light and dark themes (resting, hovered, and open-menu states), 2026-12-12; Dev and Production not yet observed |
| Inspect the `/clusters` page and adjust the Managed Kubernetes Cluster estimator (`#managed-cluster`) | Hero (`#top`) renders the theme-aware isometric cluster canvas (`#clusterIso`), `#story` renders the 4 capability cards, `#hardware` renders the scroll-driven AMD EPYC metal reveal with 12px bento spacing, and `#managed-cluster` defaults to 5 nodes (`$7,000 / month` on `Your nodes (On-prem)`, `$19,000 / month` on `Codewire Metal`) and updates cleanly across presets (`5`, `10`, `25`, `50`, `100` nodes), slider values, light/dark themes, and desktop/mobile widths with zero horizontal overflow | Local Rust SSR (`codewire-dashboard-web`, live tailnet preview, 942/942 lib + fixture parity tests) and Chromium renders verified at 1440px and 390px in light and dark themes on 2026-12-18; Dev and Production not yet observed |

The dashboard's existing pill buttons are unchanged. The homepage's column grid,
registration marks and frosted surfaces remain unchanged.

Small command-copy buttons in the docs use `--icon-size-sm` for both the copy
and confirmation glyphs, retaining their existing hit area. Verify that the
smaller glyph is readable before and after copying a quickstart command.

The pricing page's install and prompt copy controls use the same direct-copy
fallback as the homepage. They confirm copying on the control itself and
remain retryable after a failure, without selecting text for a manual copy.

## Local review evidence

On 2026-12-04, the design-contract checks (`ssr-dashboard.design-system.ssr.ts`
and `ssr-dashboard.legal-pages.ssr.ts`) for `home.html`, `pricing.html`,
`privacy.html`, `terms.html`, and `updates.html` passed in Chromium at desktop
and mobile widths across light and dark themes (17 tests). They checked scale,
contrast, horizontal overflow, and visible keyboard focus in both themes.
Interactive controls on the bento homepage (floating navigation, mobile menu,
live hero terminal, Local/Cloud switcher, Workbench CLI/preview/fork/SDK tabs
including Rust, Independent/Mesh toggle, Hypervisor/Confidential toggle, and
theme cycling) were also verified locally in Chromium with zero console errors.
The `design-tokens` and `design-dom-sinks` repo checks passed. Dev and
Production delivery remain unobserved.
