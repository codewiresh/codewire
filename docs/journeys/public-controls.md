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
| Inspect the `/clusters` capabilities (`#story`) and Managed Kubernetes Cluster estimator (`#managed-cluster`) | Hero (`#top`) renders the frameless isometric cluster canvas (`#clusterIso`), `#story` renders the 4 capability cards in a 2×2 desktop grid stacking cleanly on phones, `#hardware` renders the scroll-driven AMD EPYC metal reveal, `#managed-cluster` defaults to 5 nodes (`$7,000 / month` on `Your nodes (On-prem)`, `$19,000 / month` on `Codewire Metal`) and updates cleanly across presets (`5`, `10`, `25`, `50`, `100` nodes), and the closing footer aligns with the CTA grid edges with zero horizontal overflow and zero contrast findings in light and dark themes | Local Rust SSR (`codewire-dashboard-web`, 1,029/1,029 tests) and Chromium design-contract fixture checks (`home.html`, `pricing.html`, `pricing-unavailable.html`, `clusters.html`, 22/22 desktop + mobile) passed on 2026-12-19; Dev and Production not yet observed |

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
