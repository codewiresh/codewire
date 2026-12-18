# Codewire design system

This directory is the framework-neutral, source-owned visual contract for the
server-rendered web application. Production CSS, JavaScript, vectors, and fonts
are compiled into the Rust binary without a package build or browser download.

## Layers

- `styles.css` owns Kernel Dark tokens, reset, shell, navigation, buttons,
  cards, and form primitives.
- `components.css` owns reusable layout, table, dialog, loading, empty, and
  status primitives. Product lanes extend these components instead of adding a
  framework-specific component library.
- `routes/*.css` owns styles that are meaningful to only one route family.
  Full-page templates opt into a route sheet explicitly; fragments rely on the
  sheet already loaded by their containing page.
- `assets/logo.svg` and `assets/icons.svg` are reviewed local vectors. The icon
  sprite is referenced with same-origin `<use>` elements and never from a CDN.
- `dashboard.js`, route scripts, and HTMX are narrowly scoped progressive-
  enhancement adapters. No-JavaScript forms and links remain the functional
  baseline.
- `reference/source/` preserves the editable HTML authoring handoff. These
  files are visual source material, not production templates. Their local
  `runtime.js` accepts authoring-host React, ReactDOM, and optional Babel only
  through explicit same-origin `window.__resources` entries; it never falls
  back to a package CDN.
- `reference/fixtures/` exercises production CSS and components without a
  running backend. Use these pages for token, component, and state review
  before translating a change into the Askama templates.

Run `make design-system`, then open
`http://127.0.0.1:4174/reference/fixtures/`. The static server binds only to
loopback, maps the production font asset URLs to their checked-in font
files, and does not modify generated or production assets. Open files beneath
`reference/source/` in the design authoring host when editing the original
handoff; use the fixtures for the repository-owned, fully offline preview.

`make design-check` runs the fixture browser specs against these pages at desktop
and mobile widths, with the pinned Chromium. The `web` verification gate runs the
same check.

## Conventions

Use the `cw-` prefix for public classes and the documented custom properties
for color, spacing, radius, content width, and overlay shadow. Prefer semantic
HTML and native controls; a class supplies presentation, not application state.
State exposed to CSS uses `aria-*` or `data-*` attributes.

Keep section and group headings in normal case rather than uppercase; secondary
group headings use `--fg-secondary`, `--text-secondary`, and `--weight-semibold`.
Avoid gratuitous boxes-in-boxes: place card grids and lists directly on the page
canvas rather than wrapping them in an extra container box, and render bare
icons inside cards and rows rather than putting bordered icon tiles inside
bordered cards.

Text action buttons use the pill radius in both the dashboard and the public
site. The public site's segmented controls use a pill track with a small inset
and fully rounded selection buttons. The selected segment is identified by
`aria-pressed`, with the inverse foreground and background colors; rounding
does not change selection or keyboard behavior. Standalone icon controls retain
their existing presentation. The public-site scale owns its radius and segment
inset tokens in `routes/public.css`.

The review and verification steps are in
[`docs/journeys/public-controls.md`](../../docs/journeys/public-controls.md).

`python3 scripts/checks/repo_checks.py design-tokens` enforces these
conventions in Policy, locally and in CI. Literal font sizes, line heights,
colors, radii, shadows, and spacing live only in the `:root` token block of
`styles.css` (and of `routes/public.css`, which resolves against its own
tokens); route sheets and fixtures reference `var(--token)` without fallbacks.
The guard also rejects `!important`, removed focus outlines, route-level
overrides of core primitives, undefined tokens and `cw-` classes, native
controls without their primitive class, inline styles, and core primitives
missing from `reference/fixtures/components.html`. There is no baseline of
exceptions: every violation fails. `--self-test` proves each rule on in-memory
fixtures.

Route modules keep public page URLs clean. Mutations live under `_actions`,
partial HTML under `_fragments`, and event streams under `_events`. Route-local
JavaScript and CSS must be registered as immutable same-origin assets by the
Rust adapter. Do not add inline scripts, eval-dependent HTMX features, dynamic
package runners, package-CDN references, or install-time generation.

The homepage template and `reference/fixtures/home.html`
share `routes/public.css` and `public.js`. Fonts are vendored under
`crates/codewire-dashboard-web/assets/fonts/` and recorded in `.supplychain/vendor-artifacts.json`. The Rust
asset tests verify homepage parity after resolving fixture asset paths.
Sign-in, sign-up and the other account pages sit on plain black
(`--bg-auth`). The auth template and `reference/fixtures/login.html`,
`reference/fixtures/login-preview.html` and `reference/fixtures/signup.html`
share `routes/auth.css`. `login-preview.html` is the same sign-in reached from
the private-preview redirect: only its title and one fixed context line differ.

## Homepage opening

The opening headline reads “Personal computers for AI agents and their
humans.” Its line breaks after “for” and after “and” hold at phone and
desktop widths. The subhead follows one
subhead em below. The install prompt verifies the CLI, then lets the reader
choose a local or hosted sandbox. The homepage labels hosted signup “Request
cloud access”. The acceptance journey is `docs/journeys/agent-quickstart.md`.

## Pricing plans

The pricing page's plans sit in the bento shell (`#plans`). Local sandboxes,
free forever, spans the row: its title, copy, install command and agent prompt
on the left, its feature list on the right. The four cloud plans (Pay as you
go, Pro, Max, Ultra) sit in a two-column grid below it, followed immediately by
the interactive Sandbox price calculator (`#estimate`) so per-second and
monthly sandbox rates sit directly beside the cloud allowances. Below the
calculator, the Custom wide card links to `/clusters` for dedicated Managed
Kubernetes clusters (5–100 nodes, BYOC/on-prem or Codewire bare metal) and
covers 100+ node fleets, dedicated hosted cloud CPUs, and custom SLAs, followed
by the full plan comparison table (`#compare`) and FAQ (`#questions`). At 64rem
/ 900 pixels and below, two-column bands stack cleanly with zero horizontal
overflow.

## Clusters and bare metal

The public `/clusters` page tells a three-part story in the site's bento system:

1. **Opening hero (`#top`).** A light/dark theme-aware two-bento row pairs
   “Own your sandbox infrastructure. Operated by us.” and primary/secondary
   CTAs (“Book a demo” and “Estimate pricing”) on the left with an interactive
   isometric cluster architecture canvas (`#clusterIso`) on the right showing
   dedicated nodes, KVM + Kubernetes, the managed control plane (credential
   proxy and egress policy), and isolated microVMs.
2. **Story and capabilities (`#story`).** A lead bento tile (“Full control
   without building a virtualization team.”) sits above four obsidian
   capability cards covering KVM microVMs, host-side credentials and egress
   allowlists, 100 ms bursts to indefinite workspaces, and native SDKs / CLI /
   ComputeSDK plus engineering-assisted migration from E2B or Daytona.
3. **Codewire Metal hardware reveal (`#hardware`) and estimator
   (`#managed-cluster`).** A two-bento obsidian hardware band pairs “Dedicated
   AMD EPYC™ metal.” copy on the left with a scroll-driven Blender Cycles
   processor-to-1U-sled reveal on the right (`compact.mp4` on small screens and
   `dolly.mp4` on wider screens with HTTP byte-range support; `processor.webp`
   as poster and `prefers-reduced-motion` / no-JS fallback). Public copy never
   claims a specific chassis manufacturer model and distinguishes physical
   servers from isolated KVM environments. Immediately below, `#managed-cluster`
   defaults to 5 nodes and toggles between `Your nodes (On-prem)` (`$4,000/mo`
   control plane + `$600/node` for 1–10 + `$400/node` for 11–100) and
   `Codewire Metal` (`$4,000/mo` control plane + `$3,000/node` for 1–10 +
   `$2,600/node` for 11–100).

## Demo booking

Public pages (`/`, `/pricing`, `/clusters`, `/privacy`, `/terms` and signed-out
`/updates`) expose “Book a demo” in the header navigation and mobile drawer;
`/` pairs it with “Talk to engineering” (`mailto:hello@codewire.sh`) in the
Production & Custom Infrastructure section (`#infrastructure`); `/clusters`
places it in the opening hero (`#top`), beside “Talk to engineering” in
`#managed-cluster`, and in the closing CTA; `/pricing` pairs it with “Email us”
in the Custom card; and `/` and `/pricing` pair it as an outlined secondary
action beside “Get started” in the closing CTA.
Every trigger is a normal link to `https://cal.com/noel-jackson-m0boi4/codewire-demo`
so modified clicks and no-JavaScript browsers still reach the booking page.

`demo-modal.js` intercepts plain clicks to open the shared native `<dialog>`
(`crates/codewire-dashboard-web/templates/demo-dialog.html`) hosting Cal.com's
embed iframe (`scrolling="no"`, with `.cw-demo-body` owning vertical overflow).
Public pages keep `script-src 'self'` and `style-src 'self'`, extending only
`frame-src` to `https://app.cal.com https://cal.com` in
`crates/codewire-dashboard-web/src/response.rs`. After `window.load`, the
script preloads the embed during browser idle time (skipping `saveData`) inside
the closed, `inert`, hidden dialog at its final width so `showModal()` opens it
without reloading the iframe, forwards `ui.color-scheme` and theme changes, and
tracks `__dimensionChanged` for height. `privacy.html` lists Cal.com in the
processor table. The acceptance journey is `docs/journeys/book-demo.md`.

## Compatible tools

The homepage's “Compatible with your tools” section links to the existing Rex
and Orca plugin guides, running an agent in a persistent session, and the
upstream pi-durable runtime. Four frosted cards share the public grid,
registration marks and pill actions, with equal heights within each row.
The agent card shows the supported tools' marks at the same size as the other
cards, rotates while visible, and supports manual selection and pause.
Reduced motion keeps it still. Rex and Orca documentation uses the same artwork.
The acceptance journey is `docs/journeys/tool-compatibility.md`.

## Safety panels

The homepage's Safety section, "Choose what your agent can access.",
follows the Speed section and comes before Live previews. Two frosted panels share one row grid, so they are the
same height side by side, and stack at 900 pixels and below. All values shown
are made up.

- **Credential proxy.** Example requests stream from the agent inside the VM,
  across the VM boundary, to the destination. Each request is drawn twice, one
  copy clipped above the boundary and one below it, so its `Authorization`
  value changes from a stand-in to the API key exactly on the line.
- **Network egress control.** Four steps run twice: a destination the example
  policy allows, then one it refuses at the check, in the words
  `cw policy check` prints. Each step is one sentence over its wire; the last
  wire carries the response back from the destination through the proxy's
  lane to the agent. One band steps down the rows and the steps not yet
  reached stay dim. Allowed is green and refused is red (`--ok` and `--no`,
  the code samples' green and red). The refused run stops at the check.
- The example agent's mark changes every three seconds in both panels, and a
  button steps it by hand. The marks are the ones in the get-started box.
- The panels draw only while they are on screen. With reduced motion they
  hold one picture: three requests at rest and the allowed run finished.
  Without JavaScript the same markup is a still picture: one request before
  and after the boundary, and the four steps as a list.
- The copy follows the documentation: a local VM enforces its network policy,
  a hosted sandbox reports its enforcement status in `cw info`, and keeping a key
  outside the VM is a different guarantee from egress control.

`public.js` reads the section's markup; `cargo test -p codewire-dashboard-web`
pins what it reads. The acceptance journey is
`docs/journeys/homepage-safety.md`.

## Speed panels

The homepage's Speed section, "Start in seconds. Sleep and fork live.",
follows the Sessions section, "Size each sandbox for the task.", and comes
before Safety. Three frosted panels share one row grid, so they
are the same height side by side, and stack at 1023 pixels and below. The
figures are measured values, named in each caption, not illustrations of a
target.

- **Instant startup.** One display-size number and three warm starts under
  it, left to right, each a segment of a bar with its time and name: a
  paused 2 GiB VM unpaused in 1.4 ms, a live TCP connection woken by its
  first packet in 5.6 ms, and the first heartbeat 13.5 ms after waking with
  its RAM paged out to swap. The bar under the number fills at one pace from its left end
  to its right, one segment after another as if it were one line, about
  0.8 seconds a segment; the segment being filled is in the signal colour,
  filled ones are ink, and a stage not reached stays dim. The clock counts
  each stage's time as its segment fills, 0.0 to 1.4, 1.4 to 5.6, 5.6 to
  13.5, in the signal colour and labelled "Slow motion". It holds on
  13.5 ms, labelled "Warm start · awake from swap", with the bar full, for
  about 2.6 seconds, then starts over from an empty bar. The caption names
  all three numbers. The times are the
  medians of the suspend and hibernate measurements at the hypervisor on a
  loaded Linux host.
- **Suspend and resume.** Three traces, CPU, memory and disk, on one time
  axis, revealed left to right over nine seconds. The VM runs, is suspended
  (CPU to idle, memory held in RAM, the span shaded), resumes, is hibernated
  (memory moves from RAM to disk) and starts again. The events are named
  above the plot on their own ticks and light up as the edge passes them;
  the suspend and resume times are the ones observed in the local VM sleep
  journey.
- **Live forks.** One line that keeps going, a checkpoint mark, and three
  lines that branch from it, each ending in a live mark, revealed over five
  seconds.
- The panels run only while they are on screen. With reduced motion, and
  without JavaScript, every panel is a still picture of its finished state,
  which the markup holds: the clock at 1.4 ms, every row done, both drawings
  complete.
- Each caption says where its figure was measured; the section makes no
  claim about hosted create times.

## Live previews

The homepage's Live previews section, "Give your app a preview URL.",
follows the Safety section: one line of copy, then, six columns each, a
frosted figure on the left and a padded terminal box on the right. The figure
is a browser window at the preview URL: a tab bar with the window's dots and
one tab, a toolbar with back and forward arrows and the address with its
lock, and the page, which is the quickstart's example app as the docs
describe it, a nav with "How it works", the heading "Hello from Codewire."
and a counter button, with a placeholder paragraph between them. The
terminal shows the three commands that got there and what they print:
`cw create` with the example repository, `cw run --detach` starting the dev
server, `cw ports` publishing port 3000 and printing the URL. A command
longer than the box is cut off at its edge; nothing scrolls. It is a still picture: nothing
moves and the script reads nothing in it. The figure and the terminal stack
at 900 pixels and below.

The values shown are made up; the URL shape is the documented one
(`https://{label}-{sandbox}-{organization}.cwpreview.sh`) and the commands
and their output follow the quickstart and the preview environments guide.

`public.js` reads the Speed section's markup; `cargo test -p codewire-dashboard-web`
pins what it reads and that the previews section needs none. The acceptance journey is
`docs/journeys/homepage-speed-previews.md`.

## Production and custom infrastructure

The homepage's Production & Custom Infrastructure section (`#infrastructure`)
sits between the Core capabilities grid (`#open`) and the closing CTA (`#end`).
An obsidian lead tile pairs the headline (“From dedicated CPUs and 25 Gbps
cloud to managed on-premises clusters.”) and workload-lifespan copy with primary
“Book a demo” and secondary “Talk to engineering” (`mailto:hello@codewire.sh`)
pill links. Below it, a four-item list of obsidian spec tiles covers workload
lifespan (100 ms bursts to
indefinite runtimes with no lifetime cap), dedicated cloud CPUs, up to 25 Gbps
throughput, and managed on-premises clusters. The four tiles sit in one row on desktop, a 2×2
grid at 64 rem and below, and a single column at 560 pixels and below. The
acceptance journeys are `docs/journeys/public-controls.md` and
`docs/journeys/book-demo.md`.

## The wire through the story

The rope behind the homepage takes one pose per section marked `data-st`, and
turns from one pose to the next over the last part of each section. It lies
along the hero, tilts at Sessions, and from there turns a step steeper at
Speed, Safety, Live previews and Your tools, so that it stands upright exactly
at Local + cloud. A section between two keyframes would hold the earlier pose
for its whole height, so every section from Sessions to Local + cloud is a
keyframe. The poses are the `ST` table in `public.js`.
