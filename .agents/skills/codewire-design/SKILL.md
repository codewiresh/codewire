---
name: codewire-design
description: Codewire dashboard design and frontend patterns, with the proof each needs. Use for any change to dashboard UI, Askama templates in crates/codewire-dashboard-web/templates, design fixtures or CSS in packages/codewire-design, or the browser scripts there, including layout, alignment, loading, failure and retry states, status pills and action labels. Do not use for backend-only, CLI or infrastructure work.
---

# Codewire Design

This skill is the one home of the dashboard rules; `AGENTS.md` keeps only the
UI iteration checkpoint, which gates landing. Do not restate these elsewhere.

- Never inject disposable diagnostic JavaScript, inline browser probes,
  temporary data attributes, console logging, forced scrolling or similar
  instrumentation into tracked product templates or editable design fixtures,
  even to remove it before handoff. Diagnose from external browser or
  repository-owned test tooling; if that is unavailable, use static evidence
  and existing checks or report the verification gap. Tracked JavaScript
  implements intentional product behaviour or a durable repository-owned test.
- Use native semantic HTML throughout the product and editable design
  fixtures. Landmarks, headings, sections, navigation, lists, tables, forms,
  labels, links and buttons describe their actual purpose; a `div` or `span`
  only when no native element conveys meaning and the element is strictly for
  layout or text styling. Links navigate; buttons perform actions. Navigation
  collections and repeated rows use lists. Every section has a real heading or
  an accessible name, every form control has a label, and table headers declare
  their scope. Prefer native semantics over recreating them with ARIA.
- A container owns its outside gutter. Repeated controls own one shared inside
  padding through a reusable row primitive. Align related content with that
  common inset, never per-element margins, negative offsets, transparent border
  compensation or independent wrappers.
- Never wrap icons in decorative boxes, tiles, or bordered squares on list rows,
  settings items, or headers, and never nest boxes inside boxes. Icons sit bare
  on the surface; only an interactive icon button/tab or an intrinsically
  tiled brand mark carries its own bounds.
- Buttons and segmented controls are flat. Never add top-edge inset highlights,
  bevels, or directional box-shadows that create a double-border effect; if a
  control has a border, it is a single uniform border on all sides.
- Keep production templates and editable `packages/codewire-design` fixtures
  on the same tokens, components and route CSS. A fidelity change is incomplete
  when only the fixture or only the production template changes.
- Never style headers, section labels, menu headings or table headers in all
  caps (`text-transform: uppercase`). Use natural sentence case throughout the
  dashboard and settings modal.
- Reduce boxes-in-boxes: render sections and repeated rows flat on `--bg-base`
  with `.cw-section`, `.cw-row-list`, hairline `--border-subtle` dividers and
  `.cw-table-shell--plain`, rather than wrapping groups in extra bordered cards.
  Inside the Settings modal, render sub-flows as secondary screens with
  `.cw-back-link` instead of stacking a modal `<dialog>` on top of the modal.
- Keep secondary, cosmetic, or optional controls (such as Desktop wallpaper,
  cache scope, or advanced runtime options) inside `More settings` or the
  relevant drill-down screen, never as top-level cards on primary creation
  modals (`Create Machine`, etc.).
- Inspect a rendered screenshot of any primary modal or settings screen
  touched by a UI change before opening the PR to verify visual hierarchy and
  prevent layout clutter.
- Keep user-visible copy updated across every supported language (`en`, `ja`,
  `zh-CN`) in the same commit. Never add or change user-facing copy in English
  only (section 11).
- During active iteration use `make kind-watch` against the retained local
  cluster; use `make design-system` only for fixture-only work. Image rebuilds
  need no separate approval. Run `scripts/dev/preflight.sh --explain` before
  the landing gate; if a UI-only change is unclassified or selects integration,
  Kind or full verification only because classification is missing, repair the
  classifier or split the unrelated change. Stop the Kind-backed dashboard
  watcher before Kind verification so its exit handler releases the forwards.
  Reuse existing visual coverage and add only the smallest behavioural or
  accessibility assertion that protects a real regression.

## Where things live

- Tokens: the `:root` block of `packages/codewire-design/styles.css`.
  Primitives: `styles.css` and `components.css`, each shown in
  `packages/codewire-design/reference/fixtures/components.html`.
- Route CSS: `packages/codewire-design/routes/*.css`, served to production by
  `crates/codewire-dashboard-web/src/assets.rs` and linked by the fixtures.
- Markup: `crates/codewire-dashboard-web/templates/` (production) and
  `packages/codewire-design/reference/fixtures/` (editable fixtures).
- Behaviour: `packages/codewire-design/*.js`, loaded by both.
- Translations: `crates/codewire-dashboard-web/locales/{en,ja,zh-CN}.toml`
  (SSR catalog) and locale-keyed tables reading `document.documentElement.lang`
  in `packages/codewire-design/*.js` (client-only strings).

## 1. Centre trailing actions on the control line

- A row of fields with a trailing action (remove ×, menu, inline button) is a
  `.cw-field-row` (`components.css`). Every `.cw-field` in it spans two lines
  with `grid-template-rows: subgrid`: labels share the first line, controls the
  second. The `.cw-button` or `.cw-icon-button` action sits on the second line
  in the last column, `align-self: center`. A `.cw-field-error` takes a third
  line, so an error or a wrapped label never moves a control off the line.
- Markup adds the route class beside the primitive, for example
  `class="cw-field-row cw-app-port-row"`. Route CSS sets only the columns and
  the narrow layout: see `.cw-repository-row`, `.cw-app-port-row` and
  `.cw-port-form` in `routes/environments.css`.
- Never align with margins, negative offsets, transforms, transparent borders
  or pixel nudges. Never centre an action across the label stack, and never rely
  on `align-items: end` with equal heights; both break when a label wraps or an
  error appears.
- At `max-width: 48rem`, keep the action beside the first control
  (`grid-template-columns: minmax(0, 1fr) auto`, other fields
  `grid-column: 1 / -1`) or move it after the fields on purpose
  (`grid-row: auto`, as `.cw-port-form` does for Add port). No overlap and no
  horizontal scroll.
- Prove it with a spec that compares the action's centre with each control's
  centre (within 1 px) at 1440 and 390, including an error state:
  `expectActionOnControlLine` in
  `apps/dashboard/e2e/ssr-dashboard.repository-picker.ssr.ts`. Run it against
  the previous CSS once and see it fail before trusting it.

### Text inside single-line controls

- Single-line controls carry no leading. `line-height: var(--leading-none)` is
  set on `.cw-button`, `.cw-icon-button`, `.cw-badge`, `.cw-status--pill`,
  `.cw-toggle-chip > span`, `.cw-field-help-trigger` and
  `.cw-github-repository-action`.
- Size them with `min-height` and padding, never with the line box. A pill's
  `min-height` is one UI line plus its border.
- Centre the capitals, not a line box. Where
  `text-box: trim-both cap alphabetic` is supported (the block at the end of
  `styles.css`):
  - a text-only `.cw-button`, `.cw-badge` or chip becomes a one-line block,
    centred with `align-content: center`;
  - a `<span>` label inside a `.cw-button` is trimmed.
- The trim cannot reach a bare text node beside an icon. A `.cw-button` (a
  `button`, link or `summary`) that holds an icon, a spinner, a `.cw-sr-only`
  name or any other element keeps its visible label in a plain `<span>`:
  `<a class="cw-button" href="new/"><svg class="cw-icon" aria-hidden="true">…</svg><span>Create Sandbox</span></a>`
  and `<button class="cw-button"><span>Reconnect</span><span class="cw-sr-only"> Work Codex</span></button>`.
  The accessible name does not change. A text-only button needs no span.
- Guards: the `markup` rule of
  `python3 scripts/checks/repo_checks.py design-tokens` rejects a bare label
  beside an element in templates and fixtures, and the per-fixture spec in
  `apps/dashboard/e2e/ssr-dashboard.design-system.ssr.ts` rejects it in the
  rendered fixtures, including hidden dialogs and `<template>` content.
- Prove centring with `capitalsOffset` in the same spec: it measures the
  capitals' centre against the control's padding box and must be within
  0.75 px at 1440 and 390. "buttons with an icon centre their label's
  capitals" covers Create Sandbox, Add custom Git URL, Reconnect and Back.

### Optical horizontal padding in pills (`× π / 2`)

- Full-pill controls (`.cw-button`, `.cw-terminal-tab-item`, sidebar Sandbox
  headers, `.cw-context-nav` links) differentiate icon edges from text edges
  using `--pill-text-ratio: calc(pi / 2)` in `styles.css`:
  - **Icon-leading or icon-trailing edge:** symmetric `(H − icon) / 2` so top,
    bottom and horizontal clearance around the icon are equal (e.g. `8px` on a
    `32px` pill with a `16px` icon, `10px` on a `36px` button, `7px` on a
    `30px` small button).
  - **Text-leading or text-trailing edge:** `((H − icon) / 2) × π / 2` so text
    clears the semicircular end-cap optically (`12.57px` on `32px` pills via
    `--pill-text-pad-x`, `15.71px` on `36px` buttons, `11px` on `30px` small
    buttons, `25.13px` on `48px` large buttons).
- `.cw-button` enforces this automatically for every button via
  `:where(:has(> .cw-icon:first-child):has(> :not(.cw-icon, .cw-sr-only)))` and
  `:where(:has(> .cw-icon:last-child):has(> :not(.cw-icon, .cw-sr-only)))`;
  text-only `.cw-terminal-tab:not(:has(> .cw-icon))` and
  `.cw-rail-sandbox-head > .cw-rail-row` use `--pill-text-pad-x`.
- Prove it in `ssr-dashboard.design-system.ssr.ts` (`pill buttons keep symmetric
  icon edges and pi/2 optical text edges`) and
  `ssr-dashboard.sandbox-rail.ssr.ts` (Sandbox headers and text-only tabs).

## 2. Anchor lines

Owner, 2026-11-10: "there should be a grid, gutters, standard spacing that
just works for this. that is methodical. left and right both have these
anchoring vertical". On the Sandbox page: "just make sure that the plus sign
and the arrow … and the banners are all left aligned on the same line …
simple." Don't over-tune: no optical offsets for text.

- **The sidebar** (`routes/dashboard.css`) is a grid: a leading mark column,
  the text and a trailing mark column. The centre of each mark column is an
  anchor line, `gutter + row padding + mark / 2` from the edge.
  - Marks centre on it: the logo's c, the badges, the create plus, the sort
    icon, the rail's dots, the footer icons, and on the right the chevrons,
    the collapse and view-all icons and the region labels.
  - A row with no mark starts on the left line.
  - The phone's drawer is the same sidebar.
- **A page column** has one left line, its gutter. Boxes such as notices and
  banners start on it. A leading icon button (back, new) starts before it by
  its inset around the icon plus `--icon-glyph-inset`, so the visible glyph
  meets the line: `--cw-workspace-icon-start` in `routes/terminal.css`.
- **Derive every line from tokens.** A row reaches its line through padding
  or the primitive's hook, such as `--nav-link-padding-start`. To move
  everything, change the gutter, never one element.
- **Prove it** with `expectOnAnchorLines`
  (`apps/dashboard/e2e/helpers/anchor-lines.ts`), within 1 px, at 1440 and 390:
  - the sidebar and drawer in `ssr-dashboard.anchor-lines.ssr.ts`;
  - the Sandbox page in `ssr-dashboard.durable-terminal.ssr.ts`.

  A new mark, row or column of chrome adds its check there. Run the check
  against the previous CSS once and see it fail.

## 3. Status and visibility pills

- Use `.cw-badge`: a rounded pill whose text names the state (Private, Public,
  Archived, Unavailable). Colour only reinforces it.
- `data-tone` is `success`, `warning`, `danger` or `info` for statuses, `purple`
  or `orange` for categories, or absent for neutral. GitHub rows use Private
  `purple`, Public neutral, Archived `warning`, Unavailable neutral, grouped in
  `.cw-github-repository-badges`.
- When a pill qualifies a control, keep it inside the control so it is part of
  the accessible name.

## 4. Action labels follow real state

- Derive a label from its source of truth on every change; never keep a second
  flag that can drift. `syncRepositoryActions` in `environments.js` reads the
  form's repository rows (keyed by `repositoryKey`) after input,
  `codewire:form-structure-edited`, each rendered page, search and draft
  restore, and sets "+ Add" or "− Remove".
- Keep one `<button>` per choice whose name starts with the verb: a
  `.cw-sr-only` verb, the name and pills, and an `aria-hidden` visible
  "+ Add"/"− Remove". Do not add `aria-pressed` to a button whose label changes.
- At a limit, disable the actions that would exceed it and say why in visible
  text. Take the limit from the server's constant through the template, as
  `data-repository-limit` does.

## 5. Async regions

- A hidden drawer or dialog must never drop a response silently. Defer the
  request until it is visible (`draftIsOpen`), keep a cancelled request pending,
  and start it again when the container opens (a `MutationObserver` on `hidden`
  and `data-open`, see `resumeRepositories`) or the page returns on `pageshow`
  with `persisted`.
- While loading: `aria-busy="true"` on the region, `.cw-spinner` beside a
  `role="status"` message, `.cw-row-skeleton` rows of `.cw-skeleton` bars while
  nothing is shown, and a "Still loading…" message after about 5 seconds.
- Retry transient failures (no response, timeout, 5xx, 429) twice, after 1 s and
  then 3 s (`transientRetryDelays`), saying "Retrying (n of 2)…". Then show the
  error and a real `<button>` Retry. Show definite failures (a 4xx with a server
  message, an invalid response, reconnect required) at once.
- Keep the existing guards: same-origin endpoints, content type, no `<script>`
  in fragments, sequence numbers with `AbortController`, size and time bounds.
- Animations stop under `prefers-reduced-motion` in `components.css`; add any
  new animation to that block.

## 6. Parity and primitives

- Change a production template and its fixture in the same commit, with the same
  classes, data hooks and route CSS.
- A reusable class goes in `components.css` and is shown in
  `reference/fixtures/components.html`. Use tokens only.
- **Settings cards, list items, and form sections:** `.cw-card` owns only
  border, radius and background (no outer padding). Every direct child of a
  `.cw-card` (except `.cw-card.cw-empty`) must be a padded card region:
  `.cw-card-header`, `.cw-card-content` / `.cw-card-body` (`padding:
  var(--space-5)`), `.cw-list` (whose `.cw-list-row` owns `padding-inline:
  var(--space-5)`), or `.cw-table-shell` / `.cw-table`. Never place a bare
  `<form>` directly inside `.cw-card` without `.cw-card-content` or
  `.cw-card-body`; the `markup` rule (`card-padding`) of
  `python3 scripts/checks/repo_checks.py design-tokens` rejects it.
- An empty state is `.cw-empty`: a title, its copy, at most one action, then
  at most one `.cw-empty-hint` (such as the `cw` command that does the same).
  The space between them comes from the primitives and `--empty-state-gap`,
  never from margins on the page (owner, 2026-11-16, #5112).
- A page header whose title and primary action must stay on one line, with
  the description below, is `.cw-page-header--stacked`: a
  `.cw-page-header-row` holding the title and the action, then the
  description. On a phone the title steps down a size; the action never
  wraps under it (owner, 2026-11-16, #5113). Whether an existing page adopts
  it is the owner's call.
- Both are measured in `ssr-dashboard.design-system.ssr.ts` ("an empty
  state's hint sits one token below its action…") at 1440 and 390.
- A menu holds actions, not forms (#5383). An action that needs a
  confirmation or fields is a `.cw-menu-item` that opens a dialog
  (`data-dialog-open`, `aria-haspopup="dialog"`), as Resize and Delete do in
  the Sandbox page's menu (#4542) and in each Sandboxes row's menu. No
  disclosure, and so no caret, inside a menu. An open menu's panel paints
  above every later row: `.cw-action-cell:has(> .cw-menu[open])` in
  `routes/environments.css`.
- **Menu opening direction:** dropdown and popover menus open **down and to the
  right** by default (`left = trigger.left`, `data-align="start"`,
  `data-placement="bottom"`), and only flip to the left (`left = trigger.right
  - width`, `data-align="end"`) when there is not enough viewport room on the
  right (`spaceRight < width && spaceLeft > spaceRight`), or upward
  (`data-placement="top"`) when there is not enough room below. Prove both
  desktop down-right alignment and narrow/right-edge left-flip in
  `apps/dashboard/e2e/ssr-dashboard.sandbox-rail.ssr.ts`.
- `python3 scripts/checks/repo_checks.py design-tokens --self-test` fails on:
  - literals outside token files;
  - visual overrides of primitives in route CSS;
  - classes used in templates, fixtures or scripts that no stylesheet defines;
  - primitives missing from the gallery.
  Policy: `scripts/checks/contracts/design-token-policy.json`.

Credentials and profiles on screen use the words in `docs/GLOSSARY.md`,
"Words users see: credentials", which
`python3 scripts/checks/repo_checks.py credential-words` checks.

## 7. Semantics

The semantic HTML rule at the top of this skill, in short:

- buttons act and links navigate;
- repeated rows are `ul`/`li`;
- every control has a label and every section a heading or name;
- decorative glyphs are `aria-hidden`;
- a `div` only for layout;
- toggle with the `hidden` attribute (the global `[hidden]` rule wins).

## 8. Verification loop

1. Iterate on fixtures with `make design-system`. List new fixture spec files in
   `apps/dashboard/e2e/helpers/design-fixtures.ts` and in the fixture case of
   `scripts/ci/select/select-verification.sh`.
2. Gate with `scripts/ci/verify/run-design-fixtures.sh`. It runs desktop 1440
   and mobile 390, and fails on any skip.
3. Pin markup the scripts depend on with `cargo test -p codewire-dashboard-web`.
4. Review in the product on the retained Kind cluster: `make kind-status`, then
   `make kind-watch` (http://localhost:4174/, or
   `KIND_WATCH_SOURCE_ROOT=<worktree>`). Walk the empty, loading, failure and
   recovery states. Never recreate the cluster.
5. When visible text, control names or counts change, update
   `apps/dashboard/scripts/dev-ux-walkthrough.ts`, which pins them on Dev.
6. Before landing, run `scripts/dev/preflight.sh --explain`,
   `python3 scripts/checks/repo_checks.py live-state` and `git diff --check`.
7. Diagnose from specs or scratch scripts under the gitignored `.tmp/`. Never
   add probes, logging or temporary attributes to tracked templates or fixtures.

## 9. Live state

Owner, 2026-11-14 (codewire#3013): Server-Sent Events are the default for
live state, and pages don't poll for it. Design: private-docs
`designs/live-updates.md`; build: codewire#4762.

- A page learns that state changed from the shared stream: `live.js` opens
  `/_events/live` once per page. A live region subscribes to its kind and
  re-fetches its own fragment, for example
  `hx-trigger="codewire:live:sandbox from:body"`, and refreshes on
  `codewire:live:resync`. Events carry ids only; the fragment request
  authorizes as usual.
- Never poll for state the server knows: no htmx `every`, no `setInterval`, no
  `setTimeout` loop that fetches. If the stream has no event for your state,
  add the database notification and the event, not a timer.
- A refresh never closes what the user has open (#5383). A region that
  replaces its rows skips its refresh while a `details[open]` or
  `dialog[open]` inside it is open, and the next refresh after it closes
  catches up: `environments.js` does this for `#environment-list`.
- Allowed timers:
  - `live.js`'s own fallback when the stream is busy or unavailable;
  - client-only timers that fetch nothing, such as an elapsed-time display or
    an animation;
  - retries with backoff after a failed request (section 5). A retry is not a
    poll.
- Setup progress keeps its own per-Sandbox stream (`setup-progress.js`); a page
  opens it on `codewire:live:setup`.
- Until the stream lands, a region that must update live waits for it. A poll
  that can't wait goes on the allow-list under its issue.
- **Guard:** `python3 scripts/checks/repo_checks.py live-state` fails on an
  htmx `every` trigger, a `setInterval(`, or a `setTimeout(` that schedules
  the function it is written in, in templates, the dashboard's Rust sources
  and `packages/codewire-design`, unless it is listed in
  `scripts/checks/contracts/live-state-allowlist.json`. A poll's entry names
  its issue and the step that removes it; a client-only timer or a bounded
  self-rescheduling retry says why. The list only shrinks.
- **Review checklist:** this change adds no periodic request; every live
  region subscribes to a `codewire:live:*` event, refreshes on `resync`, and
  still shows the right state after the stream reconnects.

## 10. Keyboard focus

Journey: `docs/journeys/dashboard-keyboard.md`.

- **A drawer is modal.** While a `[data-drawer]` is open, everything outside
  it is `inert`, except native dialogs and popovers that open above it. Tab
  and Shift+Tab stay inside the panel, and its first field takes focus on
  the first frame unless focus is already inside. Escape, the close button
  and the backdrop close it, and focus returns to the control that opened it.
  Opened at page load, there is no opener, so focus goes to the page's
  Create Sandbox trigger (#4531).
- **A control waiting on its own request keeps focus.** While the request
  runs, mark the control `aria-disabled="true"` and have its handler ignore
  presses; never set `disabled` mid-interaction, because a focused control
  that becomes disabled sends focus to `<body>`. Keep `disabled` for a
  control that does not apply at all. `.cw-button`, menu items and terminal
  tab buttons style `aria-disabled` the same as
  `:disabled` (#4533).
- **Prove it** with a held request in a fixture spec: activate the control by
  keyboard, hold its response, and assert that `document.activeElement` is
  still the control while the request runs and after it ends, on success and
  on failure.

## 11. Internationalization and multi-language copy

Every user-visible copy change ships in all supported locales (`en`, `ja`,
`zh-CN`) in the same commit. Updating English without updating Japanese and
Simplified Chinese is incomplete.

- **Use the translation catalogs.** Put user-facing SSR copy in
  `crates/codewire-dashboard-web/locales/en.toml`, `ja.toml`, and `zh-CN.toml`,
  and render it through `i18n.t("key")`, `i18n.t1(...)`, `i18n.t2(...)`, or
  `i18n.fmt(...)`. For client-only dynamic strings in
  `packages/codewire-design/*.js`, look up by `document.documentElement.lang`
  with entries for `en`, `ja`, and `zh-CN` (as `theme.js` and `dashboard.js`
  do). Never hardcode new English-only UI copy in a localized template or JS
  file.
- **Keep translations in sync when editing copy.** Adding a new key fails tests
  if any locale is missing; changing the meaning of an existing `en.toml` key
  must update `ja.toml` and `zh-CN.toml` in the same change so translations
  never go stale.
- **Translate full sentences with placeholders, not fragments.** Use `{name}`
  placeholders (`t1`, `t2`, `fmt`) instead of concatenating phrases around a
  variable, because Japanese and Chinese word order differs from English. Never
  use `|safe` on interpolated translations.
- **Terminology:**
  - **Japanese (`ja`):** Translate product concepts naturally (`サンドボックス`,
    `スナップショット`, `チェックポイント`, `シークレット`, `認証情報`, `組織`,
    `請求`, `メンバー`, `プリセット`, `ホスト`, `メッシュネットワーク`,
    `ネットワークポリシー`, `自動化`). Keep `Codewire` and standard technical
    acronyms/proper nouns (`SSH`, `API`, `CLI`, `SDK`, `URL`, `2FA`, `VM`, `QR`,
    `UTC`, `GitHub`, `Tailscale`, `Claude`, `Codex`, `Antigravity`, `Gemini`).
  - **Simplified Chinese (`zh-CN`):** Use natural Simplified Chinese (`沙箱`,
    `快照`, `检查点`, `密钥`, `凭据`, `组织`, `账单`, `成员`, `预设`, `主机`,
    `网状网络`, `网络策略`, `自动化`), keeping `Codewire` and standard
    technical acronyms/proper nouns.
- **Set `<html lang>` and protect CJK layout.** Every user-facing page sets
  `<html lang="{{ view.i18n.lang() }}">` (or `i18n.lang()` /
  `chrome.i18n.lang()`), never hardcoded `lang="en"`, so the `:lang(ja)` and
  `:lang(zh)` font stacks, CJK line-height tokens (`--leading-ui-cjk`,
  `--leading-body-cjk`), `line-break: strict`, and `text-box: normal` apply
  automatically. Avoid fixed widths that clip CJK or longer labels at 1440px
  and 390px.
- **Guards:** `cargo test -p codewire-dashboard-web --lib i18n::tests` enforces
  100% key parity, non-empty translations, matching `{placeholder}` sets across
  `en.toml`, `ja.toml`, and `zh-CN.toml`, and verifies that every
  `i18n.t*("...")` key used in `templates/*.html` exists in `en.toml`.
- **Review checklist:** every added or edited user-facing string exists and is
  updated in `en.toml`, `ja.toml`, and `zh-CN.toml` (or in all three locales of
  the JS string table); no new user-facing template hardcodes `lang="en"`;
  `i18n::tests` passes.

## 12. Visual craft, restraint and motion

- **Flat hairline lists with zero overhang:** render repeated rows (messages,
  networks, peers, automations, artifacts, settings items) directly on
  `--bg-base` with hairline `--border-subtle` dividers and uniform inside
  horizontal padding rather than wrapping groups in extra bordered cards. Keep
  hover and selected states strictly inside the list's horizontal hairlines
  (subtle fill or an `inset 2px 0 0` bar); never extend a highlighted row past
  its hairlines with negative horizontal margins.
- **Lists inside modals and dialogs:** separate items with internal dividers
  only (`row + row`). Omit outer top and bottom borders and omit redundant top
  padding on the first row and bottom padding on the last row, because the
  dialog header divider and body padding already frame the list.
- **Single close affordance on read-only dialogs:** an informational modal uses
  its top-right `×` icon button (plus `Escape` and backdrop dismiss). Never add
  a duplicate `Close` button in the footer. Focus the `<dialog>` container
  (`tabindex="-1"`, `outline: none`) on open so the browser does not paint an
  unintended focus ring on the first action button.
- **Consistent chevrons and symmetric dropdown padding:** use one uniform
  chevron glyph and size (`var(--icon-size)`, `16px`) across every sidebar
  switcher, disclosure toggle and `<select>` dropdown; never mix smaller and
  larger chevrons on adjacent controls. Keep all left-sidebar chevrons aligned
  to the trailing anchor column (`--sidebar-end-control`). Style native
  `<select>` elements with `appearance: none` and an explicit chevron position
  so the label has clear left padding and the chevron has matching optical
  right padding (never flush against the right border).
- **Toolbar restraint and progressive disclosure:** keep one primary action per
  view or toolbar. Universal secondary toolbar actions (Back, Details, Share,
  Download) use `16px` icon buttons with tooltips rather than a row of bordered
  text pills. Inside a focused detail viewer (such as an Artifact viewer), use
  a plain back arrow button (`#icon-arrow-left`) rather than repeating
  workspace breadcrumbs. On list rows, show status, at most one quick icon
  action, and a compact `⋯` menu (`cw-menu`) instead of repeating inline
  `Remove` or `Delete` text buttons on every row.
- **Canonical privacy indicators:** express visibility consistently across
  Sandboxes, Artifacts and settings with `#icon-eye` (`Organization`) and
  `#icon-eye-off` (`Private`), never ad-hoc labels such as `"Only me"` or
  `"<org> members"`. In compact toolbars where privacy is secondary metadata,
  show the icon alone with a tooltip.
- **Monochrome-first hierarchy:** build surfaces and chrome on the neutral
  monochrome palette (`#09090a` dark / `#ffffff` light) and reserve chromatic
  accents strictly for real attention states (`blocked`, `waiting`) and primary
  interactive affordances.
- **Tactile craft, typography and motion:**
  - Use custom `ease-out` curves (`cubic-bezier(0.23, 1, 0.32, 1)`) for UI
    transitions (`120ms–200ms`); avoid default `ease` or `linear` on interface
    controls.
  - Apply subtle press feedback (`transform: scale(0.97)` on `:active`) to
    buttons and interactive controls.
  - Open keyboard command palettes (`⌘K`) instantaneously (`0ms`).
  - Use instant-after-first tooltips: show after a brief hover delay on the
    first trigger, then `0ms` while moving across adjacent toolbar icons.
  - Constrain long reading copy to `~65ch`, use `font-variant-numeric:
    tabular-nums` on counts, durations, sizes and timestamps, and disable all
    motion under `prefers-reduced-motion: reduce`.
  - Use one uniform `text-box: trim-both cap alphabetic` trim across all
    single-line sidebar rows, buttons, tabs and selects; never mix `ex
    alphabetic` and `cap alphabetic` on adjacent rows, which shifts baselines
    visibly relative to neighboring controls.
  - Keep every sidebar navigation and rail label on one uniform font size
    (`--text-secondary`, `13px`), expressing hierarchy through weight and
    foreground contrast rather than mixing adjacent text sizes.
- **Uniform dropdown menus:** every dropdown menu (organization switcher,
  network scope, filter, account menu, row `⋯` menus) shares one `.cw-menu-panel`
  primitive (`6px` padding, `12px` outer radius, `8px` concentric item radius,
  `32px` item height, `10px` item horizontal padding, `--text-secondary` `13px`
  type and `16px` icons). Never style one dropdown's text or dividers
  differently from another.
- **Rounded inputs and equal-padding containers:** single-line inputs,
  `<select>` controls, inline reply fields and compose bars use rounded pill
  geometry (`--radius-pill`; multiline `<textarea>` uses `14px`) instead of
  sharp rectangles mixed beside pills. Any container wrapping nested pill
  controls (such as a compose bar or sidebar header) uses equal top, bottom,
  left and right padding so nested pills sit concentrically inside the outer
  radius.
- **Mirror-symmetric sidebar icon through-lines:** center every leading
  sidebar icon (left-locked collapse toggle, scope selector icon, create `+`,
  session icons, leftmost dock icon and account badge) on one left vertical
  anchor line, and center every trailing control (organization chevrons, scope
  chevron, filter icon, VM expand chevron, session indicator / close `×`,
  rightmost dock icon and account chevrons) on the mirror-symmetric right
  anchor line. Subtract `--border-width` on bordered triggers (and never on
  borderless ones) so every icon hits `0px` variance. Align text-only rows
  (VM headers) flush with the icon left edge and all icon+text labels on one
  vertical text column.
- **Creation button icons and `16px` icon legibility:** primary creation buttons
  and creation menu items lead with the real SVG `#icon-plus` (never a raw `+`
  text character), sized at `var(--icon-size)` (`16px`) rather than `12px` so
  plus glyphs remain crisp beside neighboring `16px` icons and `.cw-button`'s
  symmetric icon-edge / `π/2` text-edge padding applies automatically. Prefer
  open silhouettes over dense crossing paths that blur at `16px`.
- **Animated sidebar collapse without stacking-context bugs:** animate sidebar
  width and main margin together (`220ms cubic-bezier(0.23, 1, 0.32, 1)`), lock
  inner expanded content width to prevent text wrapping mid-transition, and
  match the collapsed rail width to `--console-header` (`52px`) so the
  left-locked toggle button never shifts horizontally. Keep resting
  `transform: none` on expanded sidebar sections and elevate
  `:has(details[open])` so open dropdown menus always paint above sibling
  sections.
- **Chrome restraint and opt-in feature visibility:** keep global utility
  actions (`Search ⌘K`, `Settings ⌘,`, `Theme`, inline language) inside the
  account footer menu rather than floating utility buttons in the top-right
  workspace corner. Keep workspace sections (`Messages`, `Mesh Networks`,
  `Automations`, `Artifacts`, `Snapshots`) in the 5-icon bottom dock, and keep
  both `Hosts` (under Organization) and `Admin` inside Settings itself rather
  than separate account-menu links. Optional domain chrome (such as Agent Mesh
  & Messages) hides cleanly behind a single Organization toggle without leaving
  broken rails or empty gaps.
- **1:1 Desktop and Mobile navigation & Settings menu parity:** desktop and
  mobile navigation drawers, bottom docks, and Settings menus must render the
  exact same items from the same single source of truth (`sidebar.html`,
  `settings-navigation.html`) with zero divergent, missing, or workspace-only
  entries across viewports.
- **Universal `...` overflow menu on multi-action resource rows:** repeated
  resource rows (Secrets, Mesh Networks, Artifacts, API Keys, Members,
  Credentials) use a single trailing `...` (`cw-menu cw-row-menu`) overflow
  menu (`Edit`, `Rename`, `Delete` — never scattered inline `Protect`,
  `New value`, `Remove`, or `Inspect peers` row buttons). Updating values,
  host bindings, or protection lives inside the `Edit` dialog / secondary
  screen.
- **Complete CRUD in UI for every creatable resource:** every resource that can
  be created in the dashboard (including Mesh Networks, Secrets, API Keys,
  Automations, Network Policies, Tailscale connections, Presets) must also
  expose Delete in the UI behind an explicit confirmation dialog (or Settings
  modal secondary screen) wired to the real backend delete RPC/route.
- **Centered Console list pages, zero box-in-a-box, modal-only Settings:**
  Console list and utility pages (Inbox, Artifacts, Automations, Mesh Networks,
  Snapshots, and their detail pages) use `.cw-page--centered`
  (`max-width: var(--messages-max-width)`, `45rem` / `720px`) directly on
  `--bg-base` with zero `.cw-card` wrappers around empty states or CLI hints
  (never wrap commands like `cw artifacts publish` in a box inside a box).
  Settings routes (`/settings/*`, `/{org}/api-keys/`, `/{org}/hosts/`,
  `/admin/*`, etc.) always open inside the Settings modal over the Console
  shell — both on click and on direct URL navigation / reload — with close
  returning cleanly to the organization Console.
- **Mandatory Playwright click-to-submit coverage for Settings modal secondary
  screens:** every Settings modal secondary-screen form (Edit, Rename, Delete,
  Change role, Create) must have a Playwright test that opens the Settings
  modal, opens the secondary screen via its menu/button trigger, fills/submits
  the form by clicking the submit button, and verifies the real request payload
  and intact `<form>` structure.
