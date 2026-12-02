# Dashboard themes, sidebar toggle alignment, and terminal surface

Codewire's authenticated console defaults to **Enterprise Cream** (matte charcoal
surfaces with a lifted sidebar rail, archival cream headings, whiter-cream body
copy, and crisp cobalt-blue Light mode matching the public site) and offers ten
user-selectable palettes in **Settings → Account → Appearance**:

1. **Enterprise Cream** (Default)
2. **Enterprise Teal**
3. **Codewire Classic**
4. **Crisp Slate**
5. **Midnight Indigo**
6. **Forest & Sage**
7. **Blush Rose**
8. **Neon Pulse**
9. **Acid Signal**
10. **Redline**

Every palette ships verified WCAG AA+ Dark and Light variants (`>= 4.5:1`),
applies before first paint via `theme.js` (`data-theme` + `data-palette` in
`localStorage`), and live-syncs the xterm.js terminal palette and edge-to-edge
dark terminal container (`--terminal-bg`, `color-scheme: dark`).

The sidebar's collapse/expand toggle sits in the upper left beside the Codewire
wordmark, centered on the left sidebar icon anchor line (`--cw-sidebar-anchor`)
and optically centered horizontally with the wordmark's lowercase letters.

## Acceptance journey

Run the design fixture suite (`scripts/ci/verify/run-design-fixtures.sh`) and
inspect the dashboard in the local application or `make design-system` at
desktop (1440px) and mobile (390px) widths, in both dark and light modes.

| Step | Expected behavior | Observation |
| --- | --- | --- |
| Open the dashboard with no saved preference | Enterprise Cream renders by default: distinct sidebar rail, warm cream headings, softer whiter-cream body text in dark mode; crisp white/stone with cobalt blue accent in light mode | Observed locally in Playwright fixtures (`run-design-fixtures.sh`, 680 passed) and interactive preview; Dev observation pending post-merge delivery |
| Inspect the upper-left sidebar header (expanded and collapsed) | The collapse/expand button sits left of the Codewire wordmark on the vertical icon anchor line, optically centered through the wordmark's lowercase letters, and stays fixed horizontally when collapsed | Observed locally (`ssr-dashboard.anchor-lines.ssr.ts` at 1440px and 390px, vertical lowercase delta <= 1px, collapsed/expanded x delta <= 1px); Dev observation pending post-merge delivery |
| Open Settings → Account → Appearance | Color mode segmented control (`System`, `Light`, `Dark`) and the 10-palette visual card grid render with zero text truncation, no inline styles, and visible keyboard focus | Observed locally (`settings-account.html` & `components.html` design-contract checks at 1440px and 390px in dark & light modes, plus `design-tokens` zero inline styles); Dev observation pending post-merge delivery |
| Select another palette (e.g. Enterprise Teal, Blush Rose, Neon Pulse, Redline) and reload or navigate | The chosen palette and mode apply immediately across the sidebar, settings, and other pages, and persist without a flash of unstyled theme on reload | Observed locally (`ssr-dashboard.design-system.ssr.ts` Settings Appearance persistence test); Dev observation pending post-merge delivery |
| Open a Sandbox Detail workspace in dark and light modes across non-black palettes | The terminal container, padding gutter, viewport, and scrollbar share `--terminal-bg` edge-to-edge with no light/mismatched top or left border, and xterm colors update live on theme switches | Observed locally (`ssr-dashboard.design-system.ssr.ts` terminal surface test + `ssr-dashboard.terminal-renderer.ssr.ts` Tango ANSI & CSP checks); Dev observation pending post-merge delivery |
| Run `python3 scripts/checks/repo_checks.py design-tokens --self-test` and `scripts/ci/verify/run-design-fixtures.sh` | Zero policy violations; all fixtures pass scale, WCAG AA+ contrast, anchor-line, and keyboard-focus checks at 1440px and 390px | Observed locally: `design-tokens --self-test` OK (0 violations in 273 inputs, 77 fixtures), `live-state` OK, `run-design-fixtures.sh` 680/680 passed (488 desktop, 192 mobile, 0 flaky), `cargo test -p codewire-dashboard-web` 807/807 passed |
